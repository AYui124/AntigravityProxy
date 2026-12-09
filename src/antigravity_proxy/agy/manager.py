import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self
from weakref import WeakValueDictionary

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.commands import (
    POSIX_INSTALLER,
    WINDOWS_INSTALLER,
    check_timeout,
    installer_argv,
    wait_for_cleanup,
)
from antigravity_proxy.agy.environment import AgyEnvironmentProvider, IdentityRotation
from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.agy.parsers import parse_models
from antigravity_proxy.agy.repository import InstallationRepository
from antigravity_proxy.agy.staging import installer_staging
from antigravity_proxy.agy.types import (
    AgyInstallation,
    AgyModel,
    AgyMutationImage,
    AgyStatus,
    CommandResult,
    Downloader,
    Progress,
)
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease, AgyPurpose
from antigravity_proxy.managed_proxy.probes import private_transport_logs
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy
from antigravity_proxy.paths import AppPaths, ensure_private_data_dir
from antigravity_proxy.settings import Settings

_READONLY: dict[tuple[str, ...], AgyPurpose] = {
    ("--version",): "detect",
    ("acp", "--help"): "detect",
    ("models",): "models",
    ("-p", "/usage", "--output-format", "json"): "usage",
}


class _InstallationLock(asyncio.Lock):
    latest_mutation: object | None = None


@dataclass
class _Mutation:
    lock: _InstallationLock
    token: object = field(default_factory=object)
    result: AgyMutationImage | None = None
    next_generation: int | None = None


def _installed_image(path: Path) -> VerifiedAgy | None:
    try:
        target = path.resolve(strict=True)
    except FileNotFoundError:
        return None
    except (OSError, RuntimeError):
        pass
    else:
        return VerifiedAgy.capture(target)
    raise ProxyError("proxy_helper_invalid")


_operation_locks: WeakValueDictionary[
    tuple[asyncio.AbstractEventLoop, Path], _InstallationLock
] = WeakValueDictionary()


@asynccontextmanager
async def _installer_response(
    client: httpx.AsyncClient, url: str, lease: AgyExecutionLease | None
) -> AsyncIterator[httpx.Response]:
    if lease is None:
        async with client.stream("GET", url) as response:
            yield response
        return

    async with AsyncExitStack() as handoff, asyncio.timeout(None) as deadline:
        loop = asyncio.get_running_loop()
        held = False

        async def begin() -> None:
            nonlocal held
            await handoff.enter_async_context(lease.hold_authority())
            held = True
            deadline.reschedule(loop.time() + 4)

        async def trace(name: str, _: dict[str, object]) -> None:
            nonlocal held
            # A proxy's CONNECT response releases its authority. Reacquire
            # before the TLS handshake and retain it through the tunneled GET.
            if name in (
                "connection.connect_tcp.started",
                "connection.start_tls.started",
                "proxy.start_tls.started",
                "http11.send_request_headers.started",
            ):
                if not held:
                    await begin()
                lease.check()
            elif name == "http11.receive_response_headers.started" and held:
                lease.check()
                deadline.reschedule(None)
                await handoff.aclose()
                held = False

        await begin()
        try:
            async with client.stream(
                "GET", url, extensions={"trace": trace}
            ) as response:
                if held:
                    raise ProxyError("proxy_lost")
                yield response
        finally:
            # This request runs in the registry-owned worker. On cancellation
            # its transport exits before the outstanding authority is released.
            if not deadline.expired():
                deadline.reschedule(None)


async def download_installer(
    url: str,
    destination: Path,
    *,
    proxy: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
    deadline: float = 30,
    lease: AgyExecutionLease | None = None,
) -> None:
    if url not in {WINDOWS_INSTALLER, POSIX_INSTALLER}:
        raise ValueError("unknown installer")
    limit = 4 * 1024 * 1024
    with private_transport_logs():
        async with (
            asyncio.timeout(deadline),
            httpx.AsyncClient(
                transport=transport,
                proxy=proxy,
                trust_env=False,
                follow_redirects=False,
                timeout=10,
                headers={"Accept-Encoding": "identity"},
            ) as client,
        ):
            async with _installer_response(client, url, lease) as response:
                if (
                    response.status_code != 200
                    or response.headers.get("content-encoding", "identity").lower()
                    != "identity"
                ):
                    raise OSError("installer download failed")
                length = response.headers.get("content-length")
                expected = int(length) if length is not None else None
                if expected is not None and not 0 < expected <= limit:
                    raise ValueError("installer download limit exceeded")
                size = 0
                with destination.open("wb") as stream:
                    async for chunk in response.aiter_raw():
                        size += len(chunk)
                        if size > limit:
                            raise ValueError("installer download limit exceeded")
                        stream.write(chunk)
                if not size or (expected is not None and expected != size):
                    raise OSError("incomplete installer")


def _progress(callback: Progress | None, event: str) -> None:
    # Emit phase transitions only. Installer output can contain unlabeled
    # credentials, so even a redacting regex cannot make it safe to forward.
    if callback:
        callback(event)


class AgyManager:
    def __init__(
        self,
        locator: AgyLocator,
        *,
        explicit_path: Path | None = None,
        downloader: Downloader = download_installer,
    ):
        self.locator = locator
        self.explicit_path = explicit_path
        self.downloader = downloader

    def _operation_lock(self) -> _InstallationLock:
        # Request-scoped manager instances in the single ASGI runtime still
        # share the same installation and home. The lock lives through waiters.
        key = (asyncio.get_running_loop(), self.locator.paths.cli_home)
        return _operation_locks.setdefault(key, _InstallationLock())

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        sessions: async_sessionmaker[AsyncSession],
        *,
        provider: AgyEnvironmentProvider | None = None,
    ) -> Self:
        paths = AppPaths.from_settings(settings)
        return cls(
            AgyLocator(paths, InstallationRepository(sessions), provider=provider),
            explicit_path=settings.agy_executable,
        )

    async def status(self) -> AgyStatus:
        return await self.locator.provider.run("detect", self._status)

    async def _status(self, lease: AgyExecutionLease) -> AgyStatus:
        async with self._operation_lock():
            installation = await self.locator._discover(self.explicit_path, lease)
            return AgyStatus("ready" if installation else "missing", installation)

    async def _require_installation(self, lease: AgyExecutionLease) -> AgyInstallation:
        installation = await self.locator._discover(self.explicit_path, lease)
        if installation is None:
            raise DomainError("resource_not_found", 503)
        return installation

    async def _run(
        self,
        argv: tuple[str, ...],
        timeout: float,
        lease: AgyExecutionLease,
        installation: AgyInstallation | None = None,
    ) -> CommandResult:
        lease.check()
        try:
            if installation is not None:
                await self.locator.provider.guard_launch(
                    lease,
                    installation.executable,
                    installation.identity,
                    proof=installation.proof,
                    windows=self.locator.windows,
                )
            return await self.locator.runner(
                argv,
                env=self.locator.environment() | lease.environment,
                cwd=self.locator.paths.cli_home,
                timeout=timeout,
            )
        except (OSError, ValueError):
            pass
        raise DomainError("request_failed", 502)

    async def _publish(
        self, path: Path, lease: AgyExecutionLease, mutation: _Mutation | None
    ) -> AgyInstallation | None:
        async with asyncio.timeout(30):
            expected = mutation.result if mutation else None
            self._check_mutation_image(expected, lease)
            installation = await self.locator._probe_path(path, lease, expected)
            self._check_mutation_image(expected, lease)
            if installation is None:
                # Publish known loss before probing fallbacks that can time out.
                await self.locator.repository.save(None)
                await self.locator._discover(self.explicit_path, lease, expected)
            else:
                await self.locator.repository.save(installation)
            return installation

    @staticmethod
    def _check_mutation_image(
        expected: AgyMutationImage | None, lease: AgyExecutionLease
    ) -> None:
        if expected is None:
            return
        try:
            if _installed_image(expected.entrypoint) != expected.identity:
                raise ProxyError("proxy_helper_invalid")
        except ProxyError as exc:
            # The mutation owner already holds this generation, even before its
            # first probe binds an image in the registry.
            lease.guard_failed(exc.code)
            raise

    async def _finish_change(
        self, path: Path, lease: AgyExecutionLease, mutation: _Mutation | None = None
    ) -> AgyInstallation | None:
        return await wait_for_cleanup(
            asyncio.create_task(self._publish(path, lease, mutation))
        )

    async def _change(
        self,
        command: tuple[str, ...],
        path: Path,
        progress: Progress | None,
        lease: AgyExecutionLease,
        mutation: _Mutation,
        existing: AgyInstallation | None = None,
    ) -> AgyStatus:
        try:
            mutation.lock.latest_mutation = mutation.token
            if (await self._run(command, 300, lease, existing)).returncode:
                raise DomainError("request_failed", 502)
            _progress(progress, "verifying")
        except BaseException:
            # A partially applied installer/update still needs revalidation. Its
            # failure or cancellation must never turn into a successful continuation.
            try:
                await self._finish_change(path, lease)
            except IdentityRotation:
                lease.guard_failed("proxy_helper_invalid")
            raise

        if self.locator.windows and lease.http_proxy_url is not None:
            bound = self.locator.provider.registry.guard_identity()
            try:
                mutation.result = AgyMutationImage(path, _installed_image(path))
            except ProxyError as exc:
                lease.guard_failed(exc.code)
                raise
            if bound is not None and mutation.result.identity != bound:
                mutation.next_generation = lease.generation + 1
                raise IdentityRotation(verify=path)
        return await self._verify_change(path, lease, progress, mutation)

    async def _resume_change(
        self,
        path: Path,
        lease: AgyExecutionLease,
        progress: Progress | None,
        mutation: _Mutation,
    ) -> AgyStatus:
        async with mutation.lock:
            lease.check()
            if (
                mutation.lock.latest_mutation is not mutation.token
                or mutation.next_generation != lease.generation
                or mutation.result is None
                or mutation.result.entrypoint != path
            ):
                raise DomainError("resource_conflict", 409)
            mutation.next_generation = None
            return await self._verify_change(path, lease, progress, mutation)

    async def _verify_change(
        self,
        path: Path,
        lease: AgyExecutionLease,
        progress: Progress | None,
        mutation: _Mutation,
    ) -> AgyStatus:
        try:
            installation = await self._finish_change(path, lease, mutation)
        except IdentityRotation as change:
            # Only verification can continue across this boundary. Neither the
            # downloaded script nor the update command is replayed.
            change.verify = path
            mutation.next_generation = lease.generation + 1
            raise
        if installation is None:
            raise DomainError("request_failed", 502)
        _progress(progress, "ready")
        return AgyStatus("ready", installation)

    async def install(self, progress: Progress | None = None) -> AgyStatus:
        mutation = _Mutation(self._operation_lock())
        return await self.locator.provider.run(
            "install",
            lambda lease: self._install(progress, lease, mutation),
            verification=lambda path, lease: self._resume_change(
                path, lease, progress, mutation
            ),
        )

    async def _install(
        self, progress: Progress | None, lease: AgyExecutionLease, mutation: _Mutation
    ) -> AgyStatus:
        async with mutation.lock:
            env = self.locator.environment()
            ensure_private_data_dir(self.locator.managed_executable.parent)
            windows = self.locator.windows
            url = WINDOWS_INSTALLER if windows else POSIX_INSTALLER
            suffix = ".ps1" if windows else ".sh"
            with installer_staging(Path(env["TMPDIR"]), suffix) as script:
                _progress(progress, "downloading")
                await self._download(url, script, lease)
                _progress(progress, "installing")
                command = installer_argv(self.locator.platform, script, env)
                return await self._change(
                    command, self.locator.managed_executable, progress, lease, mutation
                )

    async def _download(self, url: str, script: Path, lease: AgyExecutionLease) -> None:
        try:
            if self.downloader is download_installer:
                await download_installer(
                    url, script, proxy=lease.http_proxy_url, lease=lease
                )
            else:
                # Injected downloaders have no HTTP transport checkpoint.
                async with lease.hold_authority():
                    async with asyncio.timeout(4):
                        await self.downloader(url, script, proxy=lease.http_proxy_url)
            return
        except (OSError, ValueError, httpx.HTTPError, TimeoutError):
            pass
        raise DomainError("request_failed", 502)

    async def update(self, progress: Progress | None = None) -> AgyStatus:
        mutation = _Mutation(self._operation_lock())
        return await self.locator.provider.run(
            "update",
            lambda lease: self._update(progress, lease, mutation),
            verification=lambda path, lease: self._resume_change(
                path, lease, progress, mutation
            ),
        )

    async def _update(
        self, progress: Progress | None, lease: AgyExecutionLease, mutation: _Mutation
    ) -> AgyStatus:
        async with mutation.lock:
            installation = await self._require_installation(lease)
            _progress(progress, "updating")
            return await self._change(
                (str(installation.executable), "update"),
                installation.entrypoint or installation.executable,
                progress,
                lease,
                mutation,
                installation,
            )

    async def run_readonly(
        self, args: Sequence[str], timeout: float = 10
    ) -> CommandResult:
        command = tuple(args)
        if command not in _READONLY:
            raise DomainError("invalid_parameter", 422)
        try:
            check_timeout(timeout)
        except (TypeError, ValueError):
            raise DomainError("invalid_parameter", 422) from None
        return await self.locator.provider.run(
            _READONLY[command], lambda lease: self._readonly(command, timeout, lease)
        )

    async def _readonly(
        self, command: tuple[str, ...], timeout: float, lease: AgyExecutionLease
    ) -> CommandResult:
        async with self._operation_lock():
            installation = await self._require_installation(lease)
            return await self._run(
                (str(installation.executable), *command), timeout, lease, installation
            )

    async def list_models(self) -> list[AgyModel]:
        result = await self.run_readonly(("models",))
        if result.returncode:
            raise DomainError("model_unavailable", 503)
        parsed = parse_models(result.stdout)
        if parsed.diagnostics and not parsed.ids:
            raise DomainError("model_unavailable", 502)
        return [AgyModel(model) for model in parsed.ids]
