import asyncio
import json
import re
from collections.abc import Sequence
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
from antigravity_proxy.agy.repository import InstallationRepository
from antigravity_proxy.agy.staging import installer_staging
from antigravity_proxy.agy.types import (
    AgyInstallation,
    AgyModel,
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
_operation_locks: WeakValueDictionary[
    tuple[asyncio.AbstractEventLoop, Path], asyncio.Lock
] = WeakValueDictionary()
_MODEL_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,127}")


async def download_installer(
    url: str,
    destination: Path,
    *,
    proxy: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
    deadline: float = 30,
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
            async with client.stream("GET", url) as response:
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

    def _operation_lock(self) -> asyncio.Lock:
        # Request-scoped manager instances in the single ASGI runtime still
        # share the same installation and home. The lock lives through waiters.
        key = (asyncio.get_running_loop(), self.locator.paths.cli_home)
        return _operation_locks.setdefault(key, asyncio.Lock())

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
        self, path: Path, lease: AgyExecutionLease
    ) -> AgyInstallation | None:
        async with asyncio.timeout(30):
            installation = await self.locator._probe_path(path, lease)
            if installation is None:
                # Publish known loss before probing fallbacks that can time out.
                await self.locator.repository.save(None)
                await self.locator._discover(self.explicit_path, lease)
            else:
                await self.locator.repository.save(installation)
            return installation

    async def _finish_change(
        self, path: Path, lease: AgyExecutionLease
    ) -> AgyInstallation | None:
        return await wait_for_cleanup(asyncio.create_task(self._publish(path, lease)))

    async def _change(
        self,
        command: tuple[str, ...],
        path: Path,
        progress: Progress | None,
        lease: AgyExecutionLease,
        existing: AgyInstallation | None = None,
    ) -> AgyStatus:
        try:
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

        bound = self.locator.provider.registry.guard_identity()
        if bound is not None and lease.http_proxy_url is not None:
            try:
                replaced = VerifiedAgy.capture(path.resolve(strict=True)) != bound
            except (OSError, RuntimeError, ProxyError):
                replaced = True
            if replaced:
                raise IdentityRotation(verify=path)
        return await self._verify_change(path, lease, progress)

    async def _verify_change(
        self, path: Path, lease: AgyExecutionLease, progress: Progress | None
    ) -> AgyStatus:
        try:
            installation = await self._finish_change(path, lease)
        except IdentityRotation as change:
            # Only verification can continue across this boundary. Neither the
            # downloaded script nor the update command is replayed.
            change.verify = path
            raise
        if installation is None:
            raise DomainError("request_failed", 502)
        _progress(progress, "ready")
        return AgyStatus("ready", installation)

    async def install(self, progress: Progress | None = None) -> AgyStatus:
        return await self.locator.provider.run(
            "install",
            lambda lease: self._install(progress, lease),
            verification=lambda path, lease: self._verify_change(path, lease, progress),
        )

    async def _install(
        self, progress: Progress | None, lease: AgyExecutionLease
    ) -> AgyStatus:
        async with self._operation_lock():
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
                    command, self.locator.managed_executable, progress, lease
                )

    async def _download(self, url: str, script: Path, lease: AgyExecutionLease) -> None:
        lease.check()
        try:
            await self.downloader(url, script, proxy=lease.http_proxy_url)
            return
        except (OSError, ValueError, httpx.HTTPError):
            pass
        raise DomainError("request_failed", 502)

    async def update(self, progress: Progress | None = None) -> AgyStatus:
        return await self.locator.provider.run(
            "update",
            lambda lease: self._update(progress, lease),
            verification=lambda path, lease: self._verify_change(path, lease, progress),
        )

    async def _update(
        self, progress: Progress | None, lease: AgyExecutionLease
    ) -> AgyStatus:
        async with self._operation_lock():
            installation = await self._require_installation(lease)
            _progress(progress, "updating")
            return await self._change(
                (str(installation.executable), "update"),
                installation.entrypoint or installation.executable,
                progress,
                lease,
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
        try:
            payload = json.loads(result.stdout)
        except (ValueError, RecursionError):
            payload = result.stdout.strip().splitlines()
        if isinstance(payload, dict):
            payload = payload.get("models")
        if not isinstance(payload, list):
            raise DomainError("model_unavailable", 502)
        models = {}
        for row in payload:
            model = row.get("id") if isinstance(row, dict) else row
            if isinstance(model, str) and _MODEL_ID.fullmatch(model):
                models[model] = AgyModel(model)
        if payload and not models:
            raise DomainError("model_unavailable", 502)
        return list(models.values())
