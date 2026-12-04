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
)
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
from antigravity_proxy.paths import AppPaths, ensure_private_data_dir
from antigravity_proxy.settings import Settings

_READONLY = (("--version",), ("acp", "--help"), ("models",))
_operation_locks: WeakValueDictionary[
    tuple[asyncio.AbstractEventLoop, Path], asyncio.Lock
] = WeakValueDictionary()
_MODEL_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,127}")


async def download_installer(
    url: str,
    destination: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    deadline: float = 30,
) -> None:
    if url not in {WINDOWS_INSTALLER, POSIX_INSTALLER}:
        raise ValueError("unknown installer")
    limit = 4 * 1024 * 1024
    async with (
        asyncio.timeout(deadline),
        httpx.AsyncClient(
            transport=transport,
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
        cls, settings: Settings, sessions: async_sessionmaker[AsyncSession]
    ) -> Self:
        paths = AppPaths.from_settings(settings)
        return cls(
            AgyLocator(paths, InstallationRepository(sessions)),
            explicit_path=settings.agy_executable,
        )

    async def status(self) -> AgyStatus:
        async with self._operation_lock():
            installation = await self.locator.discover(self.explicit_path)
            return AgyStatus("ready" if installation else "missing", installation)

    async def _require_installation(self) -> AgyInstallation:
        installation = await self.locator.discover(self.explicit_path)
        if installation is None:
            raise DomainError("resource_not_found", 503)
        return installation

    async def _run(self, argv: tuple[str, ...], timeout: float) -> CommandResult:
        try:
            return await self.locator.runner(
                argv,
                env=self.locator.environment(),
                cwd=self.locator.paths.cli_home,
                timeout=timeout,
            )
        except (OSError, ValueError):
            raise DomainError("request_failed", 502) from None

    async def _publish(self, path: Path) -> AgyInstallation | None:
        async with asyncio.timeout(30):
            installation = await self.locator.probe(path)
            if installation is None:
                # Publish known loss before probing fallbacks that can time out.
                await self.locator.repository.save(None)
                await self.locator.discover(self.explicit_path)
            else:
                await self.locator.repository.save(installation)
            return installation

    async def _finish_change(self, path: Path) -> AgyInstallation | None:
        # A caller can be cancelled more than once, including during SQLite
        # commit. Keep ownership of the lock until the bounded worker finishes.
        publication = asyncio.create_task(self._publish(path))
        cancelled = False
        while not publication.done():
            try:
                await asyncio.shield(publication)
            except asyncio.CancelledError:
                cancelled = True
            except Exception:
                break  # Retrieve the worker result after handling caller cancellation.
        if cancelled:
            if not publication.cancelled():
                publication.exception()
            raise asyncio.CancelledError
        return publication.result()

    async def _change(
        self, command: tuple[str, ...], path: Path, progress: Progress | None
    ) -> AgyStatus:
        try:
            if (await self._run(command, 300)).returncode:
                raise DomainError("request_failed", 502)
            _progress(progress, "verifying")
        finally:
            installation = await self._finish_change(path)
        if installation is None:
            raise DomainError("request_failed", 502)
        _progress(progress, "ready")
        return AgyStatus("ready", installation)

    async def install(self, progress: Progress | None = None) -> AgyStatus:
        async with self._operation_lock():
            env = self.locator.environment()
            ensure_private_data_dir(self.locator.managed_executable.parent)
            windows = self.locator.windows
            url = WINDOWS_INSTALLER if windows else POSIX_INSTALLER
            suffix = ".ps1" if windows else ".sh"
            with installer_staging(Path(env["TMPDIR"]), suffix) as script:
                _progress(progress, "downloading")
                try:
                    await self.downloader(url, script)
                except (OSError, ValueError, httpx.HTTPError):
                    raise DomainError("request_failed", 502) from None
                _progress(progress, "installing")
                command = installer_argv(self.locator.platform, script, env)
                return await self._change(
                    command, self.locator.managed_executable, progress
                )

    async def update(self, progress: Progress | None = None) -> AgyStatus:
        async with self._operation_lock():
            installation = await self._require_installation()
            _progress(progress, "updating")
            return await self._change(
                (str(installation.executable), "update"),
                installation.entrypoint or installation.executable,
                progress,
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
        async with self._operation_lock():
            installation = await self._require_installation()
            return await self._run((str(installation.executable), *command), timeout)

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
