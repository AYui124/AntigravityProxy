import asyncio
import http.client
import json
import os
import re
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.commands import (
    POSIX_INSTALLER,
    WINDOWS_INSTALLER,
    check_timeout,
    installer_argv,
)
from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.agy.repository import InstallationRepository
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


def _fetch(url: str, destination: Path) -> None:
    if url not in {WINDOWS_INSTALLER, POSIX_INSTALLER}:
        raise ValueError("unknown installer")
    # HTTPSConnection uses the default verifying TLS context and does not
    # follow redirects or read proxy credentials from the environment.
    connection = http.client.HTTPSConnection("antigravity.google", timeout=10)
    deadline = time.monotonic() + 30
    try:
        connection.request("GET", urlsplit(url).path)
        with connection.getresponse() as response:
            if response.status != 200:
                raise OSError("installer download failed")
            size = 0
            with destination.open("wb") as stream:
                while chunk := response.read1(65536):
                    size += len(chunk)
                    if size > 4 * 1024 * 1024 or time.monotonic() > deadline:
                        raise ValueError("installer download limit exceeded")
                    stream.write(chunk)
            if not size or (response.length is not None and response.length != 0):
                raise OSError("incomplete installer")
    finally:
        connection.close()


async def download_installer(url: str, destination: Path) -> None:
    worker = asyncio.create_task(asyncio.to_thread(_fetch, url, destination))
    try:
        await asyncio.shield(worker)
    except asyncio.CancelledError:
        # Release the private temp file only after the writer closes it.
        try:
            await worker
        finally:
            raise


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

    async def _change(
        self, command: tuple[str, ...], path: Path, progress: Progress | None
    ) -> AgyStatus:
        try:
            if (await self._run(command, 300)).returncode:
                raise DomainError("request_failed", 502)
            _progress(progress, "verifying")
            installation = await self.locator.probe(path)
            if installation is None:
                raise DomainError("request_failed", 502)
        except (DomainError, asyncio.CancelledError):
            # A failed installer/updater may already have replaced or removed
            # the binary. Reconcile the snapshot before releasing the lock.
            await self.locator.discover(self.explicit_path)
            raise
        await self.locator.repository.save(installation)
        _progress(progress, "ready")
        return AgyStatus("ready", installation)

    async def install(self, progress: Progress | None = None) -> AgyStatus:
        async with self._operation_lock():
            env = self.locator.environment()
            ensure_private_data_dir(self.locator.managed_executable.parent)
            windows = self.locator.windows
            url = WINDOWS_INSTALLER if windows else POSIX_INSTALLER
            suffix = ".ps1" if windows else ".sh"
            # mkstemp creates an owner-only file. Close it before the installer
            # or downloader opens it on Windows, and unlink on every exit path.
            fd, name = tempfile.mkstemp(suffix=suffix, dir=env["TMPDIR"])
            os.close(fd)
            script = Path(name)
            try:
                _progress(progress, "downloading")
                try:
                    await self.downloader(url, script)
                except (OSError, ValueError, http.client.HTTPException):
                    raise DomainError("request_failed", 502) from None
                _progress(progress, "installing")
                command = installer_argv(self.locator.platform, script, env)
                return await self._change(
                    command, self.locator.managed_executable, progress
                )
            finally:
                script.unlink(missing_ok=True)

    async def update(self, progress: Progress | None = None) -> AgyStatus:
        async with self._operation_lock():
            installation = await self._require_installation()
            _progress(progress, "updating")
            return await self._change(
                (str(installation.executable), "update"),
                installation.executable,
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
