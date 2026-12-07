import asyncio
import os
import re
import stat
import sys
from collections.abc import Iterator, Mapping
from itertools import chain
from pathlib import Path

from antigravity_proxy.agy.commands import run_process
from antigravity_proxy.agy.environment import (
    AgyEnvironmentProvider,
    DisabledNetworkGate,
    IdentityRotation,
)
from antigravity_proxy.agy.process_registry import AgyLaunchImage
from antigravity_proxy.agy.repository import InstallationRepository
from antigravity_proxy.agy.types import AgyInstallation, AgyMutationImage, ProcessRunner
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy
from antigravity_proxy.paths import AppPaths, ensure_private_data_dir

_VERSION = re.compile(
    r"(?:(?:agy|antigravity(?: cli)?)[ \t]+(?:version[ \t]+)?)?v?"
    r"(\d{1,8}\.\d{1,8}\.\d{1,8}(?:[-+][a-z0-9.-]{1,40})?)",
    re.IGNORECASE,
)
_ACP_USAGE = re.compile(r"^\s*usage:\s*(?:agy|antigravity)\s+acp(?:\s|$)", re.I | re.M)


class AgyLocator:
    def __init__(
        self,
        paths: AppPaths,
        repository: InstallationRepository,
        *,
        provider: AgyEnvironmentProvider | None = None,
        runner: ProcessRunner = run_process,
        platform: str = sys.platform,
        environ: Mapping[str, str] | None = None,
    ):
        self.paths = paths
        self.repository = repository
        self.provider = provider or AgyEnvironmentProvider(
            DisabledNetworkGate(repository.sessions)
        )
        self.platform = platform
        self.runner = runner
        ambient = os.environ if environ is None else environ
        # Windows environment names are case insensitive, including for
        # injected mappings. Retain only discovery/system path inputs.
        self.windows = platform == "win32"
        keys = ("PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "SYSTEMROOT")
        if self.windows:
            self._ambient = {
                k.upper(): ambient[k] for k in ambient if k.upper() in keys
            }
        else:
            self._ambient = {k: ambient[k] for k in keys if k in ambient}
            address = ambient.get("DBUS_SESSION_BUS_ADDRESS")
            # Only the dedicated CLI home's Unix socket may host its keyring.
            expected = "unix:path=" + (paths.cli_home / ".run" / "bus").as_posix()
            if address == expected and not any(c in expected for c in (",", ";", "%")):
                self._ambient["DBUS_SESSION_BUS_ADDRESS"] = address

    @property
    def managed_executable(self) -> Path:
        name = "agy.exe" if self.windows else "agy"
        return self.paths.managed_install_dir(self.platform) / name

    def environment(self) -> dict[str, str]:
        home = self.paths.cli_home
        temp = home / "tmp"
        for directory in (self.paths.data_dir, home, temp):
            ensure_private_data_dir(directory)
        env = {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "TMPDIR": str(temp),
            "TEMP": str(temp),
            "TMP": str(temp),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_STATE_HOME": str(home / ".local/state"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "PATH": "/usr/bin:/bin",
        }
        if self.windows:
            system = Path(self._ambient.get("SYSTEMROOT", ""))
            if not system.is_absolute():
                raise ValueError("absolute Windows system root required")
            env.update(
                {
                    "SystemRoot": str(system),
                    "WINDIR": str(system),
                    "PATH": str(system / "System32"),
                    "HOMEDRIVE": home.drive,
                    "HOMEPATH": str(home)[len(home.drive) :],
                    "LOCALAPPDATA": str(home / "AppData/Local"),
                    "APPDATA": str(home / "AppData/Roaming"),
                }
            )
        elif "DBUS_SESSION_BUS_ADDRESS" in self._ambient:
            env["DBUS_SESSION_BUS_ADDRESS"] = self._ambient["DBUS_SESSION_BUS_ADDRESS"]
        return env

    def _system_candidates(self) -> Iterator[Path]:
        yield self.managed_executable
        name = self.managed_executable.name
        separator = ";" if self.windows else os.pathsep
        for part in self._ambient.get("PATH", "").split(separator):
            directory = Path(part)
            if directory.is_absolute():
                yield directory / name
        base = self._ambient.get("LOCALAPPDATA" if self.windows else "HOME")
        if base and Path(base).is_absolute():
            yield Path(base) / ("agy/bin" if self.windows else ".local/bin") / name

    def _resolve(self, path: Path) -> tuple[Path, tuple[int, int] | str] | None:
        try:
            target = path.resolve(strict=True)
            info = target.stat()
            if self.windows and target.suffix.lower() != ".exe":
                return None
            if stat.S_ISREG(info.st_mode) and os.access(target, os.X_OK):
                if info.st_ino:
                    return target, (info.st_dev, info.st_ino)
                return target, str(target).casefold() if self.windows else str(target)
        except (ValueError, OSError, RuntimeError):
            pass
        return None

    async def probe(self, path: Path) -> AgyInstallation | None:
        return await self.provider.run(
            "detect", lambda lease: self._probe_path(path, lease)
        )

    async def _probe_path(
        self,
        path: Path,
        lease: AgyExecutionLease,
        expected: AgyMutationImage | None = None,
    ) -> AgyInstallation | None:
        candidate = self._resolve_for_lease(path, lease)
        executable = candidate[0] if candidate else None
        if expected is not None:
            self._check_expected_path(expected, executable, lease)
        return (
            await self._probe(executable, path, lease, expected) if executable else None
        )

    @staticmethod
    def _check_expected_path(
        expected: AgyMutationImage, executable: Path | None, lease: AgyExecutionLease
    ) -> None:
        if executable != (expected.identity.path if expected.identity else None):
            lease.guard_failed("proxy_helper_invalid")
            raise ProxyError("proxy_helper_invalid")

    def _resolve_for_lease(
        self, path: Path, lease: AgyExecutionLease
    ) -> tuple[Path, tuple[int, int] | str] | None:
        candidate = self._resolve(path)
        if (
            self.windows
            and lease.http_proxy_url
            and (candidate is None or candidate[0] != path)
        ):
            self.provider.registry.fence_bound_path(lease, path, "proxy_helper_invalid")
        return candidate

    async def _probe(
        self,
        executable: Path,
        entrypoint: Path,
        lease: AgyExecutionLease,
        expected: AgyMutationImage | None = None,
    ) -> AgyInstallation | None:
        if self.provider.candidate_excluded(executable):
            return None
        identity = None
        if self.windows and lease.http_proxy_url:
            if executable.name.casefold() != "agy.exe":
                return None
            if expected is not None:
                # Each guard captures again and pins exactly this mutation result.
                identity = expected.identity
            else:
                try:
                    identity = VerifiedAgy.capture(executable)
                except ProxyError as exc:
                    self.provider.registry.fence_bound_path(lease, executable, exc.code)
                    raise
        try:
            installation = await self._check_candidate(
                executable, entrypoint, lease, identity
            )
        except (OSError, ValueError):
            installation = None
        except (Exception, asyncio.CancelledError):
            if (
                identity is not None
                and self.provider.registry.verified_executable() is None
                and self.provider.registry.guard_identity() == identity
            ):
                # A candidate whose verifier was interrupted cannot remain published
                # for the next caller. Genuine integrity failures keep their own code.
                lease.guard_failed(lease.loss_code or "proxy_lost")
            raise
        if identity is not None and installation is None:
            raise IdentityRotation(rejected=executable)
        return installation

    async def _check_candidate(
        self,
        executable: Path,
        entrypoint: Path,
        lease: AgyExecutionLease,
        identity: VerifiedAgy | None,
    ) -> AgyInstallation | None:
        env = self.environment() | lease.environment
        entrypoint = entrypoint.absolute()
        image = AgyLaunchImage(entrypoint, identity) if identity else None
        await self.provider.guard_launch(
            lease, image or executable, windows=self.windows
        )
        version = await self.runner(
            (str(executable), "--version"), env=env, cwd=self.paths.cli_home, timeout=5
        )
        match = _VERSION.fullmatch(version.stdout.strip())
        if version.returncode or not match:
            return None
        await self.provider.guard_launch(
            lease, image or executable, windows=self.windows
        )
        help_text = await self.runner(
            (str(executable), "acp", "--help"),
            env=env,
            cwd=self.paths.cli_home,
            timeout=5,
        )
        if not help_text.returncode and _ACP_USAGE.search(help_text.stdout):
            proof = (
                self.provider.registry.accept_candidate(lease, image) if image else None
            )
            return AgyInstallation(executable, match[1], entrypoint, identity, proof)
        return None

    async def discover(
        self, explicit_path: Path | None = None
    ) -> AgyInstallation | None:
        return await self.provider.run(
            "detect", lambda lease: self._discover(explicit_path, lease)
        )

    async def _discover(
        self,
        explicit_path: Path | None,
        lease: AgyExecutionLease,
        mutation: AgyMutationImage | None = None,
    ) -> AgyInstallation | None:
        lease.check()
        saved = await self.repository.persisted_paths()
        explicit = ((Path(explicit_path), None),) if explicit_path is not None else ()
        system = ((path, None) for path in self._system_candidates())
        seen: set[tuple[int, int] | str] = set()
        for candidate, expected in chain(explicit, saved, system):
            resolved = self._resolve_for_lease(candidate, lease)
            target = resolved[0] if resolved else None
            owned = None
            if mutation is not None and (
                candidate == mutation.entrypoint
                or target == mutation.entrypoint
                or (mutation.identity is not None and target == mutation.identity.path)
            ):
                owned = mutation
                self._check_expected_path(owned, target, lease)
            if resolved is None:
                continue
            executable, key = resolved
            if expected is not None and executable != expected:
                continue
            if key in seen:
                continue
            seen.add(key)
            installation = await self._probe(executable, candidate, lease, owned)
            if installation is not None:
                await self.repository.save(installation)
                return installation
        await self.repository.save(None)
        return None
