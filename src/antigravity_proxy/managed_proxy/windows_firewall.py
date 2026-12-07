import asyncio
import json
import re
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from uuid import UUID, uuid5

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_job import system_directory

_ID = re.compile(r"AntigravityProxy-[a-f0-9]{32}")
_PREFIX = (
    "$ErrorActionPreference='Stop'; "
    "Import-Module (Join-Path $PSHOME 'Modules\\NetSecurity\\NetSecurity.psd1'); "
)
_COMMANDS = {
    "add": (
        "NetSecurity\\New-NetFirewallRule -PolicyStore PersistentStore "
        "-Name $env:AG_RULE -DisplayName $env:AG_RULE -Group $env:AG_GROUP "
        "-Direction Outbound -Action Block -Enabled True -Profile Any "
        "-Program $env:AG_PROGRAM -InterfaceAlias $env:AG_ALIAS"
    ),
    "check": (
        "$profiles=NetSecurity\\Get-NetFirewallProfile -PolicyStore ActiveStore; "
        "if (@($profiles).Count -ne 3 -or "
        "@($profiles | Where-Object { $_.Enabled -ne 'True' -or "
        "$_.AllowLocalFirewallRules -eq 'False' }).Count) {exit 1}; "
        "$r=NetSecurity\\Get-NetFirewallRule -PolicyStore ActiveStore "
        "-Name $env:AG_RULE; "
        "$p=$r | NetSecurity\\Get-NetFirewallApplicationFilter; "
        "$i=$r | NetSecurity\\Get-NetFirewallInterfaceFilter; "
        "if (@($r).Count -ne 1 -or $r.Group -ne $env:AG_GROUP -or "
        "$r.PrimaryStatus -ne 'OK' -or "
        "@($r.EnforcementStatus) -notcontains 'Full' -or "
        "$r.Enabled -ne 'True' -or $r.Action -ne 'Block' -or "
        "$r.Direction -ne 'Outbound' -or $r.Profile -ne 'Any' -or "
        "$p.Program -ne $env:AG_PROGRAM -or @($i.InterfaceAlias).Count -ne 1 "
        "-or @($i.InterfaceAlias)[0] -ne $env:AG_ALIAS) {exit 1}"
    ),
    "remove": (
        "NetSecurity\\Get-NetFirewallRule -PolicyStore PersistentStore | "
        "Where-Object Group -eq $env:AG_GROUP | "
        "NetSecurity\\Remove-NetFirewallRule -Confirm:$false; "
        "if (@(NetSecurity\\Get-NetFirewallRule -PolicyStore ActiveStore | "
        "Where-Object Group -eq $env:AG_GROUP).Count) {exit 1}"
    ),
}


def _valid_alias(alias: str) -> bool:
    return bool(re.fullmatch(r"[\w(][\w .()#-]{0,254}", alias))


def _validate(operation: str, values: dict[str, str]) -> None:
    required = {"AG_GROUP"}
    if operation in {"add", "check"}:
        required.update(("AG_RULE", "AG_PROGRAM", "AG_ALIAS"))
    if (
        operation not in _COMMANDS
        or values.keys() != required
        or not _ID.fullmatch(values["AG_GROUP"])
    ):
        raise ProxyError("proxy_route_failed")
    if operation != "remove":
        path = PureWindowsPath(values["AG_PROGRAM"])
        if (
            not _ID.fullmatch(values["AG_RULE"])
            or not _valid_alias(values["AG_ALIAS"])
            or not path.is_absolute()
            or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or path.name.lower() != "agy.exe"
            or ".." in path.parts
            or any(re.search(r'[\x00-\x1f%:*?"<>|\[\]`]', p) for p in path.parts[1:])
        ):
            raise ProxyError("proxy_route_failed")


def run_rules(operation: str, rules: list[dict[str, str]]) -> None:
    if not rules:
        raise ProxyError("proxy_route_failed")
    for values in rules:
        _validate(operation, values)
    group = rules[0]["AG_GROUP"]
    if any(v["AG_GROUP"] != group for v in rules):
        raise ProxyError("proxy_route_failed")
    values = {"AG_GROUP": group}
    command = _COMMANDS[operation]
    if operation != "remove":
        program = rules[0]["AG_PROGRAM"]
        if any(v["AG_PROGRAM"] != program for v in rules):
            raise ProxyError("proxy_route_failed")
        values["AG_PROGRAM"] = program
        values["AG_ENTRIES"] = json.dumps(
            [{"Rule": r["AG_RULE"], "Alias": r["AG_ALIAS"]} for r in rules]
        )
        if operation == "add":
            command += "; " + _COMMANDS["check"]
        command = (
            "foreach ($entry in (ConvertFrom-Json -InputObject $env:AG_ENTRIES)) { "
            "$env:AG_RULE=$entry.Rule; $env:AG_ALIAS=$entry.Alias; " + command + " }"
        )
    try:
        system = system_directory()
        ps = system / "WindowsPowerShell/v1.0"
        result = subprocess.run(
            [
                str(ps / "powershell.exe"),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _PREFIX + command,
            ],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=system,
            env={
                "SystemRoot": str(system.parent),
                "WINDIR": str(system.parent),
                "PATH": str(system),
                "PSModulePath": str(ps / "Modules"),
                **values,
            },
            timeout=15,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode == 0:
            return
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise ProxyError("proxy_route_failed")


@dataclass(frozen=True)
class VerifiedAgy:
    """Capture at the successful agy verification boundary, before a later launch."""

    path: Path
    device: int
    inode: int
    size: int
    modified_ns: int

    @classmethod
    def capture(cls, path: Path) -> "VerifiedAgy":
        try:
            if (
                not path.is_absolute()
                or path.name.lower() != "agy.exe"
                or path.resolve(strict=True) != path
            ):
                raise ValueError
            for part in (path, *path.parents):
                info = part.lstat()
                if stat.S_ISLNK(info.st_mode) or (
                    getattr(info, "st_file_attributes", 0)
                    & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    raise ValueError
            info = path.stat()
            if stat.S_ISREG(info.st_mode) and info.st_ino:
                return cls(
                    path, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
                )
        except (OSError, ValueError, RuntimeError):
            pass
        raise ProxyError("proxy_helper_invalid")


class WindowsGuard:
    """The launch boundary supplies the currently verified installation identity.

    A changed interface set invalidates the generation. Only after the manager
    fences and drains it can stop remove rules and the next activation reinstall.
    """

    def __init__(
        self,
        verified_executable: Callable[[], VerifiedAgy | None],
        topology: Callable[[], tuple[int | None, dict[int, str]]],
        descendants_reaped: Callable[[], bool],
        group: UUID,
        run: Callable[[str, list[dict[str, str]]], None] = run_rules,
    ):
        self._verified = verified_executable
        self._topology = topology
        self._reaped = descendants_reaped
        self._group = group
        self._run = run
        self._installed: tuple[VerifiedAgy, int, dict[int, str]] | None = None
        self._lock = asyncio.Lock()

    def _snapshot(self) -> tuple[int, dict[int, str]]:
        tun, interfaces = self._topology()
        if (
            type(tun) is not int
            or tun not in interfaces
            or any(
                type(i) is not int or not 0 < i < 2**64 or not _valid_alias(a)
                for i, a in interfaces.items()
            )
            or len({a.casefold() for a in interfaces.values()}) != len(interfaces)
            or len(interfaces) < 2
        ):
            raise ProxyError("proxy_route_failed")
        return tun, interfaces

    def _values(self, path, luid, alias):
        return {
            "AG_GROUP": "AntigravityProxy-" + self._group.hex,
            "AG_RULE": "AntigravityProxy-" + uuid5(self._group, str(luid)).hex,
            "AG_PROGRAM": str(path),
            "AG_ALIAS": alias,
        }

    def _apply(self, path: Path, *, install: bool) -> None:
        identity = VerifiedAgy.capture(path)
        if identity != self._verified():
            raise ProxyError("proxy_helper_invalid")
        tun, interfaces = self._snapshot()
        snapshot = identity, tun, interfaces
        if self._installed is not None and self._installed != snapshot:
            raise ProxyError("proxy_lost")
        rules = [
            self._values(path, luid, alias)
            for luid, alias in sorted(interfaces.items())
            if luid != tun
        ]
        self._run("add" if install and self._installed is None else "check", rules)
        if (
            self._snapshot() != (tun, interfaces)
            or VerifiedAgy.capture(path) != identity
            or self._verified() != identity
        ):
            raise ProxyError("proxy_lost")
        self._installed = snapshot

    async def install(self, executable: Path) -> None:
        async with self._lock:
            await wait_for_cleanup(
                asyncio.create_task(
                    asyncio.to_thread(self._apply, executable, install=True)
                )
            )

    async def reconcile(self) -> None:
        async with self._lock:
            if self._installed:
                await wait_for_cleanup(
                    asyncio.create_task(
                        asyncio.to_thread(
                            self._apply, self._installed[0].path, install=False
                        )
                    )
                )

    async def remove(self) -> None:
        async with self._lock:
            if not self._reaped():
                raise ProxyError("proxy_lost")
            await wait_for_cleanup(
                asyncio.create_task(
                    asyncio.to_thread(
                        self._run,
                        "remove",
                        [{"AG_GROUP": "AntigravityProxy-" + self._group.hex}],
                    )
                )
            )
            self._installed = None
