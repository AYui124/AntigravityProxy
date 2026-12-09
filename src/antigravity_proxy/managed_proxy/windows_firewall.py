import asyncio
import ctypes as c
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path, PureWindowsPath
from typing import TypedDict
from uuid import UUID

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.managed_proxy.platforms.base import IPAddress, canonical_ip
from antigravity_proxy.managed_proxy.types import TUN_IPV4, TUN_IPV6, ProxyError
from antigravity_proxy.managed_proxy.windows_job import (
    HANDLE,
    U32,
    function,
    system_directory,
    system_library,
)

_ID = re.compile(r"AntigravityProxy-[a-f0-9]{32}")
_PREFIX = (
    "$ErrorActionPreference='Stop'; "
    "Import-Module (Join-Path $PSHOME 'Modules\\NetSecurity\\NetSecurity.psd1'); "
)


class _Filter(TypedDict):
    Key: str
    Protocols: tuple[int, ...]
    Action: str
    Addresses: tuple[str, ...]
    Ports: tuple[str, ...]


def _span(low: object, high: object) -> str:
    return str(low) if low == high else f"{low}-{high}"


@dataclass(frozen=True)
class PinnedUpstream:
    addresses: tuple[IPAddress, ...]
    port: int

    def __post_init__(self) -> None:
        if (
            type(self.port) is not int
            or not 1 <= self.port <= 65535
            or not self.addresses
        ):
            raise ProxyError("proxy_configuration_error")
        canonical = []
        for address in self.addresses:
            if not isinstance(address, (IPv4Address, IPv6Address)) or (
                isinstance(address, IPv6Address) and address.scope_id
            ):
                raise ProxyError("proxy_configuration_error")
            value = canonical_ip(address)
            if (
                value.is_unspecified
                or value.is_multicast
                or value in TUN_IPV4.network
                or value in TUN_IPV6.network
                or value == IPv4Address(0xFFFFFFFF)
            ):
                raise ProxyError("proxy_configuration_error")
            canonical.append(value)
        object.__setattr__(
            self,
            "addresses",
            tuple(sorted(set(canonical), key=lambda a: (a.version, int(a)))),
        )

    def filters(self) -> tuple[_Filter, ...]:
        # Windows block rules win over allows. These four disjoint sets cover
        # both families, the entire TCP port field and every other IP protocol.
        others = []
        for family in (IPv4Address, IPv6Address):
            end = (1 << (32 if family is IPv4Address else 128)) - 1
            first = 0
            for address in self.addresses:
                if isinstance(address, family):
                    if first < int(address):
                        others.append(_span(family(first), family(int(address) - 1)))
                    first = int(address) + 1
            if first <= end:
                others.append(_span(family(first), family(end)))
        pins = tuple(map(str, self.addresses))
        ports = [_span(0, self.port - 1)]
        if self.port < 65535:
            ports.append(_span(self.port + 1, 65535))
        any_value = ("Any",)
        return (
            _Filter(
                Key="other-protocol",
                Protocols=tuple(p for p in range(256) if p != 6),
                Action="Block",
                Addresses=any_value,
                Ports=any_value,
            ),
            _Filter(
                Key="other-address",
                Protocols=(6,),
                Action="Block",
                Addresses=tuple(others),
                Ports=any_value,
            ),
            _Filter(
                Key="other-port",
                Protocols=(6,),
                Action="Block",
                Addresses=pins,
                Ports=tuple(ports),
            ),
            _Filter(
                Key="upstream",
                Protocols=(6,),
                Action="Allow",
                Addresses=pins,
                Ports=(str(self.port),),
            ),
        )


def policy_script() -> str:
    return Path(__file__).with_name("windows_firewall.ps1").read_text(encoding="utf-8")


def _valid_alias(alias: str) -> bool:
    return (
        isinstance(alias, str)
        and alias == alias.strip()
        and alias.casefold() != "any"
        and bool(re.fullmatch(r"[\w(][\w .()#-]{0,254}", alias))
    )


def require_no_managed_rules() -> None:
    _invoke_policy(
        "foreach ($store in @('ActiveStore', 'PersistentStore')) { "
        "if (Get-NetFirewallRule -PolicyStore $store | "
        "Where-Object { $_.Group -match '^AntigravityProxy-[a-f0-9]{32}$' }) "
        "{ exit 1 } }",
        {},
        timeout=30,
    )


def run_rules(operation: str, rules: list[dict[str, str]]) -> None:
    if not rules or operation not in {"add", "check", "remove"}:
        raise ProxyError("proxy_route_failed")
    group = rules[0].get("AG_GROUP", "")
    if not _ID.fullmatch(group):
        raise ProxyError("proxy_route_failed")
    values = {"AG_GROUP": group, "AG_OPERATION": operation}
    if operation == "remove":
        if rules != [{"AG_GROUP": group}]:
            raise ProxyError("proxy_route_failed")
    else:
        first_rule = rules[0]
        required = {"AG_GROUP", "AG_ALIAS", "AG_PROGRAM", "AG_PINS", "AG_PORT"}
        if any(
            row.keys() != required
            or not _valid_alias(row["AG_ALIAS"])
            or any(row[key] != first_rule[key] for key in required - {"AG_ALIAS"})
            for row in rules
        ):
            raise ProxyError("proxy_route_failed")
        path = PureWindowsPath(first_rule["AG_PROGRAM"])
        if (
            not path.is_absolute()
            or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or path.name.lower() != "agy.exe"
            or ".." in path.parts
            or any(re.search(r'[\x00-\x1f%:*?"<>|\[\]`]', p) for p in path.parts[1:])
        ):
            raise ProxyError("proxy_route_failed")
        try:
            port = int(first_rule["AG_PORT"])
            upstream = PinnedUpstream(
                tuple(map(ip_address, first_rule["AG_PINS"].split(","))), port
            )
        except (ValueError, TypeError):
            raise ProxyError("proxy_route_failed") from None
        values["AG_PROGRAM"] = str(path)
        values["AG_POLICY"] = json.dumps(
            {
                "Aliases": [row["AG_ALIAS"] for row in rules],
                "Filters": upstream.filters(),
            },
            separators=(",", ":"),
        )
        if len(values["AG_POLICY"]) >= 32000:
            raise ProxyError("proxy_route_failed")
    _invoke_policy(
        policy_script() + "\nInvoke-ManagedPolicy",
        values,
        timeout=180 if operation == "add" else 30,
    )


def _invoke_policy(script: str, values: dict[str, str], *, timeout: int) -> None:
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
                _PREFIX + script,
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
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode == 0:
            return
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise ProxyError("proxy_route_failed")


class _FileAttributeTagInfo(c.Structure):
    _fields_ = [("attributes", U32), ("tag", U32)]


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

    @contextmanager
    def pin_for_spawn(self, entrypoint: Path) -> Iterator[None]:
        """Hold the canonical file and every binding used by the selected name."""
        kernel = system_library("kernel32")
        open_path = function(
            kernel,
            "CreateFileW",
            HANDLE,
            c.c_wchar_p,
            U32,
            U32,
            HANDLE,
            U32,
            U32,
            HANDLE,
        )
        close = function(kernel, "CloseHandle", c.c_int, HANDLE)
        get_info = function(
            kernel,
            "GetFileInformationByHandleEx",
            c.c_int,
            HANDLE,
            c.c_int,
            HANDLE,
            U32,
        )
        with ExitStack() as pins:
            ordinary: set[str] = set()

            def pin_chain(path: Path) -> Path:
                # Win32 collapses dot components in DOS paths before it opens them.
                path = Path(os.path.normpath(path))
                # Windows permits up to 63 reparse substitutions per path.
                for _ in range(64):
                    for part in (*reversed(path.parents), path):
                        name = str(part)
                        if name in ordinary:
                            continue
                        # FILE_READ_DATA | READ_ATTRIBUTES participates in share
                        # checks. Share only reads on the reparse object itself.
                        # OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
                        handle = open_path(name, 0x81, 1, None, 3, 0x02200000, None)
                        if handle == HANDLE(-1).value:
                            raise ProxyError("proxy_helper_invalid")
                        pins.callback(close, handle)
                        info = _FileAttributeTagInfo()
                        if not get_info(handle, 9, c.byref(info), c.sizeof(info)):
                            raise ProxyError("proxy_helper_invalid")
                        if info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                            # Restart at the substitution target. Following the
                            # next raw prefix directly could skip another junction.
                            target = part.parent / part.readlink()
                            path = Path(
                                os.path.normpath(target / path.relative_to(part))
                            )
                            break
                        ordinary.add(name)
                    else:
                        return path
                raise ProxyError("proxy_helper_invalid")

            try:
                pin_chain(self.path)
                target = pin_chain(entrypoint)
                if (
                    VerifiedAgy.capture(self.path) != self
                    or not target.samefile(self.path)
                    or not entrypoint.samefile(self.path)
                ):
                    raise ProxyError("proxy_helper_invalid")
            except (OSError, RuntimeError, ValueError):
                raise ProxyError("proxy_helper_invalid") from None
            yield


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
        *,
        upstream: Callable[[], PinnedUpstream],
    ):
        self._verified = verified_executable
        self._topology = topology
        self._reaped = descendants_reaped
        self._group = group
        self._upstream = upstream
        self._run = run
        self._installed: (
            tuple[VerifiedAgy, int, dict[int, str], PinnedUpstream] | None
        ) = None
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

    def _values(self, path, alias, upstream):
        return {
            "AG_GROUP": "AntigravityProxy-" + self._group.hex,
            "AG_PINS": ",".join(map(str, upstream.addresses)),
            "AG_PORT": str(upstream.port),
            "AG_PROGRAM": str(path),
            "AG_ALIAS": alias,
        }

    def _apply(self, path: Path, *, install: bool) -> None:
        identity = VerifiedAgy.capture(path)
        if identity != self._verified():
            raise ProxyError("proxy_helper_invalid")
        tun, interfaces = self._snapshot()
        upstream = self._upstream()
        snapshot = identity, tun, interfaces, upstream
        if self._installed is not None and self._installed != snapshot:
            raise ProxyError("proxy_lost")
        rules = [
            self._values(path, alias, upstream)
            for luid, alias in sorted(interfaces.items())
            if luid != tun
        ]
        self._run("add" if install and self._installed is None else "check", rules)
        if (
            self._snapshot() != (tun, interfaces)
            or VerifiedAgy.capture(path) != identity
            or self._upstream() != upstream
            or self._verified() != identity
        ):
            raise ProxyError("proxy_lost")
        if install:
            self._installed = snapshot

    async def install(self, executable: Path) -> None:
        async with self._lock:
            if self._installed is not None:
                # Cancelling a read-only ActiveStore check must not delay the
                # manager's lease drain when native interface loss arrives.
                await asyncio.to_thread(self._apply, executable, install=False)
                return
            await wait_for_cleanup(
                asyncio.create_task(
                    asyncio.to_thread(self._apply, executable, install=True)
                )
            )

    async def reconcile(self) -> None:
        async with self._lock:
            if self._installed:
                await asyncio.to_thread(
                    self._apply, self._installed[0].path, install=False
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
