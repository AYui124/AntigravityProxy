import asyncio
import ctypes as c
import hashlib
import json
import os
import platform
import shutil
import stat
import zipfile
from collections.abc import Awaitable, Callable
from contextlib import AbstractContextManager, contextmanager, nullcontext
from ipaddress import ip_address, ip_network
from pathlib import Path
from tempfile import mkstemp
from threading import Event, Lock
from typing import Literal, Protocol
from uuid import UUID, uuid4

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest, AssetVerifier
from antigravity_proxy.managed_proxy.platforms.base import (
    IPAddress,
    RouteMutation,
    TunnelProcess,
    canonical_ip,
)
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.types import (
    TUN_IPV4,
    TUN_IPV6,
    ProxyError,
    ProxyErrorCode,
)
from antigravity_proxy.managed_proxy.windows_firewall import (
    PinnedUpstream,
    VerifiedAgy,
    WindowsGuard,
    require_no_managed_rules,
    run_rules,
)
from antigravity_proxy.managed_proxy.windows_job import (
    HANDLE,
    U32,
    U64,
    WindowsJob,
    function,
    system_library,
)

TUN_NAME = "AntigravityProxy"
_DNS = ip_address("172.19.0.2")
_PUBLIC = tuple(
    map(
        ip_address,
        ("1.1.1.1", "208.67.222.222", "2001:4860:4860::8888", "2606:4700:4700::1111"),
    )
)
_POLL = 0.2
type Route = tuple[int, str, str, int]


@contextmanager
def _errors(code: ProxyErrorCode):
    try:
        yield
    except (ProxyError, TimeoutError):
        raise
    except Exception:
        raise ProxyError(code) from None


def install_asset(target: Path, asset: Asset, archive: Path | None) -> None:
    """Publish just the locked member from a local embedded archive."""
    with _errors("proxy_helper_invalid"):
        if not target.is_absolute() or target.name != Path(asset.member).name:
            raise ProxyError("proxy_helper_invalid")
        with PrivateRuntimeFiles(target.parent)._lease():
            if os.path.lexists(target):
                AssetVerifier.verify(target, asset)
                return
            if archive is None:
                raise ProxyError("proxy_helper_invalid")
            with archive.open("rb") as stream:
                if (
                    hashlib.file_digest(stream, "sha256").hexdigest()
                    != asset.archive_sha256
                ):
                    raise ProxyError("proxy_helper_invalid")
                stream.seek(0)
                with zipfile.ZipFile(stream) as bundle:
                    fd, name = mkstemp(dir=target.parent)
                    pending = Path(name)
                    try:
                        with (
                            os.fdopen(fd, "wb") as out,
                            bundle.open(asset.member) as member,
                        ):
                            shutil.copyfileobj(member, out)
                            out.flush()
                            os.fsync(out.fileno())
                        AssetVerifier.verify(pending, asset)
                        os.replace(pending, target)
                    finally:
                        pending.unlink(missing_ok=True)
            AssetVerifier.verify(target, asset)


class _SockAddr(c.Union):
    _fields_ = [("raw", c.c_ubyte * 28), ("alignment", U32)]

    @classmethod
    def destination(cls, address: IPAddress, port: int = 0):
        out = cls()
        ipv4 = address.version == 4
        out.raw[:2] = (2 if ipv4 else 23).to_bytes(2, "little")
        out.raw[2:4] = port.to_bytes(2, "big")
        offset = 4 if ipv4 else 8
        out.raw[offset : offset + len(address.packed)] = address.packed
        return out

    def address(self):
        family = int.from_bytes(self.raw[:2], "little")
        if family == 2:
            return ip_address(bytes(self.raw[4:8]))
        if family == 23:
            return ip_address(bytes(self.raw[8:24]))
        raise ProxyError("proxy_route_failed")


class _Prefix(c.Structure):
    _fields_ = [("address", _SockAddr), ("length", c.c_ubyte)]


class _Route(c.Structure):
    _fields_ = [
        ("luid", U64),
        ("index", U32),
        ("prefix", _Prefix),
        ("next_hop", _SockAddr),
        ("site_prefix", c.c_ubyte),
        ("valid", U32),
        ("preferred", U32),
        ("metric", U32),
        ("protocol", U32),
        ("flags", c.c_ubyte * 4),
        ("age", U32),
        ("origin", U32),
    ]


class _RouteTable(c.Structure):
    _fields_ = [("count", U32), ("first", _Route)]


class _SocketAddress(c.Structure):
    _fields_ = [("sockaddr", c.POINTER(_SockAddr)), ("length", c.c_int)]


class _AddressNode(c.Structure):
    pass


_AddressNode._fields_ = [
    ("header", U64),
    ("next", c.POINTER(_AddressNode)),
    ("address", _SocketAddress),
]


class _Adapter(c.Structure):
    pass


_Adapter._fields_ = [
    ("header", U64),
    ("next", c.POINTER(_Adapter)),
    ("name", HANDLE),
    ("unicast", c.POINTER(_AddressNode)),
    ("anycast", HANDLE),
    ("multicast", HANDLE),
    ("dns", c.POINTER(_AddressNode)),
    ("suffix", HANDLE),
    ("description", HANDLE),
    ("alias", c.c_wchar_p),
    ("mac", c.c_ubyte * 8),
    ("mac_size", U32),
    ("flags", U32),
    ("mtu", U32),
    ("kind", U32),
    ("status", U32),
    ("v6index", U32),
    ("zones", U32 * 16),
    ("prefix", HANDLE),
    ("tx", U64),
    ("rx", U64),
    ("wins", HANDLE),
    ("gateway", HANDLE),
    ("ipv4metric", U32),
    ("ipv6metric", U32),
    ("luid", U64),
]


def _addresses(node):
    while node:
        entry = node.contents
        if entry.address.length >= 16:
            yield entry.address.sockaddr.contents.address()
        node = entry.next


class _IpInterfaceIdentity(c.Structure):
    # NotifyIpInterfaceChange supplies the identifying prefix of MIB_IPINTERFACE_ROW.
    _fields_ = [("family", c.c_uint16), ("luid", U64), ("index", U32)]


class WindowsKernel:
    def __init__(self, directory: Path, archives: Path | None = None):
        self.directory = directory
        self.archives = archives
        self._driver = None
        self._notifications: dict[int, object] = {}

    def is_admin(self) -> bool:
        with _errors("proxy_privilege_required"):
            return bool(function(system_library("shell32"), "IsUserAnAdmin", c.c_int)())

    def prepare(self) -> str:
        with _errors("proxy_helper_invalid"):
            manifest = AssetManifest.load()
            helper, driver = (
                manifest.select(component, "win32", platform.machine())
                for component in ("sing-box", "wintun")
            )
            for asset in (helper, driver):
                archive = (
                    self.archives / asset.url.rsplit("/", 1)[1]
                    if self.archives
                    else None
                )
                install_asset(self.directory / Path(asset.member).name, asset, archive)
            # LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
            self._driver = getattr(c, "WinDLL")(
                str(self.directory / "wintun.dll"), use_last_error=True, winmode=0x900
            )
            return helper.version

    def _adapters(self, *, active_only: bool = True):
        api = function(
            system_library("iphlpapi"),
            "GetAdaptersAddresses",
            U32,
            U32,
            U32,
            HANDLE,
            HANDLE,
            c.POINTER(U32),
        )
        size = U32(15000)
        for _ in range(4):
            storage = c.create_string_buffer(size.value)
            result = api(0, 0, None, storage, c.byref(size))
            if result == 0:
                node = c.cast(storage, c.POINTER(_Adapter))
                while node:
                    row = node.contents
                    if not active_only or row.status == 1:  # IfOperStatusUp
                        yield row
                    node = row.next
                return
            if result != 111:  # ERROR_BUFFER_OVERFLOW
                break
        raise ProxyError("proxy_route_failed")

    def notify_interfaces(
        self, notify: Callable[[int | None, int], None]
    ) -> Callable[[], None]:
        api = system_library("iphlpapi")
        callback_type = getattr(c, "WINFUNCTYPE")(
            None, HANDLE, c.POINTER(_IpInterfaceIdentity), c.c_int
        )

        @callback_type
        def callback(context, row, kind):
            if kind != 3:  # MibInitialNotification carries no change.
                notify(row.contents.luid if row else None, kind)

        handle = HANDLE()
        register = function(
            api,
            "NotifyIpInterfaceChange",
            U32,
            c.c_uint16,
            callback_type,
            HANDLE,
            c.c_ubyte,
            c.POINTER(HANDLE),
        )
        if register(0, callback, None, 0, c.byref(handle)) or not handle.value:
            raise ProxyError("proxy_route_failed")
        key = handle.value
        # Hold the function pointer until cancellation joins all native callbacks.
        self._notifications[key] = callback

        def cancel() -> None:
            if function(api, "CancelMibChangeNotify2", U32, HANDLE)(handle):
                raise ProxyError("proxy_route_failed")
            del self._notifications[key]

        return cancel

    def interfaces(self) -> dict[int, str]:
        return {row.luid: row.alias for row in self._adapters()}

    def metrics(self) -> dict[int, tuple[int, int]]:
        return {row.luid: (row.ipv4metric, row.ipv6metric) for row in self._adapters()}

    def name_in_use(self) -> bool:
        return any(
            row.alias.casefold() == TUN_NAME.casefold()
            for row in self._adapters(active_only=False)
        )

    def dns_servers(self, luid: int) -> tuple[IPAddress, ...]:
        for row in self._adapters():
            if row.luid == luid:
                return tuple(_addresses(row.dns))
        return ()

    def tunnel(self) -> int | None:
        for row in self._adapters():
            if row.alias.casefold() == TUN_NAME.casefold():
                if not self._driver:
                    raise ProxyError("proxy_tun_failed")
                adapter = function(
                    self._driver, "WintunOpenAdapter", HANDLE, c.c_wchar_p
                )(TUN_NAME)
                if not adapter:
                    raise ProxyError("proxy_tun_failed")
                try:
                    luid = U64()
                    function(
                        self._driver,
                        "WintunGetAdapterLUID",
                        None,
                        HANDLE,
                        c.POINTER(U64),
                    )(adapter, c.byref(luid))
                    if not luid.value or row.luid != luid.value:
                        raise ProxyError("proxy_tun_failed")
                    if not {TUN_IPV4.ip, TUN_IPV6.ip}.issubset(_addresses(row.unicast)):
                        return None
                    return luid.value
                finally:
                    function(self._driver, "WintunCloseAdapter", None, HANDLE)(adapter)
        return None

    def best_route(self, address: IPAddress, port: int = 0) -> int:
        dest = _SockAddr.destination(canonical_ip(address), port)
        row, source = _Route(), _SockAddr()
        status = function(
            system_library("iphlpapi"),
            "GetBestRoute2",
            U32,
            HANDLE,
            U32,
            HANDLE,
            c.POINTER(_SockAddr),
            U32,
            c.POINTER(_Route),
            c.POINTER(_SockAddr),
        )(None, 0, None, c.byref(dest), 0, c.byref(row), c.byref(source))
        if status or not row.luid:
            raise ProxyError("proxy_route_failed")
        return row.luid

    def routes(self) -> list[Route]:
        api = system_library("iphlpapi")
        table = c.POINTER(_RouteTable)()
        if function(
            api,
            "GetIpForwardTable2",
            U32,
            c.c_uint16,
            c.POINTER(c.POINTER(_RouteTable)),
        )(0, c.byref(table)):
            raise ProxyError("proxy_route_failed")
        try:
            rows = (_Route * table.contents.count).from_address(
                c.addressof(table.contents) + _RouteTable.first.offset
            )
            return [
                (
                    r.luid,
                    f"{r.prefix.address.address()}/{r.prefix.length}",
                    str(r.next_hop.address()),
                    r.metric,
                )
                for r in rows
            ]
        finally:
            function(api, "FreeMibTable", None, HANDLE)(table)


class Job(Protocol):
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...


def _spawn(helper: Path, config: Path) -> Job:
    return WindowsJob.launch(helper, ["run", "-c", str(config)])


async def _lookup(host: str) -> tuple[IPAddress, ...]:
    from antigravity_proxy.managed_proxy.probes import lookup_managed_dns

    return await lookup_managed_dns(host, _DNS)


class _Journal:
    def __init__(self, directory: Path):
        self.private = PrivateRuntimeFiles(directory)
        self.path = directory / "windows-routes.json"

    def read(self) -> tuple[UUID, bool, dict[str, str]] | None:
        with self.private._lease(), _errors("proxy_route_failed"):
            if not os.path.lexists(self.path):
                return None
            info = self.path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size > 65536
                or getattr(info, "st_file_attributes", 0)
                & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise ProxyError("proxy_route_failed")
            group, active, baseline = json.loads(self.path.read_bytes())
            if (
                type(active) is not bool
                or not isinstance(baseline, dict)
                or not baseline
            ):
                raise ProxyError("proxy_route_failed")
            for luid, digest in baseline.items():
                if not (
                    str(int(luid)) == luid
                    and 0 < int(luid) < 2**64
                    and len(digest) == 64
                    and bytes.fromhex(digest).hex() == digest
                ):
                    raise ProxyError("proxy_route_failed")
            return UUID(hex=group), active, baseline

    def write(self, group: UUID, active: bool, baseline: dict[str, str]) -> None:
        with self.private._lease(), _errors("proxy_route_failed"):
            fd, name = mkstemp(dir=self.path.parent)
            try:
                with os.fdopen(fd, "wb") as out:
                    out.write(json.dumps([group.hex, active, baseline]).encode())
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(name, self.path)
            finally:
                Path(name).unlink(missing_ok=True)


def _baseline(
    interfaces: dict[int, str], rows: list[Route], metrics: dict[int, tuple[int, int]]
) -> dict[str, str]:
    # Include defaults, more-specific routes, next hops and metrics. A missing
    # physical interface loses its routes independently of helper teardown.
    return {
        str(luid): hashlib.sha256(
            json.dumps(
                [metrics[luid], sorted(row[1:] for row in rows if row[0] == luid)]
            ).encode()
        ).hexdigest()
        for luid in interfaces
    }


def _direct_destinations(rows: list[Route], upstream_ips: tuple[IPAddress, ...]):
    yield from upstream_ips
    for _, prefix, gateway, _ in rows:
        network = ip_network(prefix)
        next_hop = ip_address(gateway)
        if not next_hop.is_unspecified and not next_hop.is_link_local:
            yield next_hop
        # One on-link host from each actual management subnet. Scope IDs are
        # compulsory on IPv6 link-local destinations with multiple interfaces.
        if (
            network.is_private
            and not network.is_link_local
            and not network.is_multicast
            and not network.is_reserved
            and not network.network_address.is_unspecified
        ):
            yield (
                next(network.hosts())
                if network.num_addresses > 1
                else network.network_address
            )


class _Process:
    def __init__(
        self,
        job: Job,
        platform: "WindowsTunnelPlatform",
        pins: dict[IPAddress, int],
        physical: dict[int, str],
        defaults: set[int],
    ):
        self.job = job
        self.platform = platform
        self.kernel = platform.kernel
        self.pins = pins
        self.physical = physical
        self.defaults = defaults
        self.interface: int | None = None
        self.reaped = False
        self._changed = asyncio.Event()
        self.invalidated = Event()
        self._notification_lock = Lock()
        self._startup_interfaces: set[int] = set()

    def _topology(self):
        current = self.kernel.interfaces()
        if self.interface is not None and current.pop(self.interface, None) != TUN_NAME:
            return False
        return self.physical == current

    async def wait(self) -> int:
        # The manager fences on completion of this future. Never change a rule
        # in the thread observing loss or during the live generation.
        loop = asyncio.get_running_loop()

        def wake(luid: int | None, kind: int) -> None:
            # Record before waking the event loop. Identical end snapshots
            # cannot erase an intervening add, delete or parameter change.
            with self._notification_lock:
                if (
                    self.interface is None
                    and luid
                    and luid not in self.physical
                    and kind in (0, 1)
                ):
                    # Creating/configuring the helper's own Wintun is expected.
                    # Keep every candidate until its native identity is proven.
                    self._startup_interfaces.add(luid)
                else:
                    self.invalidated.set()
            loop.call_soon_threadsafe(self._changed.set)

        cancel = self.kernel.notify_interfaces(wake)
        try:
            while True:
                self._changed.clear()
                if self.invalidated.is_set():
                    return 1
                code = await asyncio.to_thread(self.job.poll)
                if code is not None:
                    return code
                if self.interface is not None and not await asyncio.to_thread(
                    self._topology
                ):
                    return 1
                # Also sample job exit and alias-only changes without IP events.
                try:
                    await asyncio.wait_for(self._changed.wait(), _POLL)
                except TimeoutError:
                    pass
        finally:
            await asyncio.to_thread(cancel)

    def _check(self, initial=False):
        with _errors("proxy_tun_failed"):
            if self.invalidated.is_set() or self.job.poll() is not None:
                raise ProxyError("proxy_lost")
            tun = self.kernel.tunnel()
            if initial and tun is None:
                return False
            if tun is None or (self.interface is not None and self.interface != tun):
                raise ProxyError("proxy_tun_failed")
            for dest, direct in self.pins.items():
                if direct == tun or self.kernel.best_route(dest) != direct:
                    raise ProxyError("proxy_route_failed")
            for public in _PUBLIC:
                if (
                    public.version in self.defaults
                    and public not in self.pins
                    and self.kernel.best_route(public) != tun
                ):
                    if initial:
                        return False
                    raise ProxyError("proxy_route_failed")
            with self._notification_lock:
                if self._startup_interfaces - {tun}:
                    self.invalidated.set()
                self._startup_interfaces.clear()
                self.interface = tun
            if self.invalidated.is_set() or not self._topology():
                raise ProxyError("proxy_lost")
            return True

    async def wait_ready(self) -> None:
        while not await asyncio.to_thread(self._check, True):
            await asyncio.sleep(_POLL)

    async def verify_guard(self) -> None:
        path = self.platform.verified_executable()
        if path is not None:
            await self.platform.guard.install(path.path)
        else:
            await self.platform.guard.reconcile()

    async def check_ready(self) -> None:
        await asyncio.to_thread(self._check)

    async def terminate(self) -> None:
        if not self.reaped:
            if not self.platform.descendants_reaped():
                raise ProxyError("proxy_lost")
            await asyncio.to_thread(self.job.terminate)
            self.reaped = True
            self._changed.set()
            self.platform._release_owner()


class WindowsTunnelPlatform:
    name: Literal["win32"] = "win32"

    def __init__(
        self,
        asset_directory: Path,
        state_directory: Path,
        *,
        verified_executable: Callable[[], VerifiedAgy | None],
        descendants_reaped: Callable[[], bool],
        archives: Path | None = None,
        kernel: WindowsKernel | None = None,
        spawn: Callable[[Path, Path], Job] = _spawn,
        firewall: Callable[[str, list[dict[str, str]]], None] = run_rules,
        lookup: Callable[[str], Awaitable[tuple[IPAddress, ...]]] = _lookup,
    ):
        self.kernel = kernel or WindowsKernel(asset_directory, archives)
        self._helper = asset_directory / "sing-box.exe"
        self._journal = _Journal(state_directory)
        self._owner_files = PrivateRuntimeFiles(
            state_directory.with_name(state_directory.name + "-owner")
        )
        self._owner: AbstractContextManager[None] | None = None
        self._group: UUID | None = None
        self.verified_executable = verified_executable
        self.descendants_reaped = descendants_reaped
        self._firewall = firewall
        self._spawn = spawn
        self._lookup = lookup
        self._process: _Process | None = None
        self._creation: asyncio.Task[Job] | None = None
        self._transferred = False
        self._guard: WindowsGuard | None = None
        self._upstream: PinnedUpstream | None = None

    @property
    def guard(self) -> WindowsGuard:
        if self._guard is None:
            raise ProxyError("proxy_lost")
        return self._guard

    def _make_guard(self, group: UUID):
        def upstream() -> PinnedUpstream:
            if self._upstream is None or self._group != group:
                raise ProxyError("proxy_lost")
            return self._upstream

        return WindowsGuard(
            self.verified_executable,
            self._topology_for_guard,
            lambda: (
                self.descendants_reaped()
                and (self._process is None or self._process.reaped)
            ),
            group,
            self._firewall,
            upstream=upstream,
        )

    def _claim_owner(self) -> None:
        if self._owner is None:
            lease = self._owner_files._lease()
            try:
                lease.__enter__()
            except ProxyError:
                raise ProxyError("proxy_route_failed") from None
            self._owner = lease

    def _release_owner(self) -> None:
        if self._owner is not None:
            self._owner.__exit__(None, None, None)
            self._owner = None

    def _topology_for_guard(self):
        process = self._process
        if (
            not process
            or process.reaped
            or process.invalidated.is_set()
            or not process.interface
            or self.kernel.tunnel() != process.interface
        ):
            raise ProxyError("proxy_lost")
        interfaces = self.kernel.interfaces()
        if interfaces != process.physical | {process.interface: TUN_NAME}:
            raise ProxyError("proxy_lost")
        return process.interface, interfaces

    def _capture(self):
        interfaces = self.kernel.interfaces()
        if not interfaces or self.kernel.name_in_use():
            raise ProxyError("proxy_route_failed")
        rows = self.kernel.routes()
        for _, prefix, _, _ in rows:
            network = ip_network(prefix)
            reserved = TUN_IPV4.network if network.version == 4 else TUN_IPV6.network
            if network.subnet_of(reserved):  # type: ignore[arg-type]
                raise ProxyError("proxy_route_failed")
        if not any(
            ip_network(prefix).prefixlen == 0 and luid in interfaces
            for luid, prefix, _, _ in rows
        ):
            raise ProxyError("proxy_route_failed")
        return interfaces, rows, _baseline(interfaces, rows, self.kernel.metrics())

    async def preflight(self) -> str:
        if not await asyncio.to_thread(self.kernel.is_admin):
            raise ProxyError("proxy_privilege_required")
        version = await asyncio.to_thread(self.kernel.prepare)
        with _errors("proxy_route_failed"), self._owner_files._lease():
            previous = self._journal.read()
            if previous and previous[1]:
                raise ProxyError("proxy_route_failed")
            _, _, baseline = await asyncio.to_thread(self._capture)
            group = uuid4()
            self._journal.write(group, False, baseline)
            self._guard = self._make_guard(group)
            self._group = group
        return version

    async def prove_no_route_ownership(self) -> None:
        with _errors("proxy_route_failed"), self._owner_files._lease():
            previous = self._journal.read()
            if (
                self._process is not None
                or self._creation is not None
                or (previous is not None and previous[1])
            ):
                raise ProxyError("proxy_route_failed")
            await asyncio.to_thread(self._capture)
            await asyncio.to_thread(require_no_managed_rules)

    async def start(
        self,
        path: Path,
        upstream_ips: tuple[IPAddress, ...],
        claim: Callable[[TunnelProcess], None],
        *,
        upstream_port: int,
        route_mutation: RouteMutation = nullcontext,
    ) -> None:
        if not path.is_absolute() or not self._helper.is_absolute() or not upstream_ips:
            raise ProxyError("proxy_helper_invalid")
        if self._process or self._creation or not self._guard:
            raise ProxyError("proxy_tun_failed")
        endpoint = PinnedUpstream(upstream_ips, upstream_port)
        await asyncio.to_thread(self.kernel.prepare)
        async with route_mutation():
            with _errors("proxy_route_failed"):
                self._claim_owner()
                previous = self._journal.read()
                if previous is None or previous[1] or previous[0] != self._group:
                    raise ProxyError("proxy_route_failed")
                physical, rows, baseline = await asyncio.to_thread(self._capture)
                pins = {
                    dest: await asyncio.to_thread(self.kernel.best_route, dest)
                    for dest in dict.fromkeys(_direct_destinations(rows, upstream_ips))
                }
                self._journal.write(previous[0], True, baseline)
                self._upstream = endpoint
            self._creation = asyncio.create_task(
                asyncio.to_thread(self._spawn, self._helper, path)
            )
            with _errors("proxy_tun_failed"):
                job = await asyncio.shield(self._creation)
                defaults: set[int] = {
                    ip_network(prefix).version
                    for luid, prefix, _, _ in rows
                    if luid in physical and ip_network(prefix).prefixlen == 0
                }
                self._process = _Process(job, self, pins, physical, defaults)
                self._creation = None
                claim(self._process)
                self._transferred = True

    async def route_probe(self, address: IPAddress, port: int) -> None:
        process = self._process
        if process is None or process.interface is None or not 0 < port < 65536:
            raise ProxyError("proxy_route_failed")
        with _errors("proxy_route_failed"):
            for service in (0, port):
                if (
                    await asyncio.to_thread(self.kernel.best_route, address, service)
                    != process.interface
                ):
                    raise ProxyError("proxy_route_failed")

    async def dns_probe(self, hostname: str) -> tuple[IPAddress, ...]:
        try:

            async def evidence():
                process = self._process
                if not process or process.interface is None:
                    raise ProxyError("proxy_dns_failed")
                servers = await asyncio.to_thread(
                    self.kernel.dns_servers, process.interface
                )
                if _DNS not in servers:
                    raise ProxyError("proxy_dns_failed")
                for server in servers:
                    await self.route_probe(server, 53)

            await evidence()
            answers = await self._lookup(hostname)
            await evidence()
            if answers:
                return answers
        except TimeoutError:
            raise
        except Exception:
            pass
        raise ProxyError("proxy_dns_failed")

    async def stop(self) -> None:
        self._claim_owner()
        try:
            await self._restore()
        finally:
            if self._creation is None and (not self._process or self._process.reaped):
                self._release_owner()

    async def _restore(self) -> None:
        with _errors("proxy_route_failed"):
            if self._creation is not None:
                try:
                    job = await asyncio.shield(self._creation)
                except (ProxyError, OSError):
                    # Atomic job creation either installed ownership or failed.
                    pass
                else:
                    self._process = _Process(job, self, {}, {}, set())
                self._creation = None
            process = self._process
            if process and not self._transferred:
                await process.terminate()
            if (process and not process.reaped) or not self.descendants_reaped():
                raise ProxyError("proxy_lost")
            self._claim_owner()
            previous = self._journal.read()
            if previous is None:
                raise ProxyError("proxy_route_failed")
            group, active, baseline = previous
            if self._group is not None and group != self._group:
                raise ProxyError("proxy_route_failed")
            if active:
                # The job owns the adapter. Windows removes its routes on job
                # exit. Require the adapter to disappear and surviving physical
                # FIBs to match before discharging the durable obligation.
                _, _, current = await asyncio.to_thread(self._capture)
                if any(
                    current[k] != baseline[k] for k in current.keys() & baseline.keys()
                ):
                    raise ProxyError("proxy_route_failed")
                guard = self._guard or self._make_guard(group)
                await guard.remove()
                self._journal.write(group, False, current)
            self._guard = self._process = None
            self._upstream = None
            self._transferred = False
