"""Linux namespace inspection and lifecycle of the pinned sing-box child."""

import asyncio
import hashlib
import json
import os
import platform
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import asdict, dataclass
from ipaddress import (
    IPv4Network,
    IPv6Network,
    collapse_addresses,
    ip_address,
    ip_network,
)
from pathlib import Path
from tempfile import mkstemp
from typing import Literal, Protocol

from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier
from antigravity_proxy.managed_proxy.platforms.base import (
    IPAddress,
    RouteMutation,
    TunnelProcess,
    canonical_ip,
)
from antigravity_proxy.managed_proxy.probes import (
    lookup_managed_dns,
    private_transport_logs,
)
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.sing_box import (
    MANAGEMENT_NETWORKS,
    management_bypass,
)
from antigravity_proxy.managed_proxy.types import (
    TUN_IPV4,
    TUN_IPV6,
    ProxyError,
    ProxyErrorCode,
)

_DNS = ip_address("8.8.8.8")
# These documentation addresses are used only by local FIB lookups. Each
# family has more candidates than the native helper can pin as upstreams.
_DEFAULT_ROUTE_SENTINELS: tuple[tuple[IPAddress, ...], ...] = (
    tuple(IPv4Network("192.0.2.128/25").hosts()),
    tuple(IPv6Network("2001:db8:2022::/121").hosts()),
)
_RESOLV_CONF = Path("/etc/resolv.conf")
_TERM_SECONDS = 3.0
_POLL = 0.05
_ROUTE_POLL = 0.25
_NET_ADMIN = 1 << 12
_GUARD_TABLE = "antigravity_proxy"
_MANAGED_ROUTE_TABLE = 2022
_DEFAULT_NETWORKS = (
    (socket.AF_INET, IPv4Network("0.0.0.0/0")),
    (socket.AF_INET6, IPv6Network("::/0")),
)
TUN_NAME = "agp-tun"


def check_resolvers(addresses: tuple[IPAddress, ...]) -> None:
    bypass = tuple(map(ip_network, MANAGEMENT_NETWORKS))
    if not addresses or any(
        address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or any(address in net for net in bypass)
        for address in map(canonical_ip, addresses)
    ):
        raise ProxyError("proxy_dns_failed")


def routable_nameservers(kernel: "LinuxKernel") -> tuple[IPAddress, ...]:
    addresses = tuple(dict.fromkeys(map(canonical_ip, kernel.nameservers())))
    check_resolvers(addresses)
    loopback = socket.if_nametoindex("lo")
    for address in addresses:
        for protocol in (socket.IPPROTO_UDP, socket.IPPROTO_TCP):
            if kernel.route(address, protocol=protocol, port=53) in (None, loopback):
                raise ProxyError("proxy_dns_failed")
    return addresses


def verify_docker_environment(
    kernel: "LinuxKernel", helper: Path, version: str
) -> tuple[IPAddress, ...]:
    with _native_error("proxy_privilege_required"):
        flags = os.statvfs(helper).f_flag  # type: ignore[attr-defined]
        if flags & os.ST_NOSUID or not flags & os.ST_RDONLY:  # type: ignore[attr-defined]
            raise ProxyError("proxy_privilege_required")
    with _native_error("proxy_route_failed"):
        subprocess.run(
            [helper.with_name("managed-egress"), "verify-namespace"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=3,
            check=True,
            env={},
        )
    try:
        result = subprocess.run(
            [helper, "version"], capture_output=True, timeout=5, check=True
        )
    except PermissionError:
        raise ProxyError("proxy_privilege_required") from None
    except (OSError, subprocess.SubprocessError):
        raise ProxyError("proxy_helper_invalid") from None
    if f"sing-box version {version}".encode() not in result.stdout.splitlines():
        raise ProxyError("proxy_helper_invalid")
    # Provisioning is local inspection. Managed DNS is tested over the TUN.
    return routable_nameservers(kernel)


@contextmanager
def _native_error(code: ProxyErrorCode) -> Iterator[None]:
    try:
        yield
    except (TimeoutError, ProxyError):
        raise
    except Exception:
        raise ProxyError(code) from None


def check_privileges(
    mode: int, device: tuple[int, int], status: str, caps: bytes, uid: int
) -> None:
    if not stat.S_ISCHR(mode) or device != (10, 200):
        raise ProxyError("proxy_tun_failed")
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    try:
        bounded = int(fields["CapBnd"], 16) & _NET_ADMIN
        # A saved or real root ID can restore effective root after this check.
        ids = [int(value) for value in fields["Uid"].split()]
        if (
            len(ids) != 4
            or uid != ids[1]
            or 0 in ids
            or any(
                int(fields[name], 16) & _NET_ADMIN
                for name in ("CapEff", "CapPrm", "CapAmb")
            )
        ):
            raise ProxyError("proxy_privilege_required")
        if bounded and int(fields["NoNewPrivs"]) == 0 and len(caps) in (20, 24):
            magic, permitted = struct.unpack_from("<II", caps)
            if (magic, len(caps)) in ((0x02000001, 20), (0x03000001, 24)):
                if permitted & _NET_ADMIN:
                    return
    except (ValueError, KeyError):
        pass
    raise ProxyError("proxy_privilege_required")


@contextmanager
def _netlink():
    # Filter at the actual emitting loggers, before propagation to any handler.
    with private_transport_logs(
        "pyroute2",
        "pyroute2.netlink",
        "pyroute2.netlink.core",
        "pyroute2.netlink.nlsocket",
        "pyroute2.netlink.rtnl.ifinfmsg",
        "pyroute2.iproute.linux",
        "pyroute2.process",
        "asyncio",
    ):
        from pyroute2 import IPRoute  # type: ignore[import-untyped,import-not-found]

        with IPRoute() as ipr:
            yield ipr


def _transport_route(ipr, address: IPAddress, protocol: int, port: int):
    from pyroute2.netlink import NLM_F_REQUEST  # type: ignore[import-not-found]
    from pyroute2.netlink.rtnl import RTM_GETROUTE  # type: ignore[import-not-found]
    from pyroute2.netlink.rtnl.rtmsg import rtmsg  # type: ignore[import-not-found]

    class FlowRoute(rtmsg):
        # Linux uapi/rtnetlink.h RTA 24..29. The pinned pyroute2 map ends
        # at RTA_EXPIRES (23); plain route("get") drops protocol/port attrs.
        nla_map = rtmsg.nla_map[:24] + (
            ("RTA_PAD", "none"),
            ("RTA_UID", "uint32"),
            ("RTA_TTL_PROPAGATE", "uint8"),
            ("RTA_IP_PROTO", "uint8"),
            ("RTA_SPORT", "be16"),
            ("RTA_DPORT", "be16"),
        )

    request = FlowRoute()
    # pyroute2 caches compiled NLA maps on the class; rtmsg may already
    # have compiled its shorter map during an earlier route dump.
    request.compile_nla_table()
    request["family"] = socket.AF_INET if address.version == 4 else socket.AF_INET6
    request["dst_len"] = address.max_prefixlen
    request["attrs"] = [
        ("RTA_DST", str(address)),
        ("RTA_IP_PROTO", protocol),
        ("RTA_DPORT", port),
    ]
    return tuple(ipr.nlm_request(request, RTM_GETROUTE, NLM_F_REQUEST))


class LinuxKernel:
    def nameservers(self) -> tuple[IPAddress, ...]:
        addresses = []
        try:
            for line in _RESOLV_CONF.read_text().splitlines():
                fields = line.partition("#")[0].partition(";")[0].split()
                if fields[:1] == ["nameserver"]:
                    if len(fields) != 2:
                        raise ValueError
                    addresses.append(canonical_ip(ip_address(fields[1])))
        except (OSError, ValueError):
            raise ProxyError("proxy_dns_failed") from None
        if not addresses:
            # glibc defaults to the local machine when there are no entries.
            raise ProxyError("proxy_dns_failed")
        return tuple(addresses)

    def verify(self, helper: Path) -> str:
        if sys.platform != "linux" or not helper.is_absolute():
            raise ProxyError("proxy_helper_invalid")
        asset = AssetManifest.load().select("sing-box", "linux", platform.machine())
        AssetVerifier.verify(helper, asset)
        try:
            fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
            finally:
                os.close(fd)
        except (FileNotFoundError, PermissionError):
            raise ProxyError("proxy_privilege_required") from None
        except OSError:
            raise ProxyError("proxy_tun_failed") from None
        try:
            status = Path("/proc/self/status").read_text()
            caps = b""
            with suppress(OSError):
                caps = os.getxattr(helper, "security.capability", follow_symlinks=False)
            check_privileges(
                info.st_mode,
                (os.major(info.st_rdev), os.minor(info.st_rdev)),
                status,
                caps,
                os.geteuid(),
            )
        except OSError:
            raise ProxyError("proxy_privilege_required") from None
        return asset.version

    def namespace(self) -> str:
        info = Path("/proc/self/ns/net").stat()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return f"{boot}:{info.st_dev}:{info.st_ino}"

    def tunnel(self) -> int | None:
        with _netlink() as ipr:
            interfaces: list[set[int]] = []
            for address in (TUN_IPV4, TUN_IPV6):
                interfaces.append(
                    {
                        row["index"]
                        for row in ipr.get_addr()
                        if row.get_attr("IFA_ADDRESS") == str(address.ip)
                        and row["prefixlen"] == address.network.prefixlen
                    }
                )
            indices = interfaces[0] & interfaces[1]
            if len(indices) == 1:
                index = indices.pop()
                for link in ipr.get_links(index):
                    info = link.get_attr("IFLA_LINKINFO")
                    if (
                        link["flags"] & 1
                        and link.get_attr("IFLA_IFNAME") == TUN_NAME
                        and info
                        and info.get_attr("IFLA_INFO_KIND") == "tun"
                    ):
                        return index
        return None

    def route(
        self, address: IPAddress, *, protocol: int | None = None, port: int = 0
    ) -> int | None:
        address = canonical_ip(address)
        with _netlink() as ipr:
            if protocol is None:
                rows = tuple(ipr.route("get", dst=str(address)))
            else:
                rows = _transport_route(ipr, address, protocol, port)
            if len(rows) == 1 and rows[0]["type"] in (1, 2):  # unicast or local
                index = rows[0].get_attr("RTA_OIF")
                if isinstance(index, int) and index > 0:
                    return index
        return None

    def has_managed_capture(
        self, interface: int, exclusions: tuple[IPv4Network | IPv6Network, ...]
    ) -> bool:
        with _netlink() as ipr:
            for family, default in _DEFAULT_NETWORKS:
                # The pinned sing-tun expands a default minus its exclusions
                # into CIDRs. Their union with those exclusions must fill /0.
                prefixes = [net for net in exclusions if net.version == default.version]
                for row in ipr.get_routes(family=family, table=_MANAGED_ROUTE_TABLE):
                    table = row.get_attr("RTA_TABLE")
                    if (
                        row["table"] if table is None else table
                    ) != _MANAGED_ROUTE_TABLE:
                        continue
                    if (
                        row["type"] != 1  # Unicast
                        or row["src_len"] != 0
                        or row["tos"] != 0
                        or row.get_attr("RTA_OIF") != interface
                        or row.get_attr("RTA_MULTIPATH") is not None
                    ):
                        return False
                    destination, length = row.get_attr("RTA_DST"), row["dst_len"]
                    if destination is None:
                        if length != 0:
                            return False
                        prefixes.append(default)
                    else:
                        prefixes.append(type(default)((destination, length)))
                # The family filter and parser keep this list homogeneous.
                if tuple(collapse_addresses(prefixes)) != (default,):  # type: ignore[type-var]
                    return False
        return True

    def fingerprint(self, *, require_unused: bool = False) -> str:
        # Store a digest of forwarding state. Volatile cache counters, request
        # headers and expiration timers change even in a quiescent namespace.
        records = []
        with _netlink() as ipr:
            if require_unused and ipr.link_lookup(ifname=TUN_NAME):
                raise ProxyError("proxy_route_failed")
            for family in (socket.AF_INET, socket.AF_INET6):
                for kind, dump in (("route", ipr.get_routes), ("rule", ipr.get_rules)):
                    group = []
                    for row in dump(family=family):
                        attrs = [
                            (k, v)
                            for k, v in row["attrs"]
                            if k not in ("RTA_CACHEINFO", "RTA_EXPIRES", "RTA_STATS")
                        ]
                        fixed = {
                            k: v
                            for k, v in row.items()
                            if k not in ("attrs", "header", "event")
                        }
                        if require_unused:
                            fields = dict(attrs)
                            if 9000 <= fields.get(
                                "FRA_PRIORITY", -1
                            ) <= 9010 or _MANAGED_ROUTE_TABLE in (
                                fields.get("RTA_TABLE"),
                                fields.get("FRA_TABLE"),
                                fixed.get("table"),
                            ):
                                # The pinned helper tears down this rule priority
                                # range and owns routing table 2022 on Linux.
                                raise ProxyError("proxy_route_failed")
                        group.append(
                            json.dumps(
                                [kind, fixed, attrs],
                                sort_keys=True,
                                default=str,
                            )
                        )
                    # The kernel visits policy rules in dump order, including
                    # ties in priority. Route dump enumeration can vary.
                    records.extend(sorted(group) if kind == "route" else group)
        return hashlib.sha256(json.dumps(records).encode()).hexdigest()


class ChildGroup(Protocol):
    def status(self) -> int | None: ...
    def group_alive(self) -> bool: ...
    def signal_group(self, force: bool) -> None: ...
    def reap(self) -> int: ...


class _Child:
    def __init__(self, child: subprocess.Popen[bytes]):
        self.child = child

    def status(self) -> int | None:
        if self.child.returncode is not None:
            return self.child.returncode
        if sys.platform != "linux":
            raise ProxyError("proxy_tun_failed")
        # WNOWAIT preserves the PID/PGID until the final group signal, even
        # when the leader exits before its descendants.
        info = os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if info is None:
            return None
        return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status

    def signal_group(self, force: bool) -> None:
        if sys.platform == "linux" and self.child.returncode is None:
            with suppress(ProcessLookupError):
                os.killpg(self.child.pid, signal.SIGKILL if force else signal.SIGTERM)

    def group_alive(self) -> bool:
        if sys.platform == "linux":
            from antigravity_proxy.agy.commands import _group_has_live_members

            return _group_has_live_members(self.child.pid)
        raise ProxyError("proxy_tun_failed")

    def reap(self) -> int:
        return self.child.wait(timeout=1)


def _launch(helper: Path, config: Path) -> ChildGroup:
    child = subprocess.Popen(
        [str(helper), "run", "-c", str(config)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        shell=False,
        env={},
    )
    return _Child(child)


async def _spawn(helper: Path, config: Path) -> ChildGroup:
    return await asyncio.to_thread(_launch, helper, config)


@dataclass(frozen=True)
class _Record:
    namespace: str
    fingerprint: str
    phase: Literal["clean", "pending", "active"]


class _Journal:
    """The SQLite ownership flag survives this journal's final clean checkpoint."""

    def __init__(self, directory: Path):
        self.files = PrivateRuntimeFiles(directory)
        self.path = directory / "namespace.json"

    def read(self) -> _Record | None:
        with self.files._lease():
            try:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                )
                fd = os.open(self.path, flags)
            except FileNotFoundError:
                return None
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 1024:
                    raise ValueError("invalid namespace record")
                fields = json.load(stream)
                # Legacy active records can already own a live native child.
                if fields.keys() == {"namespace", "fingerprint", "active"}:
                    if type(fields["active"]) is not bool:
                        raise ValueError("invalid namespace record")
                    fields["phase"] = "active" if fields.pop("active") else "clean"
                data = _Record(**fields)
            if (
                not isinstance(data.namespace, str)
                or not re.fullmatch(
                    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:\d+:\d+",
                    data.namespace,
                )
                or not isinstance(data.fingerprint, str)
                or not re.fullmatch(r"[0-9a-f]{64}", data.fingerprint)
                or data.phase not in ("clean", "pending", "active")
            ):
                raise ValueError("invalid namespace record")
            return data

    def write(self, record: _Record) -> None:
        with self.files._lease():
            fd, pending = mkstemp(dir=self.path.parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(json.dumps(asdict(record)).encode())
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(pending, self.path)
                if sys.platform == "linux":
                    fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            finally:
                Path(pending).unlink(missing_ok=True)


class LinuxEgressGuard:
    """Use only the container's fixed, file-capability nftables helper."""

    def __init__(self, helper: Path, state_directory: Path):
        self.helper = helper
        self._files = PrivateRuntimeFiles(state_directory)

    def _run(self, *args: str) -> bytes:
        try:
            with self._files._lease() as lease:
                # Recovery cannot inspect and retire the journal while an
                # orphaned helper or its nft exec still owns this descriptor.
                result = subprocess.run(
                    [str(self.helper), *args],
                    capture_output=True,
                    timeout=3,
                    check=True,
                    env={},
                    stdin=subprocess.DEVNULL,
                    pass_fds=(lease,) if sys.platform == "linux" else (),
                )
                return result.stdout
        except Exception:
            raise ProxyError("proxy_route_failed") from None

    def present(self) -> bool:
        with _native_error("proxy_route_failed"):
            tables = json.loads(self._run("inspect"))["nftables"]
            if not isinstance(tables, list):
                raise ProxyError("proxy_route_failed")
            return any(
                item.get("table", {}).get("family") == "inet"
                and item["table"].get("name") == _GUARD_TABLE
                for item in tables
            )

    def install(self, pins: tuple[IPAddress, ...], port: int) -> None:
        self._run(
            "install",
            str(port),
            *map(str, map(canonical_ip, pins)),
            "--management",
            *management_bypass(),
        )

    def remove(self) -> None:
        self._run("remove")


class _Process:
    def __init__(
        self, child: ChildGroup, kernel: LinuxKernel, pins: dict[IPAddress, int]
    ):
        self.child = child
        self.kernel = kernel
        self.pins = pins
        self._route_exclusions = (
            *map(ip_network, management_bypass()),
            *map(ip_network, pins),
        )
        self.interface: int | None = None
        self.target: tuple[IPAddress, int] | None = None
        self.resolvers: tuple[IPAddress, ...] = ()
        self.clean = False
        self.reaped = False

    async def wait(self) -> int:
        loop = asyncio.get_running_loop()
        next_check = loop.time()
        while (status := self.child.status()) is None:
            if self.interface is not None and loop.time() >= next_check:
                try:
                    await self.check_route_admission()
                except ProxyError:
                    return 1
                next_check = loop.time() + _ROUTE_POLL
            await asyncio.sleep(_POLL)
        return status

    def _evidence(self) -> int | None:
        with _native_error("proxy_tun_failed"):
            if self.child.status() is not None:
                raise ProxyError("proxy_lost")
            index = self.kernel.tunnel()
        if index is not None:
            if self.interface is not None and self.interface != index:
                raise ProxyError("proxy_tun_failed")
            with _native_error("proxy_route_failed"):
                for pin, direct in self.pins.items():
                    if direct == index or self.kernel.route(pin) != direct:
                        raise ProxyError("proxy_route_failed")
        return index

    async def wait_ready(self) -> None:
        def prepared_interface() -> int | None:
            index = self._evidence()
            if index is not None and self._capture_is_ready(index):
                return index
            return None

        # The pinned helper adds route partitions and then rules. Start route
        # supervision after both are usable within the manager's deadline.
        while (index := await asyncio.to_thread(prepared_interface)) is None:
            await asyncio.sleep(_POLL)
        self.interface = index

    async def check_ready(self) -> None:
        await asyncio.to_thread(self._check_default_routes)

    def _check_default_routes(self) -> None:
        if self.interface is None or self._evidence() is None:
            raise ProxyError("proxy_tun_failed")
        if not self._capture_is_ready(self.interface):
            raise ProxyError("proxy_route_failed")

    def _capture_is_ready(self, interface: int) -> bool:
        with _native_error("proxy_route_failed"):
            if not self.kernel.has_managed_capture(interface, self._route_exclusions):
                return False
            for family in _DEFAULT_ROUTE_SENTINELS:
                sentinel = next(
                    (address for address in family if address not in self.pins), None
                )
                if sentinel is None or self.kernel.route(sentinel) != interface:
                    return False
            return True

    async def check_route_admission(self) -> None:
        routes = [
            (resolver, protocol, 53)
            for resolver in self.resolvers
            for protocol in (None, socket.IPPROTO_TCP, socket.IPPROTO_UDP)
        ]
        if self.target is not None:
            address, port = self.target
            routes.extend(((address, None, 0), (address, socket.IPPROTO_TCP, port)))

        def check() -> None:
            self._check_default_routes()
            with _native_error("proxy_route_failed"):
                if any(
                    self.kernel.route(address, protocol=protocol, port=port)
                    != self.interface
                    for address, protocol, port in routes
                ):
                    raise ProxyError("proxy_route_failed")

        await asyncio.to_thread(check)

    async def terminate(self) -> None:
        if self.reaped:
            return
        graceful = self.child.status() is None
        self.child.signal_group(False)
        try:
            async with asyncio.timeout(_TERM_SECONDS):
                while self.child.group_alive():
                    await asyncio.sleep(_POLL)
        except TimeoutError:
            graceful = False
            async with asyncio.timeout(5):
                while self.child.group_alive():
                    self.child.signal_group(True)
                    await asyncio.sleep(_POLL)
        code = self.child.reap()
        self.clean = graceful and code == 0
        self.reaped = True


class LinuxTunnelPlatform:
    name: Literal["linux"] = "linux"

    def __init__(
        self,
        helper: Path,
        state_directory: Path,
        *,
        docker_profile: bool = False,
        egress: LinuxEgressGuard | None = None,
        kernel: LinuxKernel | None = None,
        spawn: Callable[[Path, Path], Awaitable[ChildGroup]] = _spawn,
        lookup: Callable[
            [str, IPAddress], Awaitable[tuple[IPAddress, ...]]
        ] = lookup_managed_dns,
    ):
        self._helper = helper
        self._docker_profile = docker_profile
        self._egress = egress
        self._kernel = kernel or LinuxKernel()
        self._journal = _Journal(state_directory)
        self._spawn = spawn
        self._lookup = lookup
        self._creation: asyncio.Task[_Process] | None = None
        self._process: _Process | None = None
        self._transferred = False

    def _unused_fingerprint(self) -> str:
        if self._kernel.tunnel() is not None:
            raise ProxyError("proxy_tun_failed")
        if self._egress is not None and self._egress.present():
            raise ProxyError("proxy_route_failed")
        return self._kernel.fingerprint(require_unused=True)

    def _restore_baseline(self, record: _Record) -> None:
        with _native_error("proxy_route_failed"):
            if (
                self._kernel.namespace() != record.namespace
                or self._kernel.tunnel() is not None
                or self._kernel.fingerprint(require_unused=True) != record.fingerprint
                or (record.phase == "pending" and self._egress is None)
            ):
                raise ProxyError("proxy_route_failed")
            if self._egress is not None and self._egress.present():
                self._egress.remove()
            if (
                self._unused_fingerprint() != record.fingerprint
                or self._kernel.namespace() != record.namespace
            ):
                raise ProxyError("proxy_route_failed")
            self._journal.write(_Record(record.namespace, record.fingerprint, "clean"))

    def _install_guard(
        self, record: _Record, pins: tuple[IPAddress, ...], port: int
    ) -> None:
        assert self._egress is not None
        with _native_error("proxy_route_failed"):
            self._egress.install(pins, port)
            if not self._egress.present():
                raise ProxyError("proxy_route_failed")
            self._journal.write(_Record(record.namespace, record.fingerprint, "active"))

    async def prove_no_route_ownership(self) -> None:
        with _native_error("proxy_route_failed"):
            if self._process is not None or self._creation is not None:
                raise ProxyError("proxy_route_failed")
            previous = self._journal.read()
            if (
                previous
                and previous.namespace == self._kernel.namespace()
                and previous.phase != "clean"
            ):
                raise ProxyError("proxy_route_failed")
            await asyncio.to_thread(self._unused_fingerprint)

    async def preflight(self) -> str:
        version = await asyncio.to_thread(self._kernel.verify, self._helper)
        if self._docker_profile:
            await asyncio.to_thread(
                verify_docker_environment, self._kernel, self._helper, version
            )
        try:
            previous = self._journal.read()
            namespace = self._kernel.namespace()
            if (
                previous
                and previous.namespace == namespace
                and previous.phase != "clean"
            ):
                raise ProxyError("proxy_route_failed")
            baseline = await asyncio.to_thread(self._unused_fingerprint)
            self._journal.write(_Record(namespace, baseline, "clean"))
        except ProxyError:
            raise
        except Exception:
            raise ProxyError("proxy_route_failed") from None
        return version

    async def start(
        self,
        path: Path,
        upstream_ips: tuple[IPAddress, ...],
        claim: Callable[[TunnelProcess], None],
        *,
        upstream_port: int | None = None,
        route_mutation: RouteMutation = nullcontext,
    ) -> None:
        if not self._helper.is_absolute() or not path.is_absolute() or not upstream_ips:
            raise ProxyError("proxy_helper_invalid")
        if self._creation or self._process:
            raise ProxyError("proxy_tun_failed")
        await asyncio.to_thread(self._kernel.verify, self._helper)
        previous = self._journal.read()
        if (
            previous is None
            or previous.phase != "clean"
            or previous.namespace != self._kernel.namespace()
        ):
            raise ProxyError("proxy_route_failed")
        pins = {}
        if self._egress is not None and upstream_port is None:
            raise ProxyError("proxy_configuration_error")
        with _native_error("proxy_route_failed"):
            for address in upstream_ips:
                direct = await asyncio.to_thread(self._kernel.route, address)
                if direct is None:
                    raise ProxyError("proxy_route_failed")
                pins[address] = direct

        async def create(record: _Record) -> _Process:
            if record.phase == "pending":
                assert upstream_port is not None
                try:
                    await asyncio.to_thread(
                        self._install_guard, record, tuple(pins), upstream_port
                    )
                except Exception:
                    # No child has run. Leave the pending record for a later
                    # retry if the original baseline cannot be proven now.
                    with suppress(Exception):
                        await asyncio.to_thread(self._restore_baseline, record)
                    raise
            try:
                child = await self._spawn(self._helper, path)
            except OSError:
                # Popen waited for its exec-error pipe. No helper ran.
                await asyncio.to_thread(self._restore_baseline, record)
                raise
            return _Process(child, self._kernel, pins)

        async with route_mutation():
            with _native_error("proxy_route_failed"):
                # Bootstrap DNS and config publication can span a routing
                # change after preflight. Recheck under the launch writer.
                baseline = await asyncio.to_thread(self._unused_fingerprint)
                record = _Record(
                    previous.namespace,
                    baseline,
                    "pending" if self._egress is not None else "active",
                )
                self._journal.write(record)
            self._creation = asyncio.create_task(create(record))
            try:
                self._process = await asyncio.shield(self._creation)
            except OSError:
                raise ProxyError("proxy_tun_failed") from None
            self._creation = None
            claim(self._process)
            self._transferred = True

    async def route_probe(self, address: IPAddress, port: int) -> None:
        process = self._process
        if process is None:
            raise ProxyError("proxy_route_failed")
        await self._check_route(process, address, port)
        process.target = (address, port)

    async def _check_route(
        self, process: _Process, address: IPAddress, port: int
    ) -> None:
        if process.interface is None:
            raise ProxyError("proxy_route_failed")
        with _native_error("proxy_route_failed"):
            if (
                await asyncio.to_thread(self._kernel.route, address)
                != process.interface
                or await asyncio.to_thread(
                    self._kernel.route, address, protocol=socket.IPPROTO_TCP, port=port
                )
                != process.interface
            ):
                raise ProxyError("proxy_route_failed")

    async def dns_probe(self, hostname: str) -> tuple[IPAddress, ...]:
        try:

            async def checked_servers() -> tuple[IPAddress, ...]:
                if process is None or process.interface is None:
                    raise ProxyError("proxy_dns_failed")
                servers = tuple(dict.fromkeys((*self._kernel.nameservers(), _DNS)))
                for dest in servers:
                    await self._check_route(process, dest, 53)
                    index = await asyncio.to_thread(
                        self._kernel.route, dest, protocol=socket.IPPROTO_UDP, port=53
                    )
                    if index != process.interface:
                        raise ProxyError("proxy_dns_failed")
                process.resolvers = servers
                return servers

            process = self._process
            servers = await checked_servers()
            assert process is not None
            # Query each mounted resolver only after proving its DNS route. Keep
            # the fixed managed resolver's answers for the subsequent HTTPS probe.
            managed_answers: tuple[IPAddress, ...] = ()
            for server in servers:
                await self._check_route(process, server, 53)
                answers = await self._lookup(hostname, server)
                if not answers:
                    raise ProxyError("proxy_dns_failed")
                if server == _DNS:
                    managed_answers = answers
            if await checked_servers() != servers:
                raise ProxyError("proxy_dns_failed")
            return managed_answers
        except TimeoutError:
            raise
        except Exception:
            raise ProxyError("proxy_dns_failed") from None

    async def stop(self) -> None:
        try:
            if self._creation:
                # No callback after the start coroutine has returned or timed out.
                try:
                    self._process = await asyncio.shield(self._creation)
                except (OSError, ProxyError):
                    # Popen reported exec failure; no native child took ownership.
                    pass
                self._creation = None
            process = self._process
            if process and not self._transferred:
                await process.terminate()
            previous = self._journal.read()
            if previous is None:
                raise ProxyError("proxy_route_failed")
            if previous.phase == "clean" and process is None:
                # Ownership is durable before spawn. This clean
                # record proves creation never ran or cleanup already finished.
                # Any later routing changes belong to the namespace owner.
                return
            namespace = self._kernel.namespace()
            if namespace == previous.namespace:
                if previous.phase == "active" and (
                    process is None or not process.clean
                ):
                    raise ProxyError("proxy_route_failed")
                await asyncio.to_thread(self._restore_baseline, previous)
            else:
                # The old namespace's forwarding state cannot affect this one.
                self._journal.write(
                    _Record(
                        namespace,
                        await asyncio.to_thread(self._unused_fingerprint),
                        "clean",
                    )
                )
            self._process = None
            self._transferred = False
        except Exception:
            raise ProxyError("proxy_route_failed") from None
