from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

type IPAddress = IPv4Address | IPv6Address
type RouteMutation = Callable[[], AbstractAsyncContextManager[None]]


def canonical_ip(address: IPAddress) -> IPAddress:
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class TunnelProcess(Protocol):
    async def wait_ready(self) -> None: ...
    async def check_ready(self) -> None:
        """Require fresh native evidence that the owned helper and TUN are ready.

        Raise TimeoutError for a native deadline so the supervisor can retry.
        Report a definite helper or interface failure with a fixed ProxyError.
        """
        ...

    async def wait(self) -> int: ...
    async def terminate(self) -> None:
        """Terminate and reap the owned process tree, including after exit."""
        ...


@runtime_checkable
class GuardedTunnel(Protocol):
    async def verify_guard(self) -> None:
        """Install or verify generation-bound per-program egress protection."""
        ...


@runtime_checkable
class RouteSupervisedTunnel(Protocol):
    async def check_route_admission(self) -> None:
        """Check the native routes used for the latest tunnel verification."""
        ...


class TunnelPlatform(Protocol):
    @property
    def name(self) -> Literal["linux", "win32"]: ...

    async def preflight(self) -> str:
        """Verify assets, devices and privileges and return the pinned version."""
        ...

    async def start(
        self,
        path: Path,
        upstream_ips: tuple[IPAddress, ...],
        claim: Callable[[TunnelProcess], None],
        *,
        upstream_port: int,
        route_mutation: RouteMutation,
    ) -> None:
        """Hand the new process to claim synchronously before waiting for setup.

        Ownership transfers when claim returns successfully on the manager's
        event loop. The handoff closes when start exits. A late or duplicate
        claim raises ProxyError and leaves the handle owned by the adapter.
        stop() must join and reap creation that outlives this call.
        """
        ...

    async def dns_probe(self, hostname: str) -> tuple[IPAddress, ...]:
        """Verify managed DNS evidence and return this target's captured answers."""
        ...

    async def route_probe(self, address: IPAddress, port: int) -> None:
        """Require the ordinary route and TCP destination port to traverse the TUN."""
        ...

    async def stop(self) -> None:
        """Join outstanding creation, reap unclaimed helpers and verify route restore.

        This must also reconcile durable native ownership after a process crash.
        """
        ...

    async def prove_no_route_ownership(self) -> None:
        """Inspect native state without restoring or changing routes."""
        ...


class AgyProcessGuard(Protocol):
    async def install(self, executable: Path) -> None: ...
    async def reconcile(self) -> None: ...
    async def remove(self) -> None: ...
