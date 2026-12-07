from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Literal, Protocol

type IPAddress = IPv4Address | IPv6Address


class TunnelProcess(Protocol):
    async def wait_ready(self) -> None: ...
    async def check_ready(self) -> None:
        """Require fresh native evidence that the owned helper and TUN are ready."""
        ...

    async def wait(self) -> int: ...
    async def terminate(self) -> None:
        """Terminate and reap the owned process tree, including after exit."""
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
    ) -> None:
        """Hand the new process to claim synchronously before waiting for setup.

        The adapter owns all provisional resources until handoff, including
        asynchronous native creation that outlives cancellation of this call.
        """
        ...

    async def dns_probe(self, hostname: str) -> tuple[IPAddress, ...]:
        """Verify managed DNS evidence and return this target's captured answers."""
        ...

    async def route_probe(self, address: IPAddress) -> None:
        """Require this address's actual route to traverse the live TUN."""
        ...

    async def stop(self) -> None:
        """Join outstanding creation, reap unclaimed helpers and verify route restore.

        This must also reconcile durable native ownership after a process crash.
        """
        ...


class AgyProcessGuard(Protocol):
    async def install(self, executable: Path) -> None: ...
    async def reconcile(self) -> None: ...
    async def remove(self) -> None: ...
