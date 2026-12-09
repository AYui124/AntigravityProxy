"""Generation-owned work and native reapers, including in-flight process creation."""

import asyncio
from collections.abc import Awaitable, Callable, Coroutine, Iterator
from contextlib import AbstractAsyncContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from antigravity_proxy.agy.types import AgyProbeProof
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease
from antigravity_proxy.managed_proxy.platforms.base import AgyProcessGuard
from antigravity_proxy.managed_proxy.types import ProxyError, ProxyErrorCode
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


@dataclass(frozen=True)
class AgyLaunchImage:
    """The selected entrypoint and the canonical image it must still name."""

    entrypoint: Path
    identity: VerifiedAgy

    def check_entrypoint(self) -> None:
        try:
            if self.entrypoint.resolve(strict=True) == self.identity.path:
                return
        except (OSError, RuntimeError, ValueError):
            pass
        raise ProxyError("proxy_helper_invalid")

    def check(self) -> None:
        self.check_entrypoint()
        if VerifiedAgy.capture(self.identity.path) != self.identity:
            raise ProxyError("proxy_helper_invalid")


# Only the native CLI creation boundary consumes this context. Agent terminal
# launches use a separate process opener and never consume a CLI image permit.
_launch_lease: ContextVar[AgyExecutionLease | None] = ContextVar(
    "agy_launch_lease", default=None
)
_launch_image: ContextVar[AgyLaunchImage | None] = ContextVar(
    "agy_launch_image", default=None
)


def check_cli_launch() -> None:
    lease = _launch_lease.get()
    if lease is not None:
        lease.check()


def hold_cli_launch() -> AbstractAsyncContextManager[None]:
    lease = _launch_lease.get()
    return lease.hold_authority() if lease is not None else nullcontext()


@contextmanager
def pin_cli_image(path: Path) -> Iterator[None]:
    check_cli_launch()
    image = _launch_image.get()
    try:
        if image is not None and image.identity.path != path:
            raise ProxyError("proxy_helper_invalid")
        with image.identity.pin_for_spawn(image.entrypoint) if image else nullcontext():
            if image is not None:
                image.check_entrypoint()
            yield
    except ProxyError as exc:
        if (lease := _launch_lease.get()) is not None:
            lease.guard_failed(exc.code)
        raise


type Reaper = Callable[[], Awaitable[None]]
_reapers: ContextVar[set[Reaper] | None] = ContextVar(
    "agy_native_reapers", default=None
)


async def reap_owned(reap: Reaper) -> None:
    """Retain the native owner for retry if the first cleanup cannot prove exit."""
    pending = _reapers.get()
    if pending is not None:
        pending.add(reap)
    await reap()
    if pending is not None:
        pending.discard(reap)


class AgyProcessRegistry:
    def __init__(self) -> None:
        self._active: set[AgyExecutionLease] = set()
        self._proof: AgyProbeProof | None = None
        self._candidate: VerifiedAgy | None = None
        self._generation: int | None = None
        self._guard_lock = asyncio.Lock()

    def verified_executable(self) -> VerifiedAgy | None:
        return self._proof.identity if self._proof else None

    def guard_identity(self) -> VerifiedAgy | None:
        """The native guard protects a provisional image even during its probes."""
        return self.verified_executable() or self._candidate

    def check_proof(
        self,
        lease: AgyExecutionLease,
        path: Path,
        identity: VerifiedAgy | None,
        proof: AgyProbeProof | None,
    ) -> VerifiedAgy:
        if (
            proof is None
            or proof is not self._proof
            or proof.generation != lease.generation
            or proof.identity != identity
            or proof.identity.path != path
        ):
            raise ProxyError("proxy_helper_invalid")
        return proof.identity

    def fence_bound_path(
        self, lease: AgyExecutionLease, path: Path, code: ProxyErrorCode
    ) -> None:
        bound = self.guard_identity()
        if self._generation == lease.generation and bound and bound.path == path:
            lease.guard_failed(code)
            raise ProxyError(code)

    def accept_candidate(
        self, lease: AgyExecutionLease, image: AgyLaunchImage
    ) -> AgyProbeProof:
        lease.check()
        if (
            self._generation != lease.generation
            or self.guard_identity() != image.identity
        ):
            raise ProxyError("proxy_lost")
        try:
            image.check()
        except ProxyError as exc:
            lease.guard_failed(exc.code)
            raise
        if self._proof is None:
            self._proof = AgyProbeProof(lease.generation, image.identity)
            self._candidate = None
        return self._proof

    def descendants_reaped(self) -> bool:
        return not self._active

    async def guard_launch(
        self,
        lease: AgyExecutionLease,
        image: AgyLaunchImage,
        guard: Callable[[], AgyProcessGuard],
    ) -> None:
        async with self._guard_lock:
            lease.check()
            image.check()
            identity = image.identity
            if self.guard_identity() is not None and (
                self.guard_identity() != identity
                or self._generation != lease.generation
            ):
                raise ProxyError("proxy_lost")
            if self._proof is None:
                self._candidate = identity
            self._generation = lease.generation
            await guard().install(identity.path)
            lease.check()
            image.check()
            _launch_image.set(image)

    async def run[T](
        self, lease: AgyExecutionLease, operation: Callable[[], Coroutine[Any, Any, T]]
    ) -> T:
        pending: set[Reaper] = set()

        async def work() -> T:
            _reapers.set(pending)
            _launch_lease.set(lease)
            _launch_image.set(None)
            lease.check()
            return await operation()

        async def launch() -> asyncio.Task[T]:
            self._active.add(lease)
            return asyncio.create_task(work())

        async def terminate(task: asyncio.Task[T]) -> None:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            for reap in tuple(pending):
                try:
                    await reap()
                except Exception:
                    raise ProxyError("proxy_lost") from None
                pending.remove(reap)
            self._active.discard(lease)

        async with lease.child(launch, terminate) as task:
            try:
                value = await asyncio.shield(task)
            except (Exception, asyncio.CancelledError):
                lease.check()
                raise
            lease.check()
            return value

    async def stop_generation(self, generation: int) -> None:
        await self.proxy_lost("proxy_lost", generation)

    async def proxy_lost(self, code: ProxyErrorCode, generation: int) -> None:
        leases = [lease for lease in self._active if lease.generation == generation]
        for lease in leases:
            lease._revoke(code)
        results = await asyncio.gather(
            *(lease._drain() for lease in leases), return_exceptions=True
        )
        if any(isinstance(result, BaseException) for result in results):
            raise ProxyError("proxy_lost")
        if self._generation == generation:
            self._candidate = self._proof = self._generation = None
