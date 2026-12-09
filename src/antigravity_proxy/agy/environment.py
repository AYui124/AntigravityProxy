"""Keep detection, child launches and revalidation in their initiating lease."""

from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.process_registry import AgyLaunchImage, AgyProcessRegistry
from antigravity_proxy.agy.types import AgyProbeProof
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import (
    AgyExecutionLease,
    AgyNetworkGate,
    AgyPurpose,
)
from antigravity_proxy.managed_proxy.platforms.base import AgyProcessGuard
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
from antigravity_proxy.managed_proxy.types import ProxyError, ProxyErrorCode
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


def is_proxy_variable(name: str) -> bool:
    """Include scheme-specific proxy URLs and companion credential variables."""
    return "PROXY" in name.upper().split("_")


@runtime_checkable
class _RotatingGate(Protocol):
    async def rotate_generation(self, expected: int) -> int: ...
    def fence_generation(self, generation: int, code: ProxyErrorCode) -> None: ...


class IdentityRotation(Exception):
    """Continuation data contains paths only. No child output or managed env."""

    def __init__(self, *, rejected: Path | None = None, verify: Path | None = None):
        super().__init__("agy_identity_changed")
        self.rejected = rejected
        self.verify = verify


class DisabledNetworkGate:
    """Admit unsupervised callers only when persistent state is explicitly clear."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]):
        self.transitions = ConfigTransitions(ManagedProxySettingsService(sessions))

    @asynccontextmanager
    async def acquire(self, purpose: AgyPurpose) -> AsyncIterator[AgyExecutionLease]:
        try:
            await self.transitions.require_disabled()
        except ProxyError:
            raise
        except Exception:
            raise ProxyError("proxy_configuration_error") from None
        lease = AgyExecutionLease(0, {}, None)
        try:
            yield lease
        finally:
            lease._revoke("proxy_lost")
            await lease._drain()


class AgyEnvironmentProvider:
    def __init__(
        self,
        gate: AgyNetworkGate,
        *,
        registry: AgyProcessRegistry | None = None,
        guard: Callable[[], AgyProcessGuard] | None = None,
    ):
        self.gate = gate
        self.registry = registry or AgyProcessRegistry()
        self._guard = guard
        self._excluded: ContextVar[frozenset[Path]] = ContextVar(
            "rejected_agy_candidates", default=frozenset()
        )

    def candidate_excluded(self, path: Path) -> bool:
        return path in self._excluded.get()

    @asynccontextmanager
    async def acquire(self, purpose: AgyPurpose) -> AsyncIterator[AgyExecutionLease]:
        try:
            async with self.gate.acquire(purpose) as lease:
                yield lease
        except ProxyError as exc:
            code = exc.code
        else:
            return
        raise DomainError(code, 503)

    async def run[T](
        self,
        purpose: AgyPurpose,
        operation: Callable[[AgyExecutionLease], Coroutine[Any, Any, T]],
        *,
        verification: Callable[[Path, AgyExecutionLease], Coroutine[Any, Any, T]]
        | None = None,
    ) -> T:
        expected: int | None = None
        verify_path: Path | None = None
        excluded: set[Path] = set()
        while True:
            retiring: int | None = None
            try:
                try:
                    async with self.acquire(purpose) as lease:
                        if expected is not None and lease.generation != expected:
                            raise ProxyError("proxy_lost")

                        async def stage() -> T:
                            nonlocal retiring
                            self._excluded.set(frozenset(excluded))
                            try:
                                if verify_path is not None:
                                    if verification is None:
                                        raise ProxyError("proxy_lost")
                                    return await verification(verify_path, lease)
                                return await operation(lease)
                            except IdentityRotation:
                                retiring = lease.generation
                                raise

                        return await self.registry.run(lease, stage)
                except IdentityRotation as change:
                    if change.rejected is not None:
                        excluded.add(change.rejected)
                    verify_path = change.verify or verify_path
                # The old worker has drained; rotation cannot wait on itself.
                if retiring is None or not isinstance(self.gate, _RotatingGate):
                    raise DomainError("proxy_lost", 503)
                try:
                    expected = await self.gate.rotate_generation(retiring)
                except ProxyError as exc:
                    code = exc.code
                except Exception:
                    code = "proxy_configuration_error"
                else:
                    retiring = None
                    continue
                raise DomainError(code, 503)
            finally:
                # Cancellation can win during the old lease's finalizers or before
                # rotation starts. Do not leave an obsolete image published as ready.
                if retiring is not None and isinstance(self.gate, _RotatingGate):
                    self.gate.fence_generation(retiring, "proxy_lost")

    async def guard_launch(
        self,
        lease: AgyExecutionLease,
        path: Path | AgyLaunchImage,
        identity: VerifiedAgy | None = None,
        *,
        windows: bool,
        proof: AgyProbeProof | None = None,
    ) -> None:
        lease.check()
        if windows and lease.http_proxy_url is not None:
            if isinstance(path, AgyLaunchImage):
                image = path
            else:
                image = AgyLaunchImage(
                    path, self.registry.check_proof(lease, path, identity, proof)
                )
            try:
                if self._guard is None:
                    raise ProxyError("proxy_helper_invalid")
                await self.registry.guard_launch(lease, image, self._guard)
            except ProxyError as exc:
                lease.guard_failed(exc.code)
                raise
            except Exception:
                lease.guard_failed("proxy_route_failed")
                raise ProxyError("proxy_route_failed") from None
