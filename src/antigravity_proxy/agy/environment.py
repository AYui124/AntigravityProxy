"""Keep detection, child launches and revalidation in their initiating lease."""

from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.process_registry import AgyProcessRegistry
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import (
    AgyExecutionLease,
    AgyNetworkGate,
    AgyPurpose,
)
from antigravity_proxy.managed_proxy.platforms.base import AgyProcessGuard
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


def is_proxy_variable(name: str) -> bool:
    """Include scheme-specific proxy URLs and companion credential variables."""
    return "PROXY" in name.upper().split("_")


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
    ) -> T:
        async with self.acquire(purpose) as lease:
            return await self.registry.run(lease, lambda: operation(lease))

    async def guard_launch(
        self,
        lease: AgyExecutionLease,
        path: Path,
        identity: VerifiedAgy | None,
        *,
        windows: bool,
    ) -> None:
        lease.check()
        if windows and lease.http_proxy_url is not None:
            if identity is None or self._guard is None:
                raise ProxyError("proxy_helper_invalid")
            await self.registry.guard_launch(lease, path, identity, self._guard)
