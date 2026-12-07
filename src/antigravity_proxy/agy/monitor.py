"""Cached diagnostics and admission control for the single upstream account."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import suppress
from datetime import UTC, datetime
from typing import Literal, get_args

from pydantic import BaseModel
from sqlalchemy import delete, literal_column, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.parsers import (
    Diagnostic,
    ModelsSnapshot,
    UsageSnapshot,
    parse_models,
    parse_usage,
    valid_model_id,
)
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.db.models import (
    CliHealthSnapshot,
    CliInstallation,
    CliQuotaSnapshot,
    SystemSetting,
)
from antigravity_proxy.managed_proxy.manager import (
    ManagedProxySnapshot,
    ManagedTunnelManager,
    TunnelPhase,
)
from antigravity_proxy.managed_proxy.types import ProxyErrorCode
from antigravity_proxy.scheduler.service import Scheduler

USAGE_COMMAND = ("-p", "/usage", "--output-format", "json")
PROBE_INTERVAL_SECONDS = 15 * 60
_ACCOUNT_HOLD = "agy.account_suspension"
logger = logging.getLogger(__name__)


class HealthSnapshot(BaseModel):
    cli: Literal["ready", "missing", "unknown"] = "unknown"
    version: str | None = None
    login: Literal["authenticated", "required", "unknown"] = "unknown"
    account: Literal["available", "exhausted", "unavailable", "unknown"] = "unknown"
    network: str = "unknown"
    checked_at: datetime | None = None
    last_success: datetime | None = None
    consecutive_failures: int = 0
    catalog: tuple[str, ...] | None = None
    models: ModelsSnapshot = ModelsSnapshot()
    usage: UsageSnapshot = UsageSnapshot()
    account_suspension: str | None = None
    diagnostics: tuple[Diagnostic, ...] = ()

    def readiness_hold(self) -> str | None:
        """Transient admission decision alongside the durable account hold."""
        if self.account_suspension is not None or (
            self.cli == "ready"
            and self.login == "authenticated"
            and self.usage.state == "available"
        ):
            return None
        return "runtime_unavailable"


class RuntimeReadiness(BaseModel):
    phase: TunnelPhase
    network_ready: bool
    runtime_ready: bool
    helper: bool | None
    route: bool | None
    dns: bool | None
    https: bool | None
    network_error: ProxyErrorCode | None
    auth: Literal["authenticated", "required", "unknown"]
    account: Literal["available", "exhausted", "unavailable", "unknown"]
    quota: Literal["available", "exhausted", "unknown"]


class AgyMonitor:
    def __init__(
        self,
        manager: AgyManager,
        scheduler: Scheduler,
        sessions: async_sessionmaker[AsyncSession],
        *,
        tunnel: ManagedTunnelManager | None = None,
        interval: int = PROBE_INTERVAL_SECONDS,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.tunnel = tunnel
        self.manager = manager
        self.scheduler = scheduler
        self.sessions = sessions
        self.snapshot = HealthSnapshot()
        self._account_evidence = self.snapshot
        self._lock = asyncio.Lock()
        self._sleep = sleep
        self._interval = interval
        self._periodic: asyncio.Task[None] | None = None

    async def proxy_lost(self, code: ProxyErrorCode, generation: int) -> None:
        await self.scheduler.fail_for_outage(code, generation)

    async def runtime_readiness(self) -> RuntimeReadiness:
        tunnel = self.tunnel
        network = await tunnel.status() if tunnel else ManagedProxySnapshot("disabled")
        denial = tunnel.network_admission()[1] if tunnel else None
        direct = network.phase == "disabled"
        health = self._account_evidence
        quota: Literal["available", "exhausted", "unknown"] = "unknown"
        auth, account = health.login, health.account
        if health.account_suspension == "insufficient_quota":
            quota = "exhausted"
        elif health.account_suspension == "upstream_authentication_required":
            auth = "required"
        elif health.account_suspension == "upstream_account_unavailable":
            account = "unavailable"
        elif health.usage.state in ("available", "exhausted"):
            quota = health.usage.state
        return RuntimeReadiness(
            phase=network.phase,
            network_ready=denial is None,
            runtime_ready=(
                denial is None
                and health.account_suspension is None
                and health.readiness_hold() is None
                and self.scheduler.snapshot().suspended_reason is None
            ),
            network_error=denial,
            helper=None if direct else network.checks.helper,
            route=None if direct else network.checks.route,
            dns=None if direct else network.checks.dns,
            https=None if direct else network.checks.https,
            auth=auth,
            account=account,
            quota=quota,
        )

    async def start(self) -> None:
        # Restore the last admission decision before a transient discovery or
        # account failure can overwrite evidence of an exhausted account.
        async with self.sessions() as db:
            previous = await db.scalar(
                select(CliHealthSnapshot)
                .where(CliHealthSnapshot.installation_id == "agy")
                .order_by(literal_column("rowid").desc())
                .limit(1)
            )
            hold = await db.get(SystemSetting, _ACCOUNT_HOLD)
        if previous is not None:
            self.snapshot = HealthSnapshot.model_validate(previous.details)
            if self.snapshot.catalog is not None:
                self.snapshot.catalog = tuple(
                    filter(valid_model_id, self.snapshot.catalog)
                )
        if hold is not None:
            self.snapshot.account_suspension = hold.value
        self._account_evidence = self.snapshot
        await self.scheduler.set_suspended(
            self.snapshot.account_suspension, owner="account"
        )
        await self.probe()
        self._periodic = asyncio.create_task(self._run())

    async def _run(self) -> None:
        while True:
            await self._sleep(self._interval)
            try:
                await self.probe()
            except SQLAlchemyError:
                logger.warning("Could not persist CLI health probe")

    async def stop(self) -> None:
        if self._periodic is not None:
            self._periodic.cancel()
            with suppress(asyncio.CancelledError):
                await self._periodic
            self._periodic = None

    async def probe(self) -> HealthSnapshot:
        async with self._lock:
            prior = self.snapshot
            state = HealthSnapshot(
                checked_at=datetime.now(UTC),
                last_success=prior.last_success,
                catalog=prior.catalog,
                account_suspension=prior.account_suspension,
            )
            account_blocked = False
            try:
                status = await self.manager.status()
                state.cli = status.state
                if status.installation is None:
                    state.diagnostics = (Diagnostic(code="cli_missing"),)
                else:
                    state.version = status.installation.version
                    await self._usage(state)
                    account_blocked = state.network in get_args(ProxyErrorCode)
                    # Publish a new negative admission decision before the
                    # independent model read or any snapshot I/O.
                    if state.account_suspension is not None:
                        self.snapshot = prior.model_copy(
                            update={"account_suspension": state.account_suspension}
                        )
                        self._account_evidence = self._account_evidence.model_copy(
                            update={"account_suspension": state.account_suspension}
                        )
                        checkpoint = asyncio.create_task(
                            self._save_hold(state.account_suspension)
                        )
                        try:
                            await self.scheduler.set_suspended(
                                state.account_suspension, owner="account"
                            )
                        finally:
                            await wait_for_cleanup(checkpoint)
                    elif not account_blocked:
                        await self._fence_unconfirmed(state)
                    await self._models(state)
            except (DomainError, TimeoutError) as exc:
                self._diagnose(state, exc)
                account_blocked = state.network in get_args(ProxyErrorCode)
            success = state.usage.state in {"available", "exhausted"}
            if success:
                state.last_success = state.checked_at
            else:
                state.consecutive_failures = prior.consecutive_failures + 1
            evidence = state
            if account_blocked:
                # Keep the last account observation when the tunnel denied usage.
                # A later, independent model discovery can still prove CLI loss.
                evidence = self._account_evidence
                if state.cli == "missing":
                    evidence = evidence.model_copy(update={"cli": state.cli})
            await self._fence_unconfirmed(evidence)
            await self._save(state)
            self.snapshot = state
            self._account_evidence = evidence
            await self.scheduler.set_suspended(
                evidence.readiness_hold(), owner="readiness"
            )
            if (
                state.account_suspension is None
                and prior.account_suspension is not None
            ):
                await self.scheduler.set_suspended(None, owner="account")
            return state

    async def _fence_unconfirmed(self, state: HealthSnapshot) -> None:
        if self._account_evidence is not state and (reason := state.readiness_hold()):
            self._account_evidence = state
            await self.scheduler.set_suspended(reason, owner="readiness")

    @staticmethod
    def _diagnose(state: HealthSnapshot, exc: DomainError | TimeoutError) -> None:
        code = exc.code if isinstance(exc, DomainError) else "command_timeout"
        if code not in get_args(ProxyErrorCode) and code not in {
            "command_timeout",
            "resource_not_found",
            "request_failed",
            "resource_conflict",
            "invalid_parameter",
            "model_unavailable",
        }:
            code = "command_failed"
        state.diagnostics += (Diagnostic(code=code),)
        if code.startswith("proxy_"):
            state.network = code
        if code == "resource_not_found":
            state.cli = "missing"

    async def _usage(self, state: HealthSnapshot) -> None:
        try:
            result = await self.manager.run_readonly(USAGE_COMMAND)
        except (DomainError, TimeoutError) as exc:
            self._diagnose(state, exc)
            return
        usage = parse_usage(result.stdout)
        if result.returncode and usage.state in {"unknown", "available"}:
            usage = UsageSnapshot(
                raw=usage.raw,
                diagnostics=(Diagnostic(code="command_failed"), *usage.diagnostics),
            )
        state.usage = usage
        if usage.state in {"available", "exhausted"}:
            state.login = "authenticated"
            state.network = "reachable"
            state.account = "exhausted" if usage.state == "exhausted" else "available"
            state.account_suspension = (
                "insufficient_quota" if usage.state == "exhausted" else None
            )
        elif usage.state == "auth_required":
            state.login = "required"
            state.account_suspension = "upstream_authentication_required"
        elif usage.state == "account_error":
            state.account = "unavailable"
            state.account_suspension = "upstream_account_unavailable"
        elif usage.state == "network_error":
            state.network = "unreachable"

    async def _models(self, state: HealthSnapshot) -> None:
        try:
            result = await self.manager.run_readonly(("models",))
        except (DomainError, TimeoutError) as exc:
            self._diagnose(state, exc)
            return
        state.models = parse_models(result.stdout)
        if result.returncode:
            state.models.diagnostics += (Diagnostic(code="models_command_failed"),)
        elif not state.models.diagnostics:
            state.catalog = state.models.ids

    async def _save_hold(self, reason: str) -> None:
        # Queue draining can wait on subprocesses. This private checkpoint
        # commits independently and is joined even if the probe is cancelled.
        async with self.sessions.begin() as db:
            statement = insert(SystemSetting).values(key=_ACCOUNT_HOLD, value=reason)
            await db.execute(
                statement.on_conflict_do_update(
                    index_elements=["key"], set_={"value": reason}
                )
            )

    async def _save(self, state: HealthSnapshot) -> None:
        async with self.sessions.begin() as db:
            if state.account_suspension is None:
                await db.execute(
                    delete(SystemSetting).where(SystemSetting.key == _ACCOUNT_HOLD)
                )
            # A managed-network denial can predate the first CLI discovery.
            await db.execute(
                insert(CliInstallation)
                .values(id="agy", status="unknown")
                .on_conflict_do_nothing(index_elements=["id"])
            )
            db.add(
                CliHealthSnapshot(
                    installation_id="agy",
                    status=state.cli,
                    details=state.model_dump(mode="json"),
                )
            )
            db.add(
                CliQuotaSnapshot(
                    installation_id="agy", details=state.usage.model_dump(mode="json")
                )
            )
