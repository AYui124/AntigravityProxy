import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from time import monotonic
from typing import Any, Literal, Protocol, get_args
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.managed_proxy.platforms.base import (
    GuardedTunnel,
    IPAddress,
    RouteSupervisedTunnel,
    TunnelPlatform,
    TunnelProcess,
)
from antigravity_proxy.managed_proxy.probes import (
    ProbeFailure,
    ProbeSummary,
    TunnelProbes,
    proxy_environment,
)
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler
from antigravity_proxy.managed_proxy.transitions import (
    ConfigTransitions,
    CopiedRouteOwnership,
    PasswordIntent,
    RouteState,
    StaleTransition,
    Transition,
)
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    ManagedProxyConfig,
    ProxyAuditAction,
    ProxyDatabaseIdentityError,
    ProxyError,
    ProxyErrorCode,
    SupersededTransition,
)

logger = logging.getLogger(__name__)

AgyPurpose = Literal["detect", "install", "update", "login", "models", "usage", "acp"]
TunnelPhase = Literal[
    "disabled",
    "starting",
    "verifying",
    "ready",
    "degraded",
    "suspended",
    "stopping",
    "error",
]


class FailClosedParticipant(Protocol):
    async def proxy_lost(self, code: ProxyErrorCode, generation: int) -> None: ...


@dataclass(frozen=True, slots=True)
class ManagedProxySnapshot:
    phase: TunnelPhase
    error_code: ProxyErrorCode | None = None
    last_success_at: datetime | None = None
    last_failure_at: datetime | None = None
    duration_ms: int = 0
    helper_version: str | None = None
    checks: ProbeSummary = ProbeSummary()
    interface_id: str | None = None
    copied_route_recovery_required: bool = False


def _public_candidate(candidate: ManagedProxyConfig) -> ManagedProxyConfig:
    if candidate.password_secret_ref is None:
        try:
            return ManagedProxyConfig.model_validate(
                candidate.model_dump(include=set(CONFIG_FIELDS))
            )
        except ValidationError:
            pass
    raise ProxyError("proxy_configuration_error")


async def _join[T](task: asyncio.Task[T]) -> T:
    # Caller disconnect/cancellation must not strand half a spawn or route switch.
    return await wait_for_cleanup(task)


async def _finish[T](operation: Coroutine[Any, Any, T]) -> T:
    return await _join(asyncio.create_task(operation))


@dataclass(eq=False, slots=True)
class AgyExecutionLease:
    generation: int
    environment: dict[str, str] = field(repr=False)
    http_proxy_url: str | None = field(repr=False)
    _invalidate: Callable[[int, ProxyErrorCode], None] | None = field(
        default=None, repr=False
    )
    _authority: Callable[[], AbstractAsyncContextManager[None]] = field(
        default=nullcontext, repr=False
    )
    _code: ProxyErrorCode | None = field(default=None, init=False, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _children: dict[object, Callable[[], Awaitable[None]]] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def revoked(self) -> bool:
        return self._code is not None

    @property
    def loss_code(self) -> ProxyErrorCode | None:
        return self._code

    def check(self) -> None:
        if self._code:
            raise ProxyError(self._code)

    def guard_failed(self, code: ProxyErrorCode) -> None:
        if self._invalidate is not None:
            self._invalidate(self.generation, code)
        self._revoke(code)

    def _revoke(self, code: ProxyErrorCode) -> None:
        self._code = self._code or code

    async def _release_child(self, key: object) -> None:
        async with self._lock:
            if key in self._children:
                await self._children[key]()
                del self._children[key]

    async def _drain(self) -> None:
        # An in-flight launch holds this lock until its cleanup is registered.
        async with self._lock:
            keys = list(self._children)
        results = await asyncio.gather(
            *(self._release_child(key) for key in keys), return_exceptions=True
        )
        if any(isinstance(result, BaseException) for result in results):
            raise ProxyError("proxy_lost")

        if self.revoked:
            self.environment.clear()
            self.http_proxy_url = None
            self._invalidate = None

    @asynccontextmanager
    async def hold_authority(self) -> AsyncIterator[None]:
        self.check()
        async with self._authority():
            self.check()
            yield

    @asynccontextmanager
    async def child[T](
        self,
        launch: Callable[[], Awaitable[T]],
        terminate: Callable[[T], Awaitable[None]],
    ) -> AsyncIterator[T]:
        """Register launch plus idempotent terminate-and-reap as one operation."""
        key = object()

        async def spawn() -> T:
            async with self._lock, self.hold_authority():
                child = await launch()
                self._children[key] = lambda: terminate(child)
                self.check()
                return child

        try:
            child = await _finish(spawn())
            if self._code:
                raise ProxyError(self._code)
            yield child
        finally:
            try:
                await _finish(self._release_child(key))
            except Exception:
                self.check()  # teardown owns failed reap; caller owns its original loss
                raise


class AgyNetworkGate(Protocol):
    def acquire(
        self, purpose: AgyPurpose
    ) -> AbstractAsyncContextManager[AgyExecutionLease]: ...


class ManagedTunnelManager:
    """One instance per application. Only lifecycle writers take the operation lock."""

    def __init__(
        self,
        settings: ManagedProxySettingsService,
        platform: TunnelPlatform,
        files: PrivateRuntimeFiles,
        *,
        probes: TunnelProbes | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.settings = settings
        self._transitions = ConfigTransitions(settings)
        self.platform = platform
        self.files = files
        self.probes = probes or TunnelProbes()
        self._sleep = sleep
        self._lock = asyncio.Lock()
        self._started = self._closed = False
        self._pending_disabled_check: Callable[[], Awaitable[None]] | None = None
        self._snapshot = ManagedProxySnapshot("starting")
        self._generation = 0
        self._admitted: RouteState | None = None
        self._committing_helper: asyncio.Task[int] | None = None
        self._config = ManagedProxyConfig()
        self._intended_enabled: bool | None = None
        self._password: str | None = None
        self._environment: dict[str, str] = {}
        self._participants: dict[int, FailClosedParticipant] = {}
        self._leases: set[AgyExecutionLease] = set()
        self._pending: dict[int, FailClosedParticipant] = {}
        self._drain_generation = 0
        self._drain_code: ProxyErrorCode = "proxy_lost"
        self._process: TunnelProcess | None = None
        self._exit: asyncio.Task[int] | None = None
        self._upstream_ips: tuple[IPAddress, ...] = ()
        self._timer: asyncio.Task[None] | None = None
        self._exit_handler: asyncio.Task[None] | None = None
        self._retrying: asyncio.Task[ManagedProxySnapshot] | None = None
        self._disabling: asyncio.Task[ManagedProxySnapshot] | None = None

    def register(self, participant: FailClosedParticipant) -> Callable[[], None]:
        key = id(participant)
        self._participants[key] = participant

        def unregister() -> None:
            self._participants.pop(key, None)

        return unregister

    async def status(self) -> ManagedProxySnapshot:
        snapshot = self._snapshot
        if snapshot.interface_id is not None and (
            snapshot.phase != "ready" or self._exit is None or self._exit.done()
        ):
            return replace(snapshot, interface_id=None)
        return snapshot

    def _interface_id(self) -> str | None:
        # Linux ifindex or Windows NET_LUID from the verified process. Keep the
        # full integer in JSON without exposing system-provided names or paths.
        value = getattr(self._process, "interface", None)
        return str(value) if type(value) is int and 0 < value < 2**64 else None

    async def desired_config(self) -> ManagedProxyConfig:
        """Preserve a staged enable/credential intent during administrator repairs."""
        async with self._lock:
            try:
                pending = await self._transitions.pending()
            except StaleTransition:
                pending = None
            if pending is not None:
                return ManagedProxyConfig.model_validate(pending.candidate)
            return await self.settings.get_nonsecret()

    async def edit_disabled(
        self,
        *,
        patch: Mapping[str, object] | None = None,
        password: str | None = None,
    ) -> None:
        await _finish(self._edit_disabled(patch, password))

    async def _edit_disabled(
        self, patch: Mapping[str, object] | None, password: str | None
    ) -> None:
        async with self._lock:
            self._require_started()
            state = self._admitted
            if self._snapshot.phase != "disabled" or state is None:
                raise ProxyError("proxy_lost")
            generation = uuid4().hex

            async def guard(db: AsyncSession) -> str:
                if self._admitted is not state:
                    raise SupersededTransition()
                await self._transitions.guard_disabled_edit(db, state)
                if self._admitted is not state:
                    raise SupersededTransition()
                return generation

            def install(current: RouteState) -> None:
                if self._admitted is state:
                    # Existing direct work can finish. Retained leases carry
                    # the old exact snapshot and cannot dispatch new work.
                    self._config = current.config
                    self._admitted = current

            async def publish(db: AsyncSession) -> None:
                if self._admitted is not state:
                    raise SupersededTransition()
                await self._transitions.publish_disabled_edit(
                    db, state, generation, install
                )

            try:
                if patch is not None:
                    if "enabled" in patch:
                        raise ProxyError("proxy_configuration_error")
                    async with self.settings.writer() as db:
                        await guard(db)
                        await self.settings.update_in_transaction(
                            db, patch, operation_id=generation
                        )
                        await publish(db)
                elif password is not None:
                    await self.settings.set_password(
                        password, guard=guard, publish=publish
                    )
                else:
                    await self.settings.clear_password(guard=guard, publish=publish)
            except SupersededTransition:
                raise ProxyError("proxy_lost") from None
            except ProxyError as exc:
                if patch is not None:
                    await self.settings.audit.record(
                        "config_update", "failure", error_code=exc.code
                    )
                raise

    def network_admission(self) -> tuple[int, ProxyErrorCode | None]:
        """Reject work early using the current in-memory generation."""
        if (
            not self._started
            or self._closed
            or self._snapshot.phase not in {"ready", "disabled"}
            or (self._exit is not None and self._exit.done())
        ):
            return self._generation, self._snapshot.error_code or "proxy_lost"
        return self._generation, None

    @asynccontextmanager
    async def acquire(self, purpose: AgyPurpose) -> AsyncIterator[AgyExecutionLease]:
        if purpose not in get_args(AgyPurpose):
            raise ProxyError("proxy_configuration_error")
        lease: AgyExecutionLease | None = None
        try:
            async with self._durable_admission() as generation:
                state = self._admitted
                assert state is not None
                lease = AgyExecutionLease(
                    generation,
                    self._environment.copy(),
                    self._environment.get("HTTP_PROXY"),
                    self.fence_generation,
                    partial(self._hold_admission, generation, state),
                )
                self._leases.add(lease)
            lease.check()
            yield lease
        finally:
            if lease is not None:
                originating_loss = lease.loss_code
                lease._revoke("proxy_lost")
                try:
                    await _finish(lease._drain())
                except Exception:
                    if originating_loss:
                        raise ProxyError(originating_loss) from None
                    raise
                self._leases.discard(lease)

    async def verify_admission(self) -> int:
        async with self._durable_admission() as generation:
            return generation

    def hold_admission(
        self, expected_generation: int
    ) -> AbstractAsyncContextManager[None]:
        return self._hold_admission(expected_generation, self._admitted)

    @asynccontextmanager
    async def _hold_admission(
        self, generation: int, state: RouteState | None
    ) -> AsyncIterator[None]:
        async with self._durable_admission(generation, state):
            yield

    @asynccontextmanager
    async def _durable_admission(
        self,
        expected_generation: int | None = None,
        expected_state: RouteState | None = None,
    ) -> AsyncIterator[int]:
        state = self._admitted
        generation, denial = self.network_admission()
        if expected_generation is not None and (
            generation != expected_generation or state is not expected_state
        ):
            raise ProxyError("proxy_lost")
        if denial is not None or state is None:
            raise ProxyError(denial or "proxy_lost")
        caller_error = None
        try:
            async with self._transitions.admission(state):
                if isinstance(self._process, RouteSupervisedTunnel):
                    await self._process.check_route_admission()
                if self._admitted is not state or self.network_admission() != (
                    generation,
                    None,
                ):
                    raise ProxyError("proxy_lost")
                try:
                    yield generation
                except BaseException as exc:
                    caller_error = exc
                    raise
        except Exception as exc:
            if exc is caller_error:
                raise
            code = exc.code if isinstance(exc, ProxyError) else "proxy_lost"
            if expected_generation is not None and isinstance(
                exc, SupersededTransition
            ):
                code = "proxy_lost"
            if self._admitted is state:
                self.fence_generation(generation, code, expected_routes=state)
            raise ProxyError(code) from None

    def fence_generation(
        self,
        generation: int,
        code: ProxyErrorCode,
        *,
        expected_routes: RouteState | None = None,
    ) -> None:
        """Close sibling admission now. Drain outside the detecting child's stack."""
        if self._generation != generation or self._snapshot.phase not in {
            "ready",
            "disabled",
        }:
            return
        self._fence("degraded", code)
        self._exit_handler = asyncio.create_task(
            self._guard_lost(generation, code, expected_routes)
        )

    async def _guard_lost(
        self, generation: int, code: ProxyErrorCode, expected_routes: RouteState | None
    ) -> None:
        async with self._lock:
            if self._generation == generation and self._snapshot.phase == "degraded":
                await self._fail(
                    ProxyError(code), code, expected_routes=expected_routes
                )
                self._arm_timer()

    def _fence(self, phase: TunnelPhase, code: ProxyErrorCode | None) -> None:
        self._admitted = None
        if self._snapshot.phase in {"ready", "disabled"}:
            self._pending.update(self._participants)
            self._drain_generation = self._generation
            self._drain_code = code or "proxy_lost"
        self._snapshot = replace(
            self._snapshot, phase=phase, error_code=code, interface_id=None
        )
        for lease in self._leases:
            lease._revoke(code or "proxy_lost")
        self._password = None
        self._environment.clear()

    async def _teardown(
        self, transition: Transition | None, expected_routes: RouteState | None
    ) -> None:
        async def notify(key: int, participant: FailClosedParticipant) -> None:
            await participant.proxy_lost(self._drain_code, self._drain_generation)
            self._pending.pop(key, None)

        leases = self._leases.copy()
        results = await asyncio.gather(
            *(notify(key, p) for key, p in self._pending.items()),
            *(lease._drain() for lease in leases),
            return_exceptions=True,
        )
        if any(isinstance(result, BaseException) for result in results):
            raise ProxyError("proxy_lost")
        self._leases.difference_update(leases)
        if expected_routes is not None and expected_routes.owner is None:
            self._upstream_ips = ()
            return

        stop_started = False

        async def stop() -> None:
            nonlocal stop_started
            stop_started = True
            await self._reap_process()
            await self.platform.stop()

        try:
            await _finish(
                self._transitions.restore_routes(transition, expected_routes, stop)
            )
        finally:
            if not stop_started:
                # We still own a local child even if the durable evidence can
                # no longer authorize restoring the shared routes.
                await _finish(self._reap_process())
        self._upstream_ips = ()

    async def _reap_process(self) -> None:
        if self._process is not None:
            exit_task, self._exit = self._exit, None
            await self._process.terminate()
            if exit_task is not None:
                await asyncio.gather(exit_task, return_exceptions=True)
            self._process = None

    def _cancel_timer(self) -> None:
        timer, self._timer = self._timer, None
        if timer is not None and timer is not asyncio.current_task():
            timer.cancel()

    def _arm_timer(self) -> None:
        self._cancel_timer()
        phase = self._snapshot.phase
        if not self._closed and (
            phase in {"suspended", "ready"}
            or (
                phase == "error"
                and self._snapshot.error_code == "proxy_secret_unavailable"
            )
        ):
            self._timer = asyncio.create_task(self._monitor())

    async def _monitor(self) -> None:
        interval = (
            30
            if self._snapshot.phase != "ready"
            else self._config.probe_interval_seconds
        )
        await self._sleep(interval)
        async with self._lock:
            if self._timer is not asyncio.current_task():
                return
            if self._snapshot.phase in {"suspended", "error"}:
                await self._activate("auto_restore")
                return
            if self._snapshot.phase != "ready":
                return
            try:
                current = await self.settings.get()
                if current != self._config:
                    raise ProxyError("proxy_configuration_error")
                if await self.settings.password_for_config(current) != self._password:
                    raise ProxyError("proxy_secret_unavailable")
                checks = await self._alive(self._verify(current))
                self._snapshot = replace(
                    self._snapshot,
                    checks=checks,
                    last_success_at=datetime.now(UTC),
                    duration_ms=checks.duration_ms,
                    interface_id=self._interface_id(),
                )
            except Exception as exc:
                await self._fail(exc, "proxy_lost")
            self._arm_timer()

    def _on_exit(self, task: asyncio.Task[int]) -> None:
        if self._committing_helper is task:
            # The publication already reached its synchronous commit checkpoint.
            # Its owner will settle this exit after the commit outcome is known.
            return
        if self._exit is task and self._snapshot.phase in {
            "verifying",
            "starting",
            "ready",
        }:
            self._fence("degraded", "proxy_lost")
            self._exit_handler = asyncio.create_task(self._helper_lost(task))

    async def _launch(
        self,
        path: Path,
        addresses: tuple[IPAddress, ...],
        port: int,
        state: RouteState,
        retired: Callable[[], None],
    ) -> None:
        accepting = True

        def claim(process: TunnelProcess) -> None:
            if not accepting or self._process is not None:
                raise ProxyError("proxy_tun_failed")
            self._exit = asyncio.create_task(process.wait())
            self._process = process
            self._exit.add_done_callback(self._on_exit)

        async def interrupted() -> None:
            nonlocal accepting
            accepting = False
            await self._reap_process()
            await self.platform.stop()

        try:
            await self.platform.start(
                path,
                addresses,
                claim,
                upstream_port=port,
                route_mutation=lambda: self._transitions.native_launch(
                    state, interrupted, retired
                ),
            )
        finally:
            # Native creation can finish later, even while stop() is joining it.
            accepting = False

    async def _helper_lost(self, task: asyncio.Task[int]) -> None:
        async with self._lock:
            if self._exit is task:
                await self._fail(ProxyError("proxy_lost"), "proxy_lost")
                self._arm_timer()

    async def _alive[T](self, operation: Coroutine[Any, Any, T]) -> T:
        assert self._exit is not None
        work = asyncio.create_task(operation)
        try:
            done, _ = await asyncio.wait(
                (self._exit, work), return_when=asyncio.FIRST_COMPLETED
            )
            if self._exit in done or self._exit.done():
                raise ProxyError("proxy_lost")
            return await work
        finally:
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)

    async def _verify(self, config: ManagedProxyConfig) -> ProbeSummary:
        process = self._process
        assert process is not None

        async def verify() -> ProbeSummary:
            # Firewall provisioning has a bounded native deadline independent
            # of the configured connect, DNS and HTTPS probe deadlines.
            if isinstance(process, GuardedTunnel):
                await process.verify_guard()
            return await self.probes.verify(
                self.platform, config, process, self._upstream_ips
            )

        try:
            return await verify()
        except ProbeFailure as exc:
            if not exc.timed_out:
                raise
        await self._sleep(2)
        return await verify()

    async def _record(
        self, action: ProxyAuditAction, code: ProxyErrorCode | None
    ) -> ProxyDatabaseIdentityError | None:
        try:
            await self.settings.audit.record(
                action, "failure" if code else "success", error_code=code
            )
        except Exception as exc:
            if code is None:
                raise
            # Failure-state cleanup and recovery must survive a broken audit sink.
            logger.warning("Managed proxy audit unavailable")
            if isinstance(exc, ProxyDatabaseIdentityError):
                return exc
        return None

    async def _restore_routes(
        self,
        transition: Transition | None = None,
        *,
        expected_routes: RouteState | None = None,
    ) -> bool:
        try:
            await self._teardown(transition, expected_routes)
            return True
        except Exception as exc:
            code = exc.code if isinstance(exc, ProxyError) else "proxy_route_failed"
            if isinstance(exc, CopiedRouteOwnership):
                self._snapshot = replace(
                    self._snapshot, copied_route_recovery_required=True
                )
        self._fence("error", code)
        self._snapshot = replace(self._snapshot, last_failure_at=datetime.now(UTC))
        return False

    async def _fail(
        self,
        exc: Exception,
        fallback: ProxyErrorCode,
        *,
        expected_routes: RouteState | None = None,
    ) -> None:
        code = exc.code if isinstance(exc, ProxyError) else fallback
        self._fence("degraded", code)
        checks = (
            exc.summary
            if isinstance(exc, ProbeFailure)
            else ProbeSummary(error_code=code)
        )
        self._snapshot = replace(
            self._snapshot, checks=checks, last_failure_at=datetime.now(UTC)
        )
        if await self._restore_routes(expected_routes=expected_routes):
            self._snapshot = replace(self._snapshot, phase="suspended")
        await self._record("fail_closed", self._snapshot.error_code)

    async def _publish_disabled(
        self, state: RouteState, action: ProxyAuditAction | None = None
    ) -> None:
        if (
            state.config.enabled
            or state.owner is not None
            or state.transition is not None
        ):
            raise ProxyError("proxy_lost")
        if self._pending_disabled_check is not None:
            async with self._transitions.admission(state):
                pass
            await self._pending_disabled_check()

        def publish() -> None:
            self._snapshot = replace(
                self._snapshot,
                phase="disabled",
                error_code=None,
                checks=ProbeSummary(),
            )
            self._admitted = state
            self._pending_disabled_check = None

        try:
            await self._publication(state, action, publish)
        except SupersededTransition:
            raise ProxyError("proxy_lost") from None

    async def _publication(
        self,
        state: RouteState,
        action: ProxyAuditAction | None,
        publish: Callable[[], None],
        *,
        helper: asyncio.Task[int] | None = None,
    ) -> None:
        def prepare() -> None:
            if helper is not None:
                if self._exit is not helper or helper.done():
                    raise ProxyError("proxy_lost")
                self._committing_helper = helper

        try:
            async with self._transitions.publication(state, action, prepare, publish):
                pass
        finally:
            if (claimed := self._committing_helper) is not None:
                self._committing_helper = None
                if claimed.done():
                    # Let the current operation report its commit outcome before
                    # the separate helper loss transition runs.
                    asyncio.get_running_loop().call_soon(self._on_exit, claimed)

    async def _activate(
        self, action: ProxyAuditAction, *, restored_transition: Transition | None = None
    ) -> None:
        self._cancel_timer()
        self._fence("starting", None)
        began = monotonic()
        stage: ProxyErrorCode = "proxy_configuration_error"
        state: RouteState | None = None
        try:
            await self.settings.ensure_credential_binding()
            pending = restored_transition
            if pending is None:
                pending = await self._transitions.pending()
                if not await self._restore_routes(pending):
                    await self._record(action, self._snapshot.error_code)
                    self._arm_timer()
                    return
            self._generation += 1
            self._snapshot = replace(
                self._snapshot, checks=ProbeSummary(), helper_version=None
            )
            if pending is not None:
                state = await self._transitions.commit(pending)
                self._config = state.config
                self._intended_enabled = self._config.enabled
                if not self._intended_enabled:
                    await self._publish_disabled(state, action)
                    return
            if state is None:
                state = await self._transitions.prepare_launch()
            config = state.config
            if not config.enabled and self._intended_enabled is True:
                # An enabled recovery still needs an explicit disable transition.
                raise ProxyError(stage)
            self._config = config
            self._intended_enabled = config.enabled
            if not config.enabled:
                await self._publish_disabled(state, action)
                return
            launch = self._transitions.launch_authorization(state)

            def retired() -> None:
                nonlocal state
                state = replace(launch, owner=None)

            password = await self._transitions.launch_password(state)
            stage = "proxy_helper_invalid"
            version = await self.platform.preflight()
            self._snapshot = replace(self._snapshot, helper_version=version)
            stage = "proxy_upstream_unreachable"
            addresses = await self.probes.bootstrap(config)
            document = SingBoxCompiler.compile(
                config, password, addresses, self.platform.name
            )
            stage = "proxy_tun_failed"
            async with self.files.write_config(document) as path:
                await self._transitions.mark_routes_owned(launch)
                state = launch
                self._upstream_ips = addresses
                async with asyncio.timeout(config.connect_timeout_seconds):
                    assert config.upstream_port is not None
                    await self._launch(
                        path, addresses, config.upstream_port, launch, retired
                    )
                    if self._process is None or self._exit is None:
                        raise ProxyError("proxy_tun_failed")
                    await self._alive(self._process.wait_ready())
            self._snapshot = replace(self._snapshot, phase="verifying")
            checks = await self._alive(self._verify(config))
            if await self.settings.get() != config:
                raise ProxyError("proxy_configuration_error")
            if await self.settings.password_for_config(config) != password:
                raise ProxyError("proxy_secret_unavailable")
            environment = proxy_environment(config, addresses[0], password)
            helper = self._exit
            if helper.done():
                raise ProxyError("proxy_lost")
            await self._transitions.verify_launch(state)
            ready = replace(
                self._snapshot,
                phase="ready",
                error_code=None,
                checks=checks,
                interface_id=self._interface_id(),
                last_success_at=datetime.now(UTC),
            )

            def publish() -> None:
                self._environment = environment
                self._password = password
                # Enabled startup verified the resolvers over the managed route.
                self._pending_disabled_check = None
                self._snapshot = ready
                self._admitted = state

            await self._publication(state, action, publish, helper=helper)
        except asyncio.CancelledError:
            await _finish(self._fail(ProxyError(stage), stage, expected_routes=state))
            raise
        except Exception as exc:
            await self._fail(exc, stage, expected_routes=state)
            await self._record(action, self._snapshot.error_code)
        self._snapshot = replace(
            self._snapshot, duration_ms=int((monotonic() - began) * 1000)
        )
        self._arm_timer()

    async def start(
        self, *, disabled_check: Callable[[], Awaitable[None]] | None = None
    ) -> None:
        await _finish(self._start(disabled_check))

    async def _start(
        self, disabled_check: Callable[[], Awaitable[None]] | None
    ) -> None:
        async with self._lock:
            if self._started or self._closed:
                return
            self._started = True
            self._pending_disabled_check = disabled_check
            try:
                await self.settings.ensure_credential_binding()
                pending = await self._transitions.pending()
                if not await self._restore_routes(pending):
                    await self._record("auto_restore", self._snapshot.error_code)
                    self._arm_timer()
                    return
                if self.files.directory.exists():
                    self.files.cleanup_stale()
                if pending is not None:
                    await self._activate("auto_restore", restored_transition=pending)
                    return
                state = await self._transitions.prepare_launch()
                self._config = state.config
                self._intended_enabled = self._config.enabled
                if self._config.enabled:
                    await self._activate("auto_restore")
                else:
                    await self._publish_disabled(state)
            except Exception as exc:
                await self._fail(exc, "proxy_configuration_error")
                await self._record("auto_restore", self._snapshot.error_code)
                self._arm_timer()

    async def close(self) -> None:
        await _finish(self._close())

    async def _close(self) -> None:
        async with self._lock:
            if self._closed and self._snapshot.phase != "error":
                return
            self._closed = True
            self._cancel_timer()
            self._fence("stopping", None)
            if await self._restore_routes():
                self._snapshot = replace(self._snapshot, phase="disabled")

    async def test_upstream(
        self,
        candidate: ManagedProxyConfig | Mapping[str, object],
        password: str | None = None,
    ) -> ProbeSummary:
        identity_failure = None
        try:
            if isinstance(candidate, ManagedProxyConfig):
                candidate = _public_candidate(candidate)
            if password is None or not isinstance(candidate, ManagedProxyConfig):
                await self.settings.ensure_credential_binding()
                async with self._lock:
                    pending = await self._transitions.pending()
                    if pending is not None:
                        raise ProxyError("proxy_secret_unavailable")
                    async with self.settings.locked_config() as (db, current):
                        if not isinstance(candidate, ManagedProxyConfig):
                            if candidate.keys() - CONFIG_FIELDS:
                                raise ProxyError("proxy_configuration_error")
                            candidate = ManagedProxyConfig.model_validate(
                                current.model_dump(include=set(CONFIG_FIELDS))
                                | dict(candidate)
                            )
                        if password is None:
                            password = await self.settings.password_for_config(
                                current, db
                            )
            result = await self.probes.upstream(candidate, password)
        except ValidationError:
            result = ProbeSummary(error_code="proxy_configuration_error")
        except ProxyError as exc:
            result = ProbeSummary(error_code=exc.code)
            if isinstance(exc, ProxyDatabaseIdentityError):
                identity_failure = exc
        except Exception:
            result = ProbeSummary(error_code="proxy_upstream_unreachable")
        try:
            audit_failure = await self._record("upstream_test", result.error_code)
        except ProxyError as exc:
            result = ProbeSummary(error_code=exc.code)
            audit_failure = exc if isinstance(exc, ProxyDatabaseIdentityError) else None
        except Exception:
            result = ProbeSummary(error_code="proxy_configuration_error")
            audit_failure = None
        if (failure := identity_failure or audit_failure) is not None:
            async with self._lock:
                if (
                    self._started
                    and not self._closed
                    and self._snapshot.phase in {"disabled", "ready"}
                ):
                    await self._fail(failure, failure.code)
                    self._arm_timer()
        return result

    async def apply(
        self,
        candidate: ManagedProxyConfig,
        password: str | None,
        confirm_global_route: bool,
    ) -> ManagedProxySnapshot:
        return await _finish(self._apply(candidate, password, confirm_global_route))

    async def _apply(
        self,
        candidate: ManagedProxyConfig,
        password: str | None,
        confirm_global_route: bool,
    ) -> ManagedProxySnapshot:
        async with self._lock:
            self._require_started()
            try:
                candidate = _public_candidate(candidate)
                confirmed = (
                    self.platform.name != "win32" or confirm_global_route is True
                )
                if candidate.enabled and not confirmed:
                    raise ProxyError("proxy_configuration_error")
            except ProxyError:
                await self._record("enable", "proxy_configuration_error")
                raise ProxyError("proxy_configuration_error") from None
            return await self._change(
                candidate, "set" if password is not None else "unchanged", password
            )

    async def _change(
        self,
        candidate: ManagedProxyConfig | None,
        mutation: PasswordIntent,
        password: str | None,
        *,
        replaces: Transition | None = None,
    ) -> ManagedProxySnapshot:
        enabled = candidate is not None and candidate.enabled
        action: ProxyAuditAction = "enable" if enabled else "disable"
        try:
            if candidate is not None:
                await self.settings.ensure_credential_binding()
            if (
                candidate is not None
                and mutation == "unchanged"
                and self._snapshot.phase in {"disabled", "ready"}
                and candidate.model_dump(include=set(CONFIG_FIELDS))
                == self._config.model_dump(include=set(CONFIG_FIELDS))
                and await self._transitions.pending() is None
                and await self.settings.get() == self._config
            ):
                if (
                    candidate.enabled
                    and await self.settings.password_for_config(self._config)
                    != self._password
                ):
                    raise ProxyError("proxy_secret_unavailable")
                return self._snapshot
            intent = (
                await self._transitions.stage_disable()
                if candidate is None
                else await self._transitions.stage(
                    candidate, mutation, restore_required=False, replaces=replaces
                )
            )
            self._cancel_timer()
            self._fence("stopping", None)
            if not await self._restore_routes(intent):
                await self._record(action, self._snapshot.error_code)
                self._arm_timer()
                return self._snapshot
            intent = await self._transitions.write_credential(intent, password)
            if not enabled:
                state = await self._transitions.commit(intent)
                self._config = state.config
                self._intended_enabled = False
                self._generation += 1
                await self._publish_disabled(state, action)
                return self._snapshot
        except Exception as exc:
            return await self._change_failed(action, exc)
        await self._activate(action, restored_transition=intent)
        return self._snapshot

    async def _change_failed(
        self, action: ProxyAuditAction, exc: Exception
    ) -> ManagedProxySnapshot:
        await self._fail(exc, "proxy_configuration_error")
        await self._record(action, self._snapshot.error_code)
        self._arm_timer()
        return self._snapshot

    async def clear_password(self) -> ManagedProxySnapshot:
        return await _finish(self._clear_password())

    async def _clear_password(self) -> ManagedProxySnapshot:
        async with self._lock:
            self._require_started()
            try:
                pending = await self._transitions.pending()
                candidate = (
                    ManagedProxyConfig.model_validate(pending.candidate)
                    if pending
                    else await self.settings.get_nonsecret()
                )
            except Exception as exc:
                return await self._change_failed("password_cleared", exc)
            return await self._change(candidate, "clear", None, replaces=pending)

    def _require_started(self) -> None:
        if not self._started or self._closed:
            raise ProxyError("proxy_lost")

    async def disable(self) -> ManagedProxySnapshot:
        if self._disabling is None or self._disabling.done():
            self._disabling = asyncio.create_task(self._disable())
        return await _join(self._disabling)

    async def _disable(self) -> ManagedProxySnapshot:
        async with self._lock:
            self._require_started()
            if self._snapshot.phase == "disabled" and self._admitted is not None:
                try:
                    async with self._transitions.admission(self._admitted):
                        return self._snapshot
                except (SupersededTransition, StaleTransition):
                    pass
                except Exception as exc:
                    return await self._change_failed("disable", exc)
            return await self._change(None, "unchanged", None)

    async def rotate_generation(self, expected: int) -> int:
        """Replace an immutable program guard only if its source is still current."""
        return await _finish(self._rotate_generation(expected))

    async def _rotate_generation(self, expected: int) -> int:
        async with self._lock:
            self._require_started()

            def current() -> bool:
                return (
                    self._generation == expected
                    and self._snapshot.phase == "ready"
                    and self._exit is not None
                    and not self._exit.done()
                )

            if not current():
                raise ProxyError("proxy_lost")
            original, password = self._config, self._password
            try:
                if (
                    await self._transitions.pending() is not None
                    or await self.settings.get() != original
                    or await self.settings.password_for_config(original) != password
                ):
                    raise ProxyError("proxy_configuration_error")
            except ProxyError as exc:
                self.fence_generation(expected, exc.code)
                raise
            if not current():
                raise ProxyError("proxy_lost")
            await self._activate("retry")
            if (
                self._snapshot.phase != "ready"
                or self._config != original
                or self._password != password
                or self._generation != expected + 1
            ):
                raise ProxyError(self._snapshot.error_code or "proxy_lost")
            return self._generation

    async def retry(self) -> ManagedProxySnapshot:
        if self._retrying is None or self._retrying.done():
            self._retrying = asyncio.create_task(self._retry(self._generation))
        return await _join(self._retrying)

    async def recover_copied_routes(self, *, confirmed: bool) -> ManagedProxySnapshot:
        if confirmed is not True:
            raise ProxyError("proxy_configuration_error")
        return await _finish(self._recover_copied_routes())

    async def _recover_copied_routes(self) -> ManagedProxySnapshot:
        async with self._lock:
            self._require_started()
            if (
                self._snapshot.phase not in {"error", "suspended"}
                or self._process is not None
                or self._pending
                or self._leases
            ):
                raise ProxyError("proxy_route_failed")
            try:
                await self._transitions.recover_copied_routes(
                    self.platform.prove_no_route_ownership
                )
            except ProxyError as exc:
                await self._record("retry", exc.code)
                raise
            self._fence("suspended", "proxy_secret_unavailable")
            self._snapshot = replace(
                self._snapshot, copied_route_recovery_required=False
            )
            self._arm_timer()
            return self._snapshot

    async def _retry(self, generation: int) -> ManagedProxySnapshot:
        async with self._lock:
            self._require_started()
            if (
                self._snapshot.phase not in {"ready", "disabled"}
                and generation == self._generation
            ):
                await self._activate("retry")
            return self._snapshot
