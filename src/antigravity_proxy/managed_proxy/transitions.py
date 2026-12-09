"""Durable, non-secret intent spanning the keyring and SQLite transactions."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, ExitStack, asynccontextmanager
from dataclasses import dataclass, replace
from json import dumps
from typing import Literal, Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.managed_proxy.audit import add_event
from antigravity_proxy.managed_proxy.credentials import CredentialBinding
from antigravity_proxy.managed_proxy.settings import (
    COPIED_ROUTES_REPAIRED,
    REPAIR_KEY,
    TRANSITION_KEY,
    ManagedProxySettingsService,
)
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    ManagedProxyConfig,
    ProxyAuditAction,
    ProxyError,
    SupersededTransition,
)

_ROUTES = "managed_proxy.route_ownership"
PasswordIntent = Literal["unchanged", "set", "clear"]


class StaleTransition(ProxyError):
    def __init__(self) -> None:
        super().__init__("proxy_secret_unavailable")


class CopiedRouteOwnership(StaleTransition):
    pass


class Transition(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    operation_id: str
    candidate: dict[str, object]
    password_action: PasswordIntent
    credential_binding: CredentialBinding | None = None
    base_config: dict[str, object] | None = None
    base_generation: str | None = None
    was_absent: bool = False
    credential_committed: bool = False
    restore_required: bool

    @model_validator(mode="after")
    def check_candidate(self) -> Self:
        if set(self.candidate) != CONFIG_FIELDS:
            raise ValueError("Invalid candidate fields")
        ManagedProxyConfig.model_validate(self.candidate)
        return self

    @property
    def credential_generation(self) -> str:
        return f"{self.operation_id}.credential"


class _RouteOwner(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    owned: Literal[True] = True
    operation_id: str
    credential_binding: CredentialBinding


@dataclass(frozen=True)
class RouteState:
    binding: CredentialBinding
    config: ManagedProxyConfig
    generation: str | None
    transition: str | None
    owner: _RouteOwner | None


class ConfigTransitions:
    def __init__(self, settings: ManagedProxySettingsService):
        self.settings = settings

    async def require_disabled(self) -> None:
        config = await self.settings.get_nonsecret(
            require_absent=(_ROUTES, TRANSITION_KEY)
        )
        if config.enabled:
            raise ProxyError("proxy_lost")

    async def routes_owned(self) -> bool:
        async with self.settings.factory() as db:
            binding = await self.settings.credential_binding(db)
            return await self._route_owner(db, binding) is not None

    async def prepare_launch(self) -> RouteState:
        async with self.settings.writer() as db:
            state = await self._route_state(db)
            if state.transition is not None or state.owner is not None:
                raise SupersededTransition()
            if not state.config.enabled:
                await self.settings.require_copied_route_credential(db)
                return state
            await self.settings.recover_config(db)
            config, generation = await self.settings.config_generation(db)
            return replace(state, config=config, generation=generation)

    @staticmethod
    def launch_authorization(state: RouteState) -> RouteState:
        return replace(
            state,
            owner=_RouteOwner(
                operation_id=uuid4().hex, credential_binding=state.binding
            ),
        )

    async def launch_password(self, state: RouteState) -> str | None:
        async with self.settings.writer() as db:
            await self._require_state(db, state)
            await self.settings.require_launch_credentials(db)
            return await self.settings.password_for_config(state.config, db)

    async def mark_routes_owned(self, launch: RouteState) -> None:
        assert launch.owner is not None
        async with self.settings.writer() as db:
            await self._require_state(db, replace(launch, owner=None))
            await self.settings.require_launch_credentials(db)
            db.add(SystemSetting(key=_ROUTES, value=launch.owner.model_dump()))

    @asynccontextmanager
    async def native_launch(
        self,
        state: RouteState,
        interrupted: Callable[[], Awaitable[None]],
        retired: Callable[[], None],
    ) -> AsyncIterator[None]:
        # Hold the writer through native route mutation and process dispatch.
        cancellation = None
        async with self.settings.writer() as db:
            await self._require_state(db, state)
            await self.settings.require_launch_credentials(db)
            try:
                yield
            except asyncio.CancelledError as exc:
                # The platform can still own a shielded native creation. Do
                # not release the writer until it has joined and reaped it.
                await wait_for_cleanup(asyncio.ensure_future(interrupted()))
                await self._retire_routes(db, state)
                cancellation = exc
        if cancellation is not None:
            retired()
            raise cancellation

    async def verify_launch(self, state: RouteState) -> None:
        async with self.admission(state):
            pass

    @asynccontextmanager
    async def admission(
        self,
        state: RouteState,
        *,
        action: ProxyAuditAction | None = None,
        commit: tuple[Callable[[], None], Callable[[], None]] | None = None,
    ) -> AsyncIterator[None]:
        with ExitStack() as listeners:
            async with self.settings.writer() as db:
                await self._require_state(db, state)
                if state.config.enabled:
                    await self.settings.require_launch_credentials(db)
                if action is not None:
                    add_event(db, action, "success")
                    await db.flush()
                if commit is not None:
                    prepare, publish = commit

                    def before_commit(_: Session) -> None:
                        prepare()

                    def after_commit(_: Session) -> None:
                        publish()

                    session = db.sync_session
                    event.listen(session, "before_commit", before_commit, once=True)
                    listeners.callback(
                        event.remove, session, "before_commit", before_commit
                    )
                    event.listen(session, "after_commit", after_commit, once=True)
                    listeners.callback(
                        event.remove, session, "after_commit", after_commit
                    )
                yield

    def publication(
        self,
        state: RouteState,
        action: ProxyAuditAction | None,
        prepare: Callable[[], None],
        publish: Callable[[], None],
    ) -> AbstractAsyncContextManager[None]:
        return self.admission(state, action=action, commit=(prepare, publish))

    async def guard_disabled_edit(self, db: AsyncSession, state: RouteState) -> None:
        if (
            state.config.enabled
            or state.transition is not None
            or state.owner is not None
        ):
            raise SupersededTransition()
        await self._require_state(db, state)

    async def publish_disabled_edit(
        self,
        db: AsyncSession,
        previous: RouteState,
        generation: str,
        publish: Callable[[RouteState], None],
    ) -> None:
        await db.flush()
        current = await self._route_state(db)
        if (
            current.binding != previous.binding
            or current.generation != generation
            or current.config.enabled
            or current.transition is not None
            or current.owner is not None
        ):
            raise SupersededTransition()
        event.listen(
            db.sync_session, "after_commit", lambda _: publish(current), once=True
        )

    @staticmethod
    async def _route_owner(
        db: AsyncSession, binding: CredentialBinding
    ) -> _RouteOwner | None:
        row = await db.get(SystemSetting, _ROUTES)
        if row is None:
            return None
        try:
            owner = _RouteOwner.model_validate(row.value)
            if owner.credential_binding == binding:
                return owner
        except ValidationError:
            pass
        else:
            if (
                owner.credential_binding.data_dir_fingerprint
                != binding.data_dir_fingerprint
            ):
                raise CopiedRouteOwnership()
        raise StaleTransition()

    async def recover_copied_routes(
        self, prove_absence: Callable[[], Awaitable[None]]
    ) -> None:
        await self.settings.ensure_credential_binding()
        async with self.settings.writer() as db:
            binding = await self.settings.credential_binding(db)
            row = await db.get(SystemSetting, _ROUTES)
            if row is None:
                raise ProxyError("proxy_configuration_error")
            try:
                owner = _RouteOwner.model_validate(row.value)
            except ValidationError:
                raise ProxyError("proxy_route_failed") from None
            if (
                owner.credential_binding.data_dir_fingerprint
                == binding.data_dir_fingerprint
            ):
                raise ProxyError("proxy_route_failed")
            intent = await db.get(SystemSetting, TRANSITION_KEY)
            if intent is not None:
                # A local or unrecognized intent may have acquired native state.
                self._bound(intent, owner.credential_binding)
            await prove_absence()
            await db.delete(row)
            if intent is not None:
                await db.delete(intent)
            repair = await db.get(SystemSetting, REPAIR_KEY)
            if repair is None:
                db.add(SystemSetting(key=REPAIR_KEY, value=COPIED_ROUTES_REPAIRED))
            else:
                repair.value = COPIED_ROUTES_REPAIRED
            add_event(db, "retry", "success")

    async def restore_routes(
        self,
        intent: Transition | None,
        expected: RouteState | None,
        stop: Callable[[], Awaitable[None]],
    ) -> None:
        async with self.settings.writer() as db:
            try:
                state = await self._route_state(db)
            except StaleTransition:
                if (
                    intent is None
                    and expected is None
                    and await db.get(SystemSetting, _ROUTES) is None
                ):
                    return
                raise
            if expected is not None:
                self._compare_state(state, expected)
            current = await self._pending(db)
            if intent is not None:
                if current != intent:
                    raise SupersededTransition()
            if current is not None:
                self._require_base(current, state.config, state.generation)
            if state.owner is not None or (
                current is not None and current.restore_required
            ):
                await stop()
                await self._retire_routes(db, state)

    async def _retire_routes(self, db: AsyncSession, state: RouteState) -> None:
        await self._require_state(db, state)
        row = await db.get(SystemSetting, _ROUTES)
        if row is not None:
            await db.delete(row)

    async def _route_state(self, db: AsyncSession) -> RouteState:
        binding = await self.settings.credential_binding(db)
        owner = await self._route_owner(db, binding)
        row = await db.get(SystemSetting, TRANSITION_KEY)
        if row is not None:
            self._bound(row, binding)
        config, generation = await self.settings.config_generation(db)
        return RouteState(
            binding,
            config,
            generation,
            dumps(row.value, sort_keys=True) if row is not None else None,
            owner,
        )

    @staticmethod
    def _compare_state(current: RouteState, expected: RouteState) -> None:
        if current.binding != expected.binding:
            raise StaleTransition()
        if current != expected:
            raise SupersededTransition()

    async def _require_state(self, db: AsyncSession, expected: RouteState) -> None:
        self._compare_state(await self._route_state(db), expected)

    @staticmethod
    def _bound(row: SystemSetting, binding: CredentialBinding) -> Transition:
        if (
            isinstance(row.value, dict)
            and row.value.get("credential_binding") != binding.model_dump()
        ):
            raise StaleTransition()
        try:
            return Transition.model_validate(row.value)
        except ValidationError:
            pass
        raise ProxyError("proxy_configuration_error")

    async def pending(self) -> Transition | None:
        async with self.settings.factory() as db:
            await self.settings.verify_database(db)
            return await self._pending(db)

    async def _pending(self, db: AsyncSession) -> Transition | None:
        row = await db.get(SystemSetting, TRANSITION_KEY)
        if row is None:
            return None
        return self._bound(row, await self.settings.credential_binding(db))

    async def stage(
        self,
        candidate: ManagedProxyConfig,
        action: PasswordIntent,
        *,
        restore_required: bool,
        abandon: bool = False,
        replaces: Transition | None = None,
    ) -> Transition:
        return await self._stage(
            candidate, action, restore_required, abandon=abandon, replaces=replaces
        )

    async def stage_disable(self, *, restore_required: bool = False) -> Transition:
        return await self._stage(None, "unchanged", restore_required, abandon=True)

    async def _stage(
        self,
        candidate: ManagedProxyConfig | None,
        action: PasswordIntent,
        restore_required: bool,
        *,
        abandon: bool,
        replaces: Transition | None = None,
    ) -> Transition:
        await self.settings.ensure_credential_binding()
        async with self.settings.writer() as db:
            binding = await self.settings.credential_binding(db)
            base, generation = await self.settings.config_generation(db)
            if action != "set":
                await self.settings.require_copied_route_credential(db)
            if candidate is None:
                candidate = base.model_copy(update={"enabled": False})
            if action == "clear":
                await self.settings.require_repaired(db)
            if replaces is not None:
                await self._owned(db, replaces)
            row = await db.get(SystemSetting, TRANSITION_KEY)
            if row is not None:
                try:
                    previous = self._bound(row, binding)
                except StaleTransition:
                    # An explicit repair or disable can replace a stale intent
                    # once no unverified durable route obligation remains.
                    if (
                        action != "set"
                        and not (
                            abandon and action == "unchanged" and not candidate.enabled
                        )
                    ) or await db.get(SystemSetting, _ROUTES) is not None:
                        raise
                else:
                    if (
                        not abandon
                        and action == "unchanged"
                        and previous.password_action != "unchanged"
                    ):
                        raise ProxyError("proxy_secret_unavailable")
                    restore_required |= previous.restore_required
            restore_required |= await self._route_owner(db, binding) is not None
            intent = Transition(
                operation_id=uuid4().hex,
                candidate=candidate.model_dump(include=set(CONFIG_FIELDS)),
                password_action=action,
                credential_binding=binding,
                base_config=base.model_dump(),
                base_generation=generation,
                restore_required=restore_required,
            )
            if row is None:
                db.add(SystemSetting(key=TRANSITION_KEY, value=intent.model_dump()))
            else:
                row.value = intent.model_dump()
        return intent

    async def _owned(
        self, db: AsyncSession, intent: Transition
    ) -> tuple[SystemSetting, Transition]:
        row = await db.get(SystemSetting, TRANSITION_KEY)
        if (
            row is None
            or not isinstance(row.value, dict)
            or row.value.get("operation_id") != intent.operation_id
        ):
            raise SupersededTransition()
        current = self._bound(row, await self.settings.credential_binding(db))
        if current.credential_binding != intent.credential_binding:
            raise StaleTransition()
        if current != intent:
            raise SupersededTransition()
        self._require_base(current, *await self.settings.config_generation(db))
        return row, current

    @staticmethod
    def _require_base(
        intent: Transition, config: ManagedProxyConfig, generation: str | None
    ) -> None:
        if (
            intent.base_config is not None
            and "base_generation" in intent.model_fields_set
        ):
            if (
                generation == intent.base_generation
                and config.model_dump() == intent.base_config
            ):
                return
            if (
                intent.password_action != "unchanged"
                and generation == intent.credential_generation
                and config.model_dump()
                == intent.base_config
                | {"password_configured": intent.password_action == "set"}
            ):
                return
        raise SupersededTransition()

    async def write_credential(
        self, intent: Transition, password: str | None
    ) -> Transition:
        if intent.password_action == "unchanged":
            return intent

        async def guard(db: AsyncSession) -> str:
            await self._owned(db, intent)
            if await db.get(SystemSetting, _ROUTES) is not None:
                raise SupersededTransition()
            return intent.credential_generation

        if intent.password_action == "set":
            await self.settings.ensure_credential_binding()
            # Record conclusive absence before a first write. Replacing a
            # present secret cannot be proven from presence after a crash.
            async with self.settings.writer() as db:
                row, current = await self._owned(db, intent)
                if password is None:
                    raise ProxyError("proxy_secret_unavailable")
                if await self.settings.password_value_in_transaction(db) is None:
                    intent = current.model_copy(update={"was_absent": True})
                    row.value = intent.model_dump()
            await self.settings.set_password(password, guard=guard)
        else:
            await self.settings.clear_password(guard=guard)
        async with self.settings.writer() as db:
            row, current = await self._owned(db, intent)
            committed = current.model_copy(update={"credential_committed": True})
            row.value = committed.model_dump()
            return committed

    async def commit(self, intent: Transition) -> RouteState:
        await self.settings.ensure_credential_binding()
        async with self.settings.writer() as db:
            row, current = await self._owned(db, intent)
            binding = await self.settings.credential_binding(db)
            if await self._route_owner(db, binding) is not None:
                raise SupersededTransition()
            check_password = current.password_action != "unchanged"
            config = await self.settings.update_in_transaction(
                db,
                current.candidate,
                require_password_recovery=check_password,
                operation_id=current.operation_id,
            )
            if check_password:
                present = (
                    await self.settings.password_value_in_transaction(db) is not None
                )
                required = current.password_action == "set"
                proved = (
                    not required or current.credential_committed or current.was_absent
                )
                if (
                    not proved
                    or config.password_configured != required
                    or present != required
                ):
                    raise ProxyError("proxy_secret_unavailable")
            await db.delete(row)
            return RouteState(binding, config, current.operation_id, None, None)
