"""Durable, non-secret intent spanning the keyring and SQLite transactions."""

from typing import Literal, Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.managed_proxy.credentials import CredentialBinding
from antigravity_proxy.managed_proxy.settings import (
    TRANSITION_KEY,
    ManagedProxySettingsService,
)
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    ManagedProxyConfig,
    ProxyError,
    SupersededTransition,
)

_ROUTES = "managed_proxy.route_ownership"
PasswordIntent = Literal["unchanged", "set", "clear"]


class Transition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    operation_id: str
    candidate: dict[str, object]
    password_action: PasswordIntent
    credential_binding: CredentialBinding | None = None
    was_absent: bool = False
    credential_committed: bool = False
    restore_required: bool

    @model_validator(mode="after")
    def check_candidate(self) -> Self:
        if set(self.candidate) != CONFIG_FIELDS:
            raise ValueError("Invalid candidate fields")
        ManagedProxyConfig.model_validate(self.candidate)
        return self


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
            return await db.get(SystemSetting, _ROUTES) is not None

    async def set_routes_owned(self, owned: bool) -> None:
        # The obligation survives even after a successful enable has removed
        # its config transition. Presence alone means restore before admission.
        async with self.settings.writer() as db:
            row = await db.get(SystemSetting, _ROUTES)
            if row is None and owned:
                db.add(SystemSetting(key=_ROUTES, value={"owned": True}))
            elif row is not None and not owned:
                await db.delete(row)

    @staticmethod
    def _parse(row: SystemSetting) -> Transition:
        try:
            return Transition.model_validate(row.value)
        except ValidationError:
            pass
        raise ProxyError("proxy_configuration_error")

    async def pending(self) -> Transition | None:
        async with self.settings.factory() as db:
            row = await db.get(SystemSetting, TRANSITION_KEY)
            return self._parse(row) if row is not None else None

    async def stage(
        self,
        candidate: ManagedProxyConfig,
        action: PasswordIntent,
        *,
        restore_required: bool,
        abandon: bool = False,
    ) -> Transition:
        values = candidate.model_dump(include=set(CONFIG_FIELDS))
        await self.settings.ensure_credential_binding()
        async with self.settings.writer() as db:
            binding = await self.settings.credential_binding(db)
            if action == "clear":
                await self.settings.require_repaired(db)
            row = await db.get(SystemSetting, TRANSITION_KEY)
            if row is not None:
                previous = self._parse(row)
                if (
                    not abandon
                    and action == "unchanged"
                    and previous.password_action != "unchanged"
                ):
                    raise ProxyError("proxy_secret_unavailable")
                restore_required |= previous.restore_required
            intent = Transition(
                operation_id=uuid4().hex,
                candidate=values,
                password_action=action,
                credential_binding=binding,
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
        if row is not None:
            current = self._parse(row)
            if (
                current.operation_id == intent.operation_id
                and current.password_action == intent.password_action
            ):
                if (
                    current.credential_binding != intent.credential_binding
                    or current.credential_binding
                    != await self.settings.credential_binding(db)
                ):
                    raise ProxyError("proxy_secret_unavailable")
                return row, current
        raise SupersededTransition()

    async def write_credential(self, intent: Transition, password: str | None) -> None:
        if intent.password_action == "unchanged":
            return

        async def guard(db: AsyncSession) -> None:
            await self._owned(db, intent)

        if intent.password_action == "set":
            await self.settings.ensure_credential_binding()
            # Record conclusive absence before a first write. Replacing a
            # present secret cannot be proven from presence after a crash.
            async with self.settings.writer() as db:
                row, current = await self._owned(db, intent)
                if password is None:
                    raise ProxyError("proxy_secret_unavailable")
                if await self.settings.password_value_in_transaction(db) is None:
                    current.was_absent = True
                    row.value = current.model_dump()
            await self.settings.set_password(password, guard=guard)
        else:
            await self.settings.clear_password(guard=guard)
        async with self.settings.writer() as db:
            row, current = await self._owned(db, intent)
            current.credential_committed = True
            row.value = current.model_dump()

    async def commit(self, intent: Transition) -> ManagedProxyConfig:
        await self.settings.ensure_credential_binding()
        async with self.settings.writer() as db:
            row, current = await self._owned(db, intent)
            check_password = current.password_action != "unchanged"
            config = await self.settings.update_in_transaction(
                db, current.candidate, require_password_recovery=check_password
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
            return config
