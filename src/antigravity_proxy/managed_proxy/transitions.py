"""Durable, non-secret intent spanning the keyring and SQLite transactions."""

from typing import Literal, Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    PASSWORD_REF,
    ManagedProxyConfig,
    ProxyError,
)

_KEY = "managed_proxy.transition"
_ROUTES = "managed_proxy.route_ownership"
PasswordIntent = Literal["unchanged", "set", "clear"]


class Transition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    operation_id: str
    candidate: dict[str, object]
    password_action: PasswordIntent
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
        config = await self.settings.get_nonsecret(require_absent=(_ROUTES, _KEY))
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
            row = await db.get(SystemSetting, _KEY)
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
        async with self.settings.writer() as db:
            row = await db.get(SystemSetting, _KEY)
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
                restore_required=restore_required,
            )
            if row is None:
                db.add(SystemSetting(key=_KEY, value=intent.model_dump()))
            else:
                row.value = intent.model_dump()
        return intent

    async def _checkpoint(self, intent: Transition, *, finished: bool = False) -> None:
        async with self.settings.writer() as db:
            row = await db.get(SystemSetting, _KEY)
            if row is None or self._parse(row).operation_id != intent.operation_id:
                raise ProxyError("proxy_configuration_error")
            if finished:
                await db.delete(row)
            else:
                row.value = intent.model_dump()

    async def write_credential(self, intent: Transition, password: str | None) -> None:
        if intent.password_action == "unchanged":
            return
        if intent.password_action == "set":
            if password is None:
                raise ProxyError("proxy_secret_unavailable")
            # Record conclusive absence before a first write. Replacing a
            # present secret cannot be proven from presence after a crash.
            if await self.settings.credentials.get(PASSWORD_REF) is None:
                intent.was_absent = True
                await self._checkpoint(intent)
            await self.settings.set_password(password)
        else:
            await self.settings.clear_password()
        intent.credential_committed = True
        await self._checkpoint(intent)

    async def commit(self, intent: Transition) -> ManagedProxyConfig:
        if intent.password_action != "unchanged":
            current = await self.settings.get()
            present = await self.settings.credentials.get(PASSWORD_REF) is not None
            required = intent.password_action == "set"
            proved = not required or intent.credential_committed or intent.was_absent
            if (
                not proved
                or current.password_configured != required
                or present != required
            ):
                raise ProxyError("proxy_secret_unavailable")
        config = await self.settings.update(intent.candidate)
        await self._checkpoint(intent, finished=True)
        return config
