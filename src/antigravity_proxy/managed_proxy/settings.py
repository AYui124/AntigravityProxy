import asyncio
from collections.abc import Mapping

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.managed_proxy.audit import ProxyAudit, add_event
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    PASSWORD_REF,
    ManagedProxyConfig,
    ProxyAuditAction,
    ProxyError,
)
from antigravity_proxy.services.resources import ResourceService

_CONFIG_KEY = "managed_proxy.config"


def _validate(values: object) -> ManagedProxyConfig:
    try:
        return ManagedProxyConfig.model_validate(values)
    except ValidationError:
        pass
    raise ProxyError("proxy_configuration_error")


class ManagedProxySettingsService(ResourceService):
    def __init__(
        self,
        factory: async_sessionmaker[AsyncSession],
        credentials: CredentialStore | None = None,
    ):
        super().__init__(factory)
        self.credentials = credentials if credentials is not None else CredentialStore()
        self.audit = ProxyAudit(factory)

    async def _row(self, db: AsyncSession) -> SystemSetting:
        row = await db.get(SystemSetting, _CONFIG_KEY)
        if row is None:
            row = SystemSetting(
                key=_CONFIG_KEY, value=ManagedProxyConfig().stored_values()
            )
            db.add(row)
        return row

    async def get(self) -> ManagedProxyConfig:
        async with self.factory() as db:
            row = await db.get(SystemSetting, _CONFIG_KEY)
            if row is not None:
                return _validate(row.value)
        async with self.writer() as db:
            return _validate((await self._row(db)).value)

    async def update(self, patch: Mapping[str, object]) -> ManagedProxyConfig:
        try:
            if patch.keys() - CONFIG_FIELDS:
                raise ProxyError("proxy_configuration_error")
            async with self.writer() as db:
                row = await self._row(db)
                before = _validate(row.value).stored_values()
                config = _validate(before | dict(patch))
                row.value = config.stored_values()
                changed = tuple(key for key in patch if before[key] != row.value[key])
                add_event(db, "config_update", "success", changed)
                return config
        except ProxyError as exc:
            await self.audit.record("config_update", "failure", error_code=exc.code)
            raise

    async def _password(self, action: ProxyAuditAction, password: str | None) -> None:
        try:
            async with self.writer() as db:
                row = await self._row(db)
                values = _validate(row.value).stored_values()
                if action == "password_set" and not isinstance(password, str):
                    raise ProxyError("proxy_configuration_error")
                values["password_secret_ref"] = (
                    PASSWORD_REF if password is not None else None
                )
                row.value = values
                add_event(db, action, "success")
                # Check database constraints before touching the external store.
                await db.flush()
                if password is None:
                    await self.credentials.delete(PASSWORD_REF)
                else:
                    await self.credentials.set(PASSWORD_REF, password)
        except ProxyError as exc:
            await self.audit.record(action, "failure", error_code=exc.code)
            raise

    async def _finish_password_change(
        self, action: ProxyAuditAction, password: str | None
    ) -> None:
        # Native keyring I/O keeps running after cancellation of its awaiting task.
        # Keep its SQLite writer until the reference and audit are committed.
        operation = asyncio.create_task(self._password(action, password))
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError:
            await asyncio.shield(operation)
            raise

    async def set_password(self, password: str) -> None:
        await self._finish_password_change("password_set", password)

    async def clear_password(self) -> None:
        await self._finish_password_change("password_cleared", None)
