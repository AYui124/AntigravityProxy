import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.managed_proxy.audit import ProxyAudit, add_event
from antigravity_proxy.managed_proxy.credentials import (
    CredentialBinding,
    CredentialStore,
    data_dir_fingerprint,
)
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    PASSWORD_REF,
    ManagedProxyConfig,
    PasswordAction,
    ProxyCredentialRetryRequired,
    ProxyError,
    SupersededTransition,
)
from antigravity_proxy.services.resources import ResourceError, ResourceService

_CONFIG_KEY = "managed_proxy.config"
_PENDING_KEY = "managed_proxy.pending_password"
_INSTALLATION_KEY = "managed_proxy.installation"
PasswordGuard = Callable[[AsyncSession], Awaitable[None]]


class _PendingPassword(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    operation_id: str
    action: PasswordAction
    was_present: bool
    installation_id: str | None = None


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

    def _fingerprint(self) -> str:
        engine = self.factory.kw.get("bind")
        if isinstance(engine, AsyncEngine) and (database := engine.url.database):
            return data_dir_fingerprint(Path(database).parent)
        raise ProxyError("proxy_secret_unavailable")

    @staticmethod
    def _matching_binding(
        row: SystemSetting | None, fingerprint: str
    ) -> CredentialBinding | None:
        if row is not None:
            try:
                binding = CredentialBinding.model_validate(row.value)
                if binding.data_dir_fingerprint == fingerprint:
                    return binding
            except ValidationError:
                # Pre-release rows lack the directory fingerprint.
                pass
        return None

    async def ensure_credential_binding(self) -> CredentialBinding:
        """Initialize or rotate the binding before acquiring a configuration writer."""
        fingerprint = self._fingerprint()
        async with self.factory() as db:
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
            binding = self._matching_binding(row, fingerprint)
        if binding is not None:
            return binding
        async with self.writer() as db:
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
            binding = self._matching_binding(row, fingerprint)
            if binding is not None:
                return binding
            binding = CredentialBinding.new(fingerprint)
            if row is None:
                db.add(SystemSetting(key=_INSTALLATION_KEY, value=binding.model_dump()))
            else:
                row.value = binding.model_dump()
        return binding

    async def _row(self, db: AsyncSession) -> SystemSetting:
        row = await db.get(SystemSetting, _CONFIG_KEY)
        if row is None:
            row = SystemSetting(
                key=_CONFIG_KEY, value=ManagedProxyConfig().stored_values()
            )
            db.add(row)
        return row

    async def get_nonsecret(
        self, *, require_absent: tuple[str, ...] = ()
    ) -> ManagedProxyConfig:
        """Read desired settings and any admission markers in one SQLite snapshot."""
        async with self.factory() as db:
            rows = (
                await db.scalars(
                    select(SystemSetting).where(
                        SystemSetting.key.in_((_CONFIG_KEY, *require_absent))
                    )
                )
            ).all()
            if any(row.key != _CONFIG_KEY for row in rows):
                raise ProxyError("proxy_lost")
            return _validate(rows[0].value) if rows else ManagedProxyConfig()

    async def get(self) -> ManagedProxyConfig:
        async with self.factory() as db:
            rows = (
                await db.scalars(
                    select(SystemSetting).where(
                        SystemSetting.key.in_((_CONFIG_KEY, _PENDING_KEY))
                    )
                )
            ).all()
            if len(rows) == 1 and rows[0].key == _CONFIG_KEY:
                return _validate(rows[0].value)
        await self.ensure_credential_binding()
        async with self.locked_config() as (_, config):
            return config

    @asynccontextmanager
    async def locked_config(
        self,
    ) -> AsyncIterator[tuple[AsyncSession, ManagedProxyConfig]]:
        """Hold the same SQLite writer used by configuration and keyring mutations."""
        async with self.writer() as db:
            row = await self._row(db)
            await self._recover(db, row)
            yield db, _validate(row.value)

    async def update(self, patch: Mapping[str, object]) -> ManagedProxyConfig:
        try:
            await self.ensure_credential_binding()
            async with self.writer() as db:
                return await self.update_in_transaction(db, patch)
        except ProxyCredentialRetryRequired:
            raise
        except ProxyError as exc:
            await self.audit.record("config_update", "failure", error_code=exc.code)
            raise

    async def update_in_transaction(
        self,
        db: AsyncSession,
        patch: Mapping[str, object],
        *,
        require_password_recovery: bool = False,
    ) -> ManagedProxyConfig:
        """Apply the patch and its audit using the caller's SQLite writer."""
        if patch.keys() - CONFIG_FIELDS:
            raise ProxyError("proxy_configuration_error")
        row = await self._row(db)
        # A disable without a password action can leave an unrelated marker pending.
        if require_password_recovery or patch.get("enabled") is not False:
            await self._recover(db, row)
        before = _validate(row.value).stored_values()
        config = _validate(before | dict(patch))
        row.value = config.stored_values()
        changed = tuple(key for key in patch if before[key] != row.value[key])
        add_event(db, "config_update", "success", changed)
        return config

    @staticmethod
    def _complete(db: AsyncSession, row: SystemSetting, action: PasswordAction) -> None:
        values = _validate(row.value).stored_values()
        values["password_secret_ref"] = (
            PASSWORD_REF if action == "password_set" else None
        )
        row.value = values
        add_event(db, action, "success")

    async def _credential_binding(self, db: AsyncSession) -> CredentialBinding:
        with db.no_autoflush:
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
        binding = self._matching_binding(row, self._fingerprint())
        if binding is None:
            raise ProxyError("proxy_secret_unavailable")
        return binding

    async def password_value_in_transaction(self, db: AsyncSession) -> str | None:
        """Read the local native item without writing to SQLite."""
        return await self.credentials.get(
            PASSWORD_REF, await self._credential_binding(db)
        )

    async def password_value(self) -> str | None:
        async with self.factory() as db:
            return await self.password_value_in_transaction(db)

    async def password_is_configured(self) -> bool:
        try:
            return await self.password_value() is not None
        except ProxyError:
            return False

    async def _recover(
        self, db: AsyncSession, row: SystemSetting, *, explicit_retry: bool = False
    ) -> None:
        marker = await db.get(SystemSetting, _PENDING_KEY)
        if marker is None:
            return
        try:
            pending = _PendingPassword.model_validate(marker.value)
        except ValidationError:
            raise ProxyError("proxy_configuration_error") from None
        binding = await self._credential_binding(db)
        proved = False
        if pending.installation_id == binding.installation_id:
            present = await self.credentials.get(PASSWORD_REF, binding) is not None
            proved = (pending.action == "password_cleared" and not present) or (
                pending.action == "password_set" and not pending.was_present and present
            )
        if proved:
            self._complete(db, row, pending.action)
        elif explicit_retry:
            add_event(
                db, pending.action, "failure", error_code="proxy_secret_unavailable"
            )
        else:
            # Presence alone cannot distinguish an old credential from its replacement.
            raise ProxyCredentialRetryRequired(pending.action)
        await db.delete(marker)
        await db.flush()

    async def _password(
        self, action: PasswordAction, password: str | None, guard: PasswordGuard | None
    ) -> None:
        try:
            await self.ensure_credential_binding()
            async with self.writer() as db:
                if guard is not None:
                    await guard(db)
                row = await self._row(db)
                _validate(row.value)
                if action == "password_set" and not isinstance(password, str):
                    raise ProxyError("proxy_configuration_error")
                await self._recover(db, row, explicit_retry=True)
                binding = await self._credential_binding(db)
                was_present = (
                    await self.credentials.get(PASSWORD_REF, binding) is not None
                )
                if action == "password_cleared" and not was_present:
                    # No external mutation remains. Commit the reference and audit now.
                    self._complete(db, row, action)
                    return
                pending = _PendingPassword(
                    operation_id=uuid4().hex,
                    action=action,
                    was_present=was_present,
                    installation_id=binding.installation_id,
                )
                db.add(SystemSetting(key=_PENDING_KEY, value=pending.model_dump()))
        except SupersededTransition:
            raise
        except ProxyError as exc:
            await self.audit.record(action, "failure", error_code=exc.code)
            raise

        # The intent is durable. Serialize the native mutation and its finalization
        # against recovery and other writers, including those in other processes.
        try:
            async with self.writer() as db:
                if guard is not None:
                    await guard(db)
                marker = await db.get(SystemSetting, _PENDING_KEY)
                if marker is None or marker.value != pending.model_dump():
                    # An explicit retry or conclusive recovery already consumed it.
                    raise ProxyCredentialRetryRequired(action)
                row = await self._row(db)
                binding = await self._credential_binding(db)
                if pending.installation_id != binding.installation_id:
                    raise ProxyCredentialRetryRequired(action)
                if password is None:
                    await self.credentials.delete(PASSWORD_REF, binding)
                else:
                    await self.credentials.set(PASSWORD_REF, binding, password)
                self._complete(db, row, action)
                await db.delete(marker)
            return
        except SupersededTransition:
            raise
        except (SQLAlchemyError, ResourceError, ProxyError):
            pass
        # Keep the intent available after an ambiguous commit or native outcome.
        raise ProxyCredentialRetryRequired(action)

    async def _finish_password_change(
        self, action: PasswordAction, password: str | None, guard: PasswordGuard | None
    ) -> None:
        # Native keyring I/O keeps running after cancellation of its awaiting task.
        # Keep its SQLite writer until the reference and audit are committed.
        operation = asyncio.create_task(self._password(action, password, guard))
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError:
            await asyncio.shield(operation)
            raise

    async def set_password(
        self, password: str, *, guard: PasswordGuard | None = None
    ) -> None:
        await self._finish_password_change("password_set", password, guard)

    async def clear_password(self, *, guard: PasswordGuard | None = None) -> None:
        await self._finish_password_change("password_cleared", None, guard)
