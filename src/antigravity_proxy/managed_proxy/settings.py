import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.db.session import (
    SQLiteDatabaseIdentity,
    SQLiteIdentityError,
    sqlite_database_identity,
)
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
    ProxyDatabaseIdentityError,
    ProxyError,
    SupersededTransition,
)
from antigravity_proxy.services.resources import ResourceError, ResourceService

_CONFIG_KEY = "managed_proxy.config"
_CONFIG_GENERATION_KEY = "managed_proxy.config_generation"
_PENDING_KEY = "managed_proxy.pending_password"
_INSTALLATION_KEY = "managed_proxy.installation"
REPAIR_KEY = "managed_proxy.credential_repair_required"
COPIED_ROUTES_REPAIRED = "copied_routes_repaired"
TRANSITION_KEY = "managed_proxy.transition"
PasswordGuard = Callable[[AsyncSession], Awaitable[str]]
PasswordPublication = Callable[[AsyncSession], Awaitable[None]]


class _PendingPassword(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    operation_id: str
    action: PasswordAction
    was_present: bool
    credential_binding: CredentialBinding | None = None
    config_generation: str | None = None
    # Old journals can be displayed and retried, but never prove a mutation.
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
        super().__init__(factory, write_guard=self.verify_database)
        self.credentials = credentials if credentials is not None else CredentialStore()
        self.audit = ProxyAudit(factory, write_guard=self.verify_database)

    @staticmethod
    async def _database_identity(db: AsyncSession) -> SQLiteDatabaseIdentity:
        try:
            return sqlite_database_identity(await db.connection())
        except SQLiteIdentityError:
            pass
        raise ProxyDatabaseIdentityError()

    async def verify_database(self, db: AsyncSession) -> None:
        await self._database_identity(db)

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
        async with self.factory() as db:
            identity = await self._database_identity(db)
            fingerprint = data_dir_fingerprint(identity.path.parent)
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
            binding = self._matching_binding(row, fingerprint)
        if binding is not None:
            return binding
        async with self.writer() as db:
            if await self._database_identity(db) != identity:
                raise ProxyError("proxy_secret_unavailable")
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
            binding = self._matching_binding(row, fingerprint)
            if binding is not None:
                return binding
            await self._mark_repair_if_authenticated(db)
            binding = CredentialBinding.new(fingerprint)
            if row is None:
                db.add(SystemSetting(key=_INSTALLATION_KEY, value=binding.model_dump()))
            else:
                row.value = binding.model_dump()
        return binding

    async def _mark_repair_if_authenticated(self, db: AsyncSession) -> None:
        if await db.get(SystemSetting, REPAIR_KEY) is not None:
            return
        config = await db.get(SystemSetting, _CONFIG_KEY)
        transition = await db.get(SystemSetting, TRANSITION_KEY)
        if (
            (config is not None and _validate(config.value).password_configured)
            or await db.get(SystemSetting, _PENDING_KEY) is not None
            or (
                transition is not None
                and isinstance(transition.value, dict)
                and transition.value.get("password_action") in ("set", "clear")
            )
        ):
            db.add(SystemSetting(key=REPAIR_KEY, value=True))

    async def require_repaired(self, db: AsyncSession) -> None:
        with db.no_autoflush:
            if await db.get(SystemSetting, REPAIR_KEY) is not None:
                raise ProxyError("proxy_secret_unavailable")

    async def require_copied_route_credential(self, db: AsyncSession) -> None:
        repair = await db.get(SystemSetting, REPAIR_KEY)
        if repair is not None and repair.value == COPIED_ROUTES_REPAIRED:
            raise ProxyError("proxy_secret_unavailable")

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
            await self._database_identity(db)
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
            await self._database_identity(db)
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

    async def config_generation(
        self, db: AsyncSession
    ) -> tuple[ManagedProxyConfig, str | None]:
        config = await db.get(SystemSetting, _CONFIG_KEY)
        generation = await db.get(SystemSetting, _CONFIG_GENERATION_KEY)
        if generation is not None and not isinstance(generation.value, str):
            raise ProxyError("proxy_configuration_error")
        return (
            _validate(config.value) if config is not None else ManagedProxyConfig(),
            generation.value if generation is not None else None,
        )

    async def _set_config_generation(self, db: AsyncSession, generation: str) -> None:
        row = await db.get(SystemSetting, _CONFIG_GENERATION_KEY)
        if row is None:
            db.add(SystemSetting(key=_CONFIG_GENERATION_KEY, value=generation))
        else:
            row.value = generation

    async def require_launch_credentials(self, db: AsyncSession) -> None:
        await self.require_repaired(db)
        if await db.get(SystemSetting, _PENDING_KEY) is not None:
            raise ProxyError("proxy_secret_unavailable")

    @asynccontextmanager
    async def locked_config(
        self,
    ) -> AsyncIterator[tuple[AsyncSession, ManagedProxyConfig]]:
        """Hold the same SQLite writer used by configuration and keyring mutations."""
        async with self.writer() as db:
            yield db, await self.recover_config(db)

    async def recover_config(self, db: AsyncSession) -> ManagedProxyConfig:
        row = await self._row(db)
        await self._recover(db, row)
        return _validate(row.value)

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
        operation_id: str | None = None,
    ) -> ManagedProxyConfig:
        """Apply the patch and its audit using the caller's SQLite writer."""
        if patch.keys() - CONFIG_FIELDS:
            raise ProxyError("proxy_configuration_error")
        if patch.get("enabled") is True:
            await self.require_repaired(db)
        row = await self._row(db)
        # A disable without a password action can leave an unrelated marker pending.
        if require_password_recovery or patch.get("enabled") is not False:
            await self._recover(db, row)
        before = _validate(row.value).stored_values()
        config = _validate(before | dict(patch))
        row.value = config.stored_values()
        changed = tuple(key for key in patch if before[key] != row.value[key])
        add_event(db, "config_update", "success", changed)
        await self._set_config_generation(db, operation_id or uuid4().hex)
        return config

    async def _complete(
        self,
        db: AsyncSession,
        row: SystemSetting,
        action: PasswordAction,
        generation: str | None = None,
    ) -> None:
        values = _validate(row.value).stored_values()
        values["password_secret_ref"] = (
            PASSWORD_REF if action == "password_set" else None
        )
        row.value = values
        add_event(db, action, "success")
        await self._set_config_generation(db, generation or uuid4().hex)

    async def _credential_context(
        self, db: AsyncSession
    ) -> tuple[CredentialBinding, SQLiteDatabaseIdentity]:
        identity = await self._database_identity(db)
        with db.no_autoflush:
            row = await db.get(SystemSetting, _INSTALLATION_KEY)
        binding = self._matching_binding(
            row, data_dir_fingerprint(identity.path.parent)
        )
        if binding is None:
            raise ProxyError("proxy_secret_unavailable")
        return binding, identity

    async def credential_binding(self, db: AsyncSession) -> CredentialBinding:
        binding, _ = await self._credential_context(db)
        return binding

    async def password_value_in_transaction(self, db: AsyncSession) -> str | None:
        """Read the local native item without writing to SQLite."""
        binding, identity = await self._credential_context(db)
        return await self.credentials.get(PASSWORD_REF, binding, verify=identity.verify)

    async def password_value(self) -> str | None:
        async with self.factory() as db:
            return await self.password_value_in_transaction(db)

    async def password_for_config(
        self, config: ManagedProxyConfig, db: AsyncSession | None = None
    ) -> str | None:
        if db is None:
            async with self.factory() as session:
                return await self.password_for_config(config, session)
        await self._database_identity(db)
        await self.require_repaired(db)
        if config.password_secret_ref is None:
            return None
        value = await self.password_value_in_transaction(db)
        if value is None:
            raise ProxyError("proxy_secret_unavailable")
        return value

    async def password_is_configured(self) -> bool:
        try:
            async with self.factory() as db:
                await self._database_identity(db)
                await self.require_repaired(db)
                return await self.password_value_in_transaction(db) is not None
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
        binding, identity = await self._credential_context(db)
        proved = False
        if (
            pending.credential_binding == binding
            and await db.get(SystemSetting, REPAIR_KEY) is None
        ):
            present = (
                await self.credentials.get(
                    PASSWORD_REF, binding, verify=identity.verify
                )
                is not None
            )
            proved = (pending.action == "password_cleared" and not present) or (
                pending.action == "password_set" and not pending.was_present and present
            )
        if proved:
            await self._complete(db, row, pending.action, pending.config_generation)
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
        self,
        action: PasswordAction,
        password: str | None,
        guard: PasswordGuard | None,
        publish: PasswordPublication | None,
    ) -> None:
        try:
            await self.ensure_credential_binding()
            async with self.writer() as db:
                generation = await guard(db) if guard is not None else None
                row = await self._row(db)
                _validate(row.value)
                if action == "password_cleared":
                    await self.require_repaired(db)
                elif not isinstance(password, str):
                    raise ProxyError("proxy_configuration_error")
                await self._recover(db, row, explicit_retry=True)
                binding, identity = await self._credential_context(db)
                was_present = (
                    await self.credentials.get(
                        PASSWORD_REF, binding, verify=identity.verify
                    )
                    is not None
                )
                if action == "password_cleared" and not was_present:
                    if _validate(row.value).password_configured:
                        raise ProxyError("proxy_secret_unavailable")
                    await self._complete(db, row, action, generation)
                    if publish is not None:
                        await publish(db)
                    return
                pending = _PendingPassword(
                    operation_id=uuid4().hex,
                    action=action,
                    was_present=was_present,
                    credential_binding=binding,
                    config_generation=generation,
                )
                db.add(
                    SystemSetting(
                        key=_PENDING_KEY, value=pending.model_dump(exclude_none=True)
                    )
                )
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
                if marker is None or marker.value != pending.model_dump(
                    exclude_none=True
                ):
                    # An explicit retry or conclusive recovery already consumed it.
                    raise ProxyCredentialRetryRequired(action)
                row = await self._row(db)
                binding, identity = await self._credential_context(db)
                if pending.credential_binding != binding:
                    raise ProxyCredentialRetryRequired(action)
                if password is None:
                    await self.require_repaired(db)
                    await self.credentials.delete(
                        PASSWORD_REF, binding, verify=identity.verify
                    )
                else:
                    await self.credentials.set(
                        PASSWORD_REF, binding, password, verify=identity.verify
                    )
                    repair = await db.get(SystemSetting, REPAIR_KEY)
                    if repair is not None:
                        await db.delete(repair)
                await self._complete(db, row, action, pending.config_generation)
                await db.delete(marker)
                if publish is not None:
                    await publish(db)
            return
        except SupersededTransition:
            raise
        except (SQLAlchemyError, ResourceError, ProxyError):
            pass
        # Keep the intent available after an ambiguous commit or native outcome.
        raise ProxyCredentialRetryRequired(action)

    async def _finish_password_change(
        self,
        action: PasswordAction,
        password: str | None,
        guard: PasswordGuard | None,
        publish: PasswordPublication | None,
    ) -> None:
        # Native keyring I/O keeps running after cancellation of its awaiting task.
        # Keep its SQLite writer until the reference and audit are committed.
        operation = asyncio.create_task(
            self._password(action, password, guard, publish)
        )
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError:
            await asyncio.shield(operation)
            raise

    async def set_password(
        self,
        password: str,
        *,
        guard: PasswordGuard | None = None,
        publish: PasswordPublication | None = None,
    ) -> None:
        await self._finish_password_change("password_set", password, guard, publish)

    async def clear_password(
        self,
        *,
        guard: PasswordGuard | None = None,
        publish: PasswordPublication | None = None,
    ) -> None:
        await self._finish_password_change("password_cleared", None, guard, publish)
