import asyncio
import json
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from hashlib import sha256
from threading import Event
from uuid import UUID

import pytest
from sqlalchemy import event, select, text

from antigravity_proxy.db.models import ProxyAuditEvent, SystemSetting
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.managed_proxy.credentials import (
    CredentialBinding,
    CredentialStore,
)
from antigravity_proxy.managed_proxy.settings import (
    REPAIR_KEY,
    ManagedProxySettingsService,
)
from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
from antigravity_proxy.managed_proxy.types import (
    PASSWORD_REF,
    ManagedProxyConfig,
    ProxyError,
)
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings

from .fakes import Rig, config


class MemoryBackend:
    def __init__(self):
        self.items = {}
        self.locked = False

    def get_password(self, service, username):
        if self.locked:
            raise RuntimeError("private backend details")
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        if self.locked:
            raise RuntimeError("private backend details")
        self.items[service, username] = password

    def delete_password(self, service, username):
        if self.locked:
            raise RuntimeError("private backend details")
        del self.items[service, username]


@asynccontextmanager
async def deployment(path, *, legacy=False, migrate=True):
    settings = Settings(data_dir=path)
    if legacy:
        from alembic import command
        from alembic.config import Config

        config = Config("alembic.ini")
        config.attributes["database_url"] = settings.database_url
        command.upgrade(config, "0005_managed_proxy_audit")
        engine = create_engine(settings)
        try:
            async with session_factory(engine).begin() as db:
                db.add(
                    SystemSetting(
                        key="managed_proxy.config",
                        value=ManagedProxyConfig(
                            password_secret_ref=PASSWORD_REF
                        ).stored_values(),
                    )
                )
        finally:
            await engine.dispose()
    if migrate:
        run_migrations(settings.database_url)
    engine = create_engine(settings)
    try:
        yield session_factory(engine)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_deployments_share_backend_without_sharing_credentials(tmp_path, caplog):
    backend = MemoryBackend()
    async with deployment(tmp_path / "one") as one, deployment(tmp_path / "two") as two:
        first = ManagedProxySettingsService(one, CredentialStore(backend))
        other = ManagedProxySettingsService(two, CredentialStore(backend))
        await first.set_password("isolation-canary-a")
        await other.clear_password()
        assert "isolation-canary-a" in backend.items.values()
        await other.set_password("isolation-canary-b")
        await first.set_password("isolation-canary-c")
        assert set(backend.items.values()) == {
            "isolation-canary-b",
            "isolation-canary-c",
        }
    async with deployment(tmp_path / "one") as one:
        restarted = ManagedProxySettingsService(one, CredentialStore(backend))
        await restarted.clear_password()
        assert list(backend.items.values()) == ["isolation-canary-b"]
        async with one() as db:
            values = (await db.scalars(select(SystemSetting.value))).all()
            assert "isolation-canary" not in json.dumps(values)
    assert "isolation-canary" not in caplog.text


@pytest.mark.asyncio
async def test_upgraded_databases_never_touch_ambiguous_legacy_items(tmp_path, caplog):
    legacy_slot = ("AntigravityProxy", PASSWORD_REF)
    owner_slot = ("AntigravityProxy.managed-proxy-legacy-owner", PASSWORD_REF)
    attempts = []

    class TracedBackend(MemoryBackend):
        def get_password(self, service, username):
            attempts.append((service, username))
            return super().get_password(service, username)

        def set_password(self, service, username, password):
            attempts.append((service, username))
            return super().set_password(service, username, password)

        def delete_password(self, service, username):
            attempts.append((service, username))
            return super().delete_password(service, username)

    backend = TracedBackend()
    canary = "private-" + "legacy-isolation-sentinel"
    backend.items[legacy_slot] = canary
    async with (
        deployment(tmp_path / "one", legacy=True) as one,
        deployment(tmp_path / "two", legacy=True) as two,
    ):
        first = ManagedProxySettingsService(one, CredentialStore(backend))
        stale = ManagedProxySettingsService(two, CredentialStore(backend))
        assert await asyncio.gather(first.password_value(), stale.password_value()) == [
            None,
            None,
        ]
        await first.set_password("explicit credential")
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await stale.clear_password()
        assert await first.password_value() == "explicit credential"
        await first.clear_password()
        assert await stale.password_value() is None
        assert backend.items == {legacy_slot: canary}
        assert legacy_slot not in attempts and owner_slot not in attempts
    assert canary not in caplog.text


@pytest.mark.parametrize("mode", ["clone", "move"])
@pytest.mark.asyncio
async def test_transferred_database_cannot_use_or_mutate_source_item(tmp_path, mode):
    backend = MemoryBackend()
    source_dir, target_dir = tmp_path / "source", tmp_path / "target"
    source = AppPaths.from_data_dir(source_dir).database
    target = AppPaths.from_data_dir(target_dir).database
    target_dir.mkdir()
    canary = "original-" + "transfer-isolation-sentinel"
    async with deployment(source_dir) as sessions:
        owner = ManagedProxySettingsService(sessions, CredentialStore(backend))
        await owner.update(config().model_dump(exclude={"password_configured"}))
        await owner.set_password(canary)
        async with sessions() as db:
            original = (await db.get(SystemSetting, "managed_proxy.installation")).value
        if mode == "clone":
            with (
                closing(sqlite3.connect(source)) as live,
                closing(sqlite3.connect(target)) as clone,
            ):
                live.backup(clone)
    if mode == "move":
        source.replace(target)
    async with deployment(target_dir) as sessions:
        rig = Rig(sessions, target_dir)
        moved = rig.settings
        moved.credentials = CredentialStore(backend)
        await rig.manager.start()
        try:
            suspended = await rig.manager.retry()
            assert suspended.phase == "suspended"
            assert suspended.error_code == "proxy_secret_unavailable"
            assert not rig.platform.preflight_started.is_set()
            assert await moved.password_value() is None
            with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
                await moved.clear_password()
            assert list(backend.items.values()) == [canary]
            repaired = await rig.manager.apply(config(), "new credential", True)
            assert repaired.phase == "ready"
            assert await moved.password_value() == "new credential"
            await moved.clear_password()
            assert list(backend.items.values()) == [canary]
        finally:
            await rig.manager.close()
        async with sessions() as db:
            binding = (await db.get(SystemSetting, "managed_proxy.installation")).value
            assert binding["installation_id"] != original["installation_id"]
            assert binding["data_dir_fingerprint"] != original["data_dir_fingerprint"]
    if mode == "clone":
        async with deployment(source_dir) as sessions:
            owner = ManagedProxySettingsService(sessions, CredentialStore(backend))
            assert await owner.password_value() == canary


@pytest.mark.asyncio
async def test_online_backup_of_ready_tunnel_requires_route_recovery_and_password(
    tmp_path,
):
    source_dir, target_dir = tmp_path / "source", tmp_path / "target"
    target_dir.mkdir()
    attempts = []

    class TracedBackend(MemoryBackend):
        def get_password(self, service, username):
            attempts.append((service, username))
            return super().get_password(service, username)

        def set_password(self, service, username, password):
            attempts.append((service, username))
            return super().set_password(service, username, password)

        def delete_password(self, service, username):
            attempts.append((service, username))
            return super().delete_password(service, username)

    backend = TracedBackend()
    async with deployment(source_dir) as source_sessions:
        source = Rig(source_sessions, source_dir)
        source.settings.credentials = CredentialStore(backend)
        await source.manager.start()
        try:
            ready = await source.manager.apply(config(), "source credential", True)
            assert ready.phase == "ready"
            (source_slot,) = backend.items
            with (
                closing(
                    sqlite3.connect(AppPaths.from_data_dir(source_dir).database)
                ) as live,
                closing(
                    sqlite3.connect(AppPaths.from_data_dir(target_dir).database)
                ) as copy,
            ):
                live.backup(copy)
            attempts.clear()
            async with deployment(target_dir) as target_sessions:
                target = Rig(target_sessions, target_dir)
                target.settings.credentials = CredentialStore(backend)
                # The native namespace boundary is covered by platform adapter tests.
                native_state_absent = False

                async def prove_absence():
                    if not native_state_absent:
                        raise ProxyError("proxy_route_failed")

                target.platform.prove_no_route_ownership = prove_absence
                await target.manager.start()
                try:
                    assert (
                        await target.manager.status()
                    ).copied_route_recovery_required
                    assert not target.platform.preflight_started.is_set()
                    assert (await target.manager.retry()).phase != "ready"
                    assert (
                        await target.manager.apply(config(), "premature password", True)
                    ).phase != "ready"
                    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
                        await target.manager.recover_copied_routes(confirmed=False)
                    with pytest.raises(ProxyError, match="^proxy_route_failed$"):
                        await target.manager.recover_copied_routes(confirmed=True)
                    native_state_absent = True
                    recovered = await target.manager.recover_copied_routes(
                        confirmed=True
                    )
                    assert recovered.phase == "suspended"
                    assert not recovered.copied_route_recovery_required
                    assert (
                        await target.manager.disable()
                    ).error_code == "proxy_secret_unavailable"
                    assert (
                        await target.manager.retry()
                    ).error_code == "proxy_secret_unavailable"
                    with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
                        async with target.manager.acquire("models"):
                            pytest.fail("clone admitted before explicit password")
                    ready = await target.manager.apply(
                        config(), "target credential", True
                    )
                    assert ready.phase == "ready"
                finally:
                    await target.manager.close()
            assert source_slot not in attempts
            assert backend.items[source_slot] == "source credential"
            assert (await source.manager.status()).phase == "ready"
            assert await source.manager.verify_admission() > 0
        finally:
            await source.manager.close()


@pytest.mark.asyncio
async def test_directory_aliases_and_restart_use_full_binding(
    tmp_path, windows_junction_chain
):
    backend = MemoryBackend()
    directory = tmp_path / "MixedCase%20"
    directory.mkdir()
    if os.name == "nt":
        alias, _ = windows_junction_chain(directory)
        aliases = [alias, directory.with_name(directory.name.swapcase())]
    else:
        alias = tmp_path / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        aliases = [alias]
    aliases += [directory / ".." / directory.name, directory]
    async with deployment(directory) as sessions:
        first = ManagedProxySettingsService(sessions, CredentialStore(backend))
        await first.set_password("credential")
        async with sessions() as db:
            binding = (await db.get(SystemSetting, "managed_proxy.installation")).value
        identity = UUID(binding["installation_id"])
        assert identity.version == 4
        fingerprint = sha256(os.fsencode(directory.resolve(strict=True))).hexdigest()
        assert binding["data_dir_fingerprint"] == fingerprint
        ((native_item, native_reference),) = backend.items
        assert str(identity) in native_item and fingerprint in native_item
        assert native_reference == "managed-proxy-upstream"
        assert str(directory) not in json.dumps(binding)
    for path in aliases:
        async with deployment(path) as sessions:
            reopened = ManagedProxySettingsService(sessions, CredentialStore(backend))
            await reopened.update({"probe_timeout_seconds": 8})
            assert await reopened.password_value() == "credential"
            async with sessions() as db:
                assert (
                    await db.get(SystemSetting, "managed_proxy.installation")
                ).value == binding


@pytest.mark.asyncio
async def test_concurrent_binding_initialization_converges_across_engines(tmp_path):
    backend = MemoryBackend()
    async with (
        deployment(tmp_path) as one,
        deployment(tmp_path, migrate=False) as two,
    ):
        async with one.begin() as db:
            await db.delete(await db.get(SystemSetting, "managed_proxy.installation"))
        first = ManagedProxySettingsService(one, CredentialStore(backend))
        second = ManagedProxySettingsService(two, CredentialStore(backend))
        first_binding, second_binding = await asyncio.gather(
            first.ensure_credential_binding(), second.ensure_credential_binding()
        )
        assert first_binding == second_binding
        await first.set_password("first startup credential")
        assert await second.password_value() == "first startup credential"
        assert len(backend.items) == 1
        async with two() as db:
            binding = (await db.get(SystemSetting, "managed_proxy.installation")).value
        assert next(iter(backend.items))[0].endswith(binding["data_dir_fingerprint"])


@pytest.mark.asyncio
async def test_secret_lookup_does_not_flush_caller_config_writes(database):
    service = ManagedProxySettingsService(database, CredentialStore(MemoryBackend()))
    await service.set_password("stored credential")
    engine = database.kw["bind"].sync_engine
    statements = []

    def observe(_, __, statement, *args):
        statements.append(statement)

    async with service.writer() as db:
        row = await db.get(SystemSetting, "managed_proxy.config")
        row.value = row.value | {"probe_timeout_seconds": 8}
        event.listen(engine, "before_cursor_execute", observe)
        try:
            assert (
                await service.password_value_in_transaction(db) == "stored credential"
            )
        finally:
            event.remove(engine, "before_cursor_execute", observe)
        assert statements and all(
            sql.lstrip().startswith("SELECT") for sql in statements
        )
    assert (await service.get()).probe_timeout_seconds == 8


@pytest.mark.asyncio
async def test_password_write_replace_clear_is_external_and_audited(database):
    backend = MemoryBackend()
    store = CredentialStore(backend)
    service = ManagedProxySettingsService(database, store)
    ref = "managed-proxy-upstream"
    assert await service.password_value() is None
    for password in ("first-password", "second-password"):
        await service.set_password(password)
        assert list(backend.items.values()) == [password]
        assert await service.password_value() == password
        current = await service.get()
        assert current.password_configured and current.password_secret_ref == ref
        assert ref not in current.model_dump_json()
        assert ref not in repr(current)
        async with database() as db:
            row = await db.get(SystemSetting, "managed_proxy.config")
            assert row.value["password_secret_ref"] == ref
            assert password not in json.dumps(row.value)
    await service.clear_password()
    await service.clear_password()
    assert await service.password_value() is None
    assert not (await service.get()).password_configured
    async with database() as db:
        events = (await db.scalars(select(ProxyAuditEvent))).all()
        assert [event.action for event in events[:3]] == [
            "password_set",
            "password_set",
            "password_cleared",
        ]
        assert all(event.changed_fields == [] for event in events)


@pytest.mark.asyncio
async def test_locked_backend_leaves_fixed_failure_audit_and_preserves_state(database):
    backend = MemoryBackend()
    service = ManagedProxySettingsService(database, CredentialStore(backend))
    await service.set_password("retained-password")
    backend.locked = True
    for operation in (service.set_password("new-password"), service.clear_password()):
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await operation
        assert (await service.get()).password_configured
    assert list(backend.items.values()) == ["retained-password"]
    async with database() as db:
        events = (await db.scalars(select(ProxyAuditEvent))).all()
        assert [(e.action, e.outcome, e.error_code) for e in events[1:]] == [
            ("password_set", "failure", "proxy_secret_unavailable"),
            ("password_cleared", "failure", "proxy_secret_unavailable"),
        ]


@pytest.mark.asyncio
async def test_production_selector_rejects_insecure_backend(monkeypatch):
    import keyring
    from keyring.backends.fail import Keyring

    for backend in (Keyring(), MemoryBackend()):
        monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await CredentialStore().set(
                PASSWORD_REF, CredentialBinding.new("0" * 64), "private value"
            )


@pytest.mark.asyncio
async def test_cancel_during_credential_write_preserves_reference_and_audit(database):
    started, release, finished = Event(), Event(), Event()

    class PausedBackend(MemoryBackend):
        def set_password(self, service, username, password):
            started.set()
            assert release.wait(5)
            super().set_password(service, username, password)
            finished.set()

    store = CredentialStore(PausedBackend())
    service = ManagedProxySettingsService(database, store)
    operation = asyncio.create_task(service.set_password("credential"))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        operation.cancel()
        await asyncio.sleep(0)
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await operation
    assert await asyncio.to_thread(finished.wait, 5)
    assert await service.password_value() == "credential"
    assert (await service.get()).password_configured
    async with database() as db:
        event = (await db.scalars(select(ProxyAuditEvent))).one()
        assert (event.action, event.outcome) == ("password_set", "success")


@pytest.mark.parametrize("kind", ["initial", "clear", "replacement"])
@pytest.mark.asyncio
async def test_recover_interrupted_keyring_commit(database, kind):
    backend = MemoryBackend()
    store = CredentialStore(backend)
    service = ManagedProxySettingsService(database, store)
    if kind != "initial":
        await service.set_password("original password")
    expected = None if kind == "clear" else "changed password"
    # The audit INSERT succeeds. SQLite checks this intentional FK violation
    # during COMMIT, after the real service has completed its native mutation.
    async with database.begin() as db:
        await db.execute(text("CREATE TABLE commit_parent(id INTEGER PRIMARY KEY)"))
        await db.execute(
            text(
                "CREATE TABLE commit_child(id INTEGER REFERENCES commit_parent(id) "
                "DEFERRABLE INITIALLY DEFERRED)"
            )
        )
        await db.execute(
            text(
                "CREATE TRIGGER fail_password_commit AFTER INSERT "
                "ON proxy_audit_events BEGIN INSERT INTO commit_child VALUES (1); END"
            )
        )
    try:
        with pytest.raises(
            ProxyError, match="^proxy_secret_unavailable$"
        ) as interrupted:
            if kind == "clear":
                await service.clear_password()
            else:
                await service.set_password(expected)
        action = "password_cleared" if kind == "clear" else "password_set"
        assert interrupted.value.retry_action == action
        assert interrupted.value.__context__ is None
    finally:
        async with database.begin() as db:
            await db.execute(text("DROP TRIGGER fail_password_commit"))
    assert await service.password_value() == expected
    async with database() as db:
        values = (await db.scalars(select(SystemSetting.value))).all()
        assert "original password" not in json.dumps(values)
        assert "changed password" not in json.dumps(values)

    reopened = ManagedProxySettingsService(database, store)
    if kind == "replacement":
        for operation in (
            reopened.get,
            lambda: reopened.update({"probe_timeout_seconds": 5}),
        ):
            with pytest.raises(ProxyError, match="^proxy_secret_unavailable$") as retry:
                await operation()
            assert retry.value.retry_action == "password_set"
            assert retry.value.__context__ is None
        await reopened.set_password("explicit retry")
        assert await service.password_value() == "explicit retry"
    for _ in range(2):
        assert (await reopened.get()).password_configured == (kind != "clear")
    async with database() as db:
        events = (await db.scalars(select(ProxyAuditEvent))).all()
        changes = [(e.action, e.outcome, e.error_code) for e in events]
        originals = [] if kind == "initial" else [("password_set", "success", None)]
        recovered = {
            "initial": [("password_set", "success", None)],
            "clear": [("password_cleared", "success", None)],
            "replacement": [
                ("password_set", "failure", "proxy_secret_unavailable"),
                ("password_set", "success", None),
            ],
        }
        assert changes == originals + recovered[kind]


@pytest.mark.asyncio
async def test_read_after_absent_clear_commit_preserves_owner_success(database):
    committed = asyncio.Event()
    resume = asyncio.Event()

    class PausedOwner(ManagedProxySettingsService):
        @asynccontextmanager
        async def writer(self):
            async with super().writer() as db:
                yield db
            if not committed.is_set():
                committed.set()
                await resume.wait()

    store = CredentialStore(MemoryBackend())
    owner = PausedOwner(database, store)
    reader = ManagedProxySettingsService(database, store)
    clearing = asyncio.create_task(owner.clear_password())
    async with asyncio.timeout(5):
        try:
            await committed.wait()
            assert not (await reader.get()).password_configured
        finally:
            resume.set()
        await clearing
    async with database() as db:
        event = (await db.scalars(select(ProxyAuditEvent))).one()
        assert (event.action, event.outcome) == ("password_cleared", "success")


@pytest.mark.asyncio
@pytest.mark.parametrize("locked", [False, True])
async def test_explicit_disable_retains_unresolved_credential(database, locked):
    class InterruptedBackend(MemoryBackend):
        def set_password(self, service, username, password):
            super().set_password(service, username, password)
            if password == "replacement":
                raise RuntimeError("interrupted")

    backend = InterruptedBackend()
    service = ManagedProxySettingsService(database, CredentialStore(backend))
    await service.update(
        {"enabled": True, "upstream_host": "example.org", "upstream_port": 8443}
    )
    await service.set_password("original")
    with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
        await service.set_password("replacement")
    async with database() as db:
        pending = (await db.get(SystemSetting, "managed_proxy.pending_password")).value
    backend.locked = locked
    assert not (await service.update({"enabled": False})).enabled
    async with database() as db:
        assert (
            await db.get(SystemSetting, "managed_proxy.pending_password")
        ).value == pending
        assert not (await db.get(SystemSetting, "managed_proxy.config")).value[
            "enabled"
        ]
        events = (
            await db.scalars(select(ProxyAuditEvent).order_by(ProxyAuditEvent.id))
        ).all()
        assert [(e.action, e.outcome, e.changed_fields) for e in events[2:]] == [
            ("config_update", "success", ["enabled"])
        ]
    backend.locked = False
    await service.clear_password()
    current = await service.get()
    assert not current.enabled and not current.password_configured


def copy_database(source, target):
    target.parent.mkdir(exist_ok=True)
    with (
        closing(sqlite3.connect(source)) as live,
        closing(sqlite3.connect(target)) as copy,
    ):
        live.backup(copy)


async def keep_uuid_with_local_fingerprint(sessions, directory):
    # Isolate the fingerprint check from the UUID check and binding rollover.
    async with sessions.begin() as db:
        row = await db.get(SystemSetting, "managed_proxy.installation")
        row.value = row.value | {
            "data_dir_fingerprint": sha256(os.fsencode(directory.resolve())).hexdigest()
        }


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["write", "commit"])
async def test_transition_rejects_fingerprint_drift_with_same_uuid(tmp_path, action):
    backend = MemoryBackend()
    source, target = tmp_path / "source", tmp_path / "target"
    async with deployment(source) as sessions:
        local = ManagedProxySettingsService(sessions, CredentialStore(backend))
        transitions = ConfigTransitions(local)
        source_binding = await local.ensure_credential_binding()
        intent = await transitions.stage(
            config(), "set" if action == "write" else "clear", restore_required=False
        )
        copy_database(
            AppPaths.from_data_dir(source).database,
            AppPaths.from_data_dir(target).database,
        )

    async with deployment(target) as sessions:
        await keep_uuid_with_local_fingerprint(sessions, target)
        moved = ManagedProxySettingsService(sessions, CredentialStore(backend))
        transitions = ConfigTransitions(moved)
        binding = await moved.ensure_credential_binding()
        assert binding.installation_id == source_binding.installation_id
        assert binding.data_dir_fingerprint != source_binding.data_dir_fingerprint
        if action == "write":
            operation = transitions.write_credential(intent, "stale credential")
        else:
            operation = transitions.commit(intent)
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await operation
        assert not backend.items
        assert not (await moved.get_nonsecret()).enabled
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await transitions.pending()
        async with sessions() as db:
            row = await db.get(SystemSetting, "managed_proxy.transition")
            assert row.value == intent.model_dump()


@pytest.mark.asyncio
async def test_password_journal_rejects_fingerprint_drift_with_same_uuid(tmp_path):
    class InterruptedDelete(MemoryBackend):
        def delete_password(self, service, username):
            raise RuntimeError("simulated interruption")

    backend = InterruptedDelete()
    source, target = tmp_path / "source", tmp_path / "target"
    async with deployment(source) as sessions:
        local = ManagedProxySettingsService(sessions, CredentialStore(backend))
        await local.set_password("source credential")
        source_binding = await local.ensure_credential_binding()
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await local.clear_password()
        copy_database(
            AppPaths.from_data_dir(source).database,
            AppPaths.from_data_dir(target).database,
        )

    async with deployment(target) as sessions:
        await keep_uuid_with_local_fingerprint(sessions, target)
        moved = ManagedProxySettingsService(sessions, CredentialStore(backend))
        binding = await moved.ensure_credential_binding()
        assert binding.installation_id == source_binding.installation_id
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await moved.get()
        assert (await moved.get_nonsecret()).password_configured
        assert list(backend.items.values()) == ["source credential"]


@pytest.mark.asyncio
async def test_clone_credential_repair_survives_restart_and_failed_set(tmp_path):
    backend = MemoryBackend()
    source, target = tmp_path / "source", tmp_path / "target"
    async with deployment(source) as sessions:
        local = ManagedProxySettingsService(sessions, CredentialStore(backend))
        await local.update(config().model_dump(exclude={"password_configured"}))
        await local.set_password("source credential")
        copy_database(
            AppPaths.from_data_dir(source).database,
            AppPaths.from_data_dir(target).database,
        )

    async with deployment(target) as sessions:
        rig = Rig(sessions, target)
        rig.settings.credentials = CredentialStore(backend)
        await rig.manager.start()
        try:
            cleared = await rig.manager.clear_password()
            assert cleared.phase == "suspended"
            assert cleared.error_code == "proxy_secret_unavailable"
            assert (await rig.settings.get_nonsecret()).password_configured
            backend.locked = True
            failed = await rig.manager.apply(config(), "replacement credential", True)
            assert failed.phase == "suspended"
            assert failed.error_code == "proxy_secret_unavailable"
            async with sessions() as db:
                assert (await db.get(SystemSetting, REPAIR_KEY)).value is True
        finally:
            backend.locked = False
            await rig.manager.close()

    async with deployment(target) as sessions:
        rig = Rig(sessions, target)
        rig.settings.credentials = CredentialStore(backend)
        await rig.manager.start()
        try:
            async with sessions() as db:
                assert (await db.get(SystemSetting, REPAIR_KEY)).value is True
            assert (await rig.manager.retry()).phase == "suspended"
            assert not rig.platform.preflight_started.is_set()
            repaired = await rig.manager.apply(config(), "replacement credential", True)
            assert repaired.phase == "ready"
            async with sessions() as db:
                assert await db.get(SystemSetting, REPAIR_KEY) is None
            assert await rig.settings.password_value() == "replacement credential"
            assert (await rig.manager.clear_password()).phase == "ready"
            assert not (await rig.settings.get_nonsecret()).password_configured
            assert list(backend.items.values()) == ["source credential"]
        finally:
            await rig.manager.close()


@pytest.mark.asyncio
async def test_open_connection_fails_closed_when_directory_alias_is_retargeted(
    tmp_path, windows_junction_chain
):
    backend = MemoryBackend()
    source, destination = tmp_path / "source", tmp_path / "destination"
    for directory in (source, destination):
        run_migrations(Settings(data_dir=directory).database_url)
    if os.name == "nt":
        import _winapi

        alias, intermediate = windows_junction_chain(source)

        def retarget():
            intermediate.rmdir()
            _winapi.CreateJunction(str(destination), str(intermediate))

    else:
        alias = tmp_path / "alias"
        alias.symlink_to(source, target_is_directory=True)

        def retarget():
            alias.unlink()
            alias.symlink_to(destination, target_is_directory=True)

    async with deployment(alias, migrate=False) as sessions:
        local = ManagedProxySettingsService(sessions, CredentialStore(backend))
        await local.set_password("original")
        binding = await local.ensure_credential_binding()
        async with sessions() as db:
            assert await local.password_value_in_transaction(db) == "original"
            retarget()
            with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
                await local.password_value_in_transaction(db)
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await local.ensure_credential_binding()
        with pytest.raises(ProxyError, match="^proxy_secret_unavailable$"):
            await local.clear_password()
    async with deployment(source, migrate=False) as sessions:
        original = ManagedProxySettingsService(sessions, CredentialStore(backend))
        assert await original.ensure_credential_binding() == binding
        assert await original.password_value() == "original"
