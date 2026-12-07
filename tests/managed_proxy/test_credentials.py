import asyncio
import json
from contextlib import asynccontextmanager
from threading import Event

import pytest
from sqlalchemy import select, text

from antigravity_proxy.db.models import ProxyAuditEvent, SystemSetting
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.types import ProxyError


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


@pytest.mark.asyncio
async def test_password_write_replace_clear_is_external_and_audited(database):
    backend = MemoryBackend()
    store = CredentialStore(backend)
    service = ManagedProxySettingsService(database, store)
    ref = "managed-proxy-upstream"
    assert await store.get(ref) is None
    for password in ("first-password", "second-password"):
        await service.set_password(password)
        assert backend.items == {("AntigravityProxy", ref): password}
        assert await store.get(ref) == password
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
    assert await store.get(ref) is None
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
            await CredentialStore().set("managed-proxy-upstream", "private value")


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
    assert await store.get("managed-proxy-upstream") == "credential"
    assert (await service.get()).password_configured
    async with database() as db:
        event = (await db.scalars(select(ProxyAuditEvent))).one()
        assert (event.action, event.outcome) == ("password_set", "success")


@pytest.mark.parametrize("kind", ["initial", "clear", "replacement"])
@pytest.mark.asyncio
async def test_recover_interrupted_keyring_commit(database, kind):
    backend = MemoryBackend()
    store = CredentialStore(backend)
    ref = "managed-proxy-upstream"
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
    assert await store.get(ref) == expected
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
        assert await store.get(ref) == "explicit retry"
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
