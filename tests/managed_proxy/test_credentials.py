import asyncio
import json
from threading import Event

import pytest
from sqlalchemy import select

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
