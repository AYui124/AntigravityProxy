import asyncio
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import select, text

from antigravity_proxy.db.models import ProxyAuditEvent, SystemSetting
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.services.resources import ResourceError

from .fakes import Keyring, config

pytestmark = pytest.mark.asyncio


async def stored_state(database):
    async with database() as db:
        settings = (
            await db.execute(select(SystemSetting.key, SystemSetting.value))
        ).all()
        events = (await db.scalars(select(ProxyAuditEvent.id))).all()
        return dict(settings), list(events)


@pytest.mark.parametrize("commit_newer", [False, True], ids=["staged", "committed"])
async def test_superseded_commit_cannot_change_the_newer_intent(database, commit_newer):
    keyring = Keyring()
    settings = ManagedProxySettingsService(database, CredentialStore(keyring))
    transitions = ConfigTransitions(settings)
    await settings.set_password("retained")
    old = await transitions.stage(
        config(enabled=False), "unchanged", restore_required=True
    )
    new = await transitions.stage(
        config(upstream_port=9999), "unchanged", restore_required=False
    )
    if commit_newer:
        await transitions.commit(new)
    before = await stored_state(database)

    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.commit(old)

    assert await stored_state(database) == before
    assert keyring.value == "retained"


async def test_transition_retirement_failure_rolls_back_configuration_and_audit(
    database,
):
    settings = ManagedProxySettingsService(database)
    transitions = ConfigTransitions(settings)
    intent = await transitions.stage(config(), "unchanged", restore_required=False)
    before = await stored_state(database)
    async with database.begin() as db:
        await db.execute(
            text(
                "CREATE TRIGGER refuse_retirement BEFORE DELETE ON system_settings "
                "WHEN OLD.key = 'managed_proxy.transition' "
                "BEGIN SELECT RAISE(ABORT, 'retirement interrupted'); END"
            )
        )

    with pytest.raises(ResourceError):
        await transitions.commit(intent)
    assert await stored_state(database) == before

    async with database.begin() as db:
        await db.execute(text("DROP TRIGGER refuse_retirement"))
    assert (await transitions.commit(intent)).config == config()
    committed = await stored_state(database)
    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.commit(intent)
    assert await stored_state(database) == committed
    assert await transitions.pending() is None


@pytest.mark.parametrize(
    "missing_fields",
    [("base_config",), ("base_generation",), ("base_config", "base_generation")],
)
async def test_preupgrade_transition_needs_explicit_restaging(database, missing_fields):
    settings = ManagedProxySettingsService(database)
    transitions = ConfigTransitions(settings)
    original = await transitions.stage(
        config(upstream_host="old-intent.example"), "unchanged", restore_required=True
    )
    assert original.base_generation is None
    async with database.begin() as db:
        row = await db.get(SystemSetting, "managed_proxy.transition")
        row.value = {
            key: value for key, value in row.value.items() if key not in missing_fields
        }
    legacy = await transitions.pending()
    before = await stored_state(database)

    async def stop():
        pytest.fail("an unbound baseline cannot authorize restoration")

    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.restore_routes(legacy, None, stop)
    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.commit(legacy)
    assert await stored_state(database) == before

    intent = await transitions.stage(
        config(upstream_host="explicit.example"), "unchanged", restore_required=False
    )
    assert (await transitions.commit(intent)).config.upstream_host == "explicit.example"


@pytest.mark.parametrize("action", ["set", "clear"])
async def test_superseded_password_write_preserves_keyring_and_journals(
    database, action
):
    keyring = Keyring()
    settings = ManagedProxySettingsService(database, CredentialStore(keyring))
    transitions = ConfigTransitions(settings)
    old = await transitions.stage(config(), action, restore_required=False)
    newer = await transitions.stage(
        config(upstream_port=9999), "set", restore_required=False
    )
    newer = await transitions.write_credential(newer, "current")
    await transitions.commit(newer)
    before = await stored_state(database)

    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.write_credential(old, "obsolete" if action == "set" else None)

    assert keyring.value == "current"
    assert await stored_state(database) == before


async def test_stale_credential_commit_leaves_recoverable_password_marker(database):
    keyring = Keyring()
    transitions = ConfigTransitions(
        ManagedProxySettingsService(database, CredentialStore(keyring))
    )
    old = await transitions.stage(config(), "set", restore_required=False)
    await transitions.stage(config(upstream_port=9999), "set", restore_required=False)
    # A first native set succeeded before its SQLite reference was committed.
    keyring.value = "current"
    async with database.begin() as db:
        db.add(
            SystemSetting(
                key="managed_proxy.pending_password",
                value={
                    "operation_id": "current-password-operation",
                    "action": "password_set",
                    "was_present": False,
                },
            )
        )
    before = await stored_state(database)

    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.commit(old)

    assert await stored_state(database) == before
    assert keyring.value == "current"


async def test_commit_uses_durable_credential_checkpoint_for_same_operation(database):
    keyring = Keyring()
    settings = ManagedProxySettingsService(database, CredentialStore(keyring))
    transitions = ConfigTransitions(settings)
    await settings.set_password("previous")
    intent = await transitions.stage(config(), "set", restore_required=False)
    reader = await transitions.pending()
    updated = await transitions.write_credential(intent, "replacement")

    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await transitions.commit(reader)
    committed = await transitions.commit(updated)

    assert committed.config.enabled and committed.config.password_configured
    assert keyring.value == "replacement"
    assert await transitions.pending() is None


async def test_superseded_after_password_staging_cannot_mutate_native_secret(
    database, monkeypatch
):
    keyring = Keyring()
    settings = ManagedProxySettingsService(database, CredentialStore(keyring))
    transitions = ConfigTransitions(settings)
    other = ConfigTransitions(
        ManagedProxySettingsService(database, settings.credentials)
    )
    await settings.set_password("previous")
    old = await transitions.stage(config(), "set", restore_required=False)
    staged, resume = asyncio.Event(), asyncio.Event()
    writer = settings.writer

    @asynccontextmanager
    async def pause_after_password_staging():
        async with writer() as db:
            yield db
        async with database() as reader:
            marker = await reader.get(SystemSetting, "managed_proxy.pending_password")
        if marker is not None and not staged.is_set():
            staged.set()
            await resume.wait()

    monkeypatch.setattr(settings, "writer", pause_after_password_staging)
    replacing = asyncio.create_task(transitions.write_credential(old, "obsolete"))
    try:
        async with asyncio.timeout(5):
            await staged.wait()
            await other.stage(config(upstream_port=9999), "set", restore_required=False)
            before = await stored_state(database)
            resume.set()
            with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
                await replacing
    finally:
        resume.set()
        await asyncio.gather(replacing, return_exceptions=True)

    assert keyring.value == "previous"
    assert await stored_state(database) == before
