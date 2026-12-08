import asyncio
import json
from contextlib import asynccontextmanager
from dataclasses import asdict
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import event, select

from antigravity_proxy.db.models import ProxyAuditEvent, SystemSetting
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
from antigravity_proxy.managed_proxy.types import PASSWORD_REF, ProxyError

from .fakes import Rig, config
from .test_credentials import MemoryBackend

pytestmark = pytest.mark.asyncio


async def test_final_ready_check_excludes_configuration_writer(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    checked, release = asyncio.Event(), asyncio.Event()
    original = rig.settings.require_launch_credentials
    checks = 0

    async def pause_after_check(db):
        nonlocal checks
        await original(db)
        checks += 1
        if checks == 5:
            checked.set()
            await release.wait()

    monkeypatch.setattr(rig.settings, "require_launch_credentials", pause_after_check)
    enable = asyncio.create_task(rig.enable())
    writer = None
    try:
        async with asyncio.timeout(5):
            await checked.wait()
            writer = asyncio.create_task(
                rig.settings.update({"upstream_host": "replacement.example"})
            )
            done, _ = await asyncio.wait([writer], timeout=0.15)
            assert not done, "a writer committed inside final ready verification"
            release.set()
            assert (await enable).phase == "ready"
            await writer
            with pytest.raises(ProxyError):
                async with rig.manager.acquire("acp"):
                    pytest.fail("a pre-update ready snapshot admitted work")
    finally:
        release.set()
        await asyncio.gather(
            enable, *([writer] if writer else []), return_exceptions=True
        )
        await rig.manager.close()


@pytest.mark.parametrize("enabled", [False, True])
async def test_acquire_fences_durable_generation_aba(database, tmp_path, enabled):
    rig = Rig(database, tmp_path)
    await rig.settings.update(
        config(enabled=enabled).model_dump(exclude={"password_configured"})
    )
    await rig.manager.start()
    try:
        expected = "ready" if enabled else "disabled"
        assert (await rig.manager.status()).phase == expected
        await rig.settings.update({"upstream_host": "replacement.example"})
        await rig.settings.update({"upstream_host": config().upstream_host})
        with pytest.raises(ProxyError):
            async with rig.manager.acquire("acp"):
                pytest.fail("a superseded durable generation admitted work")
        assert rig.manager.network_admission()[1] is not None
    finally:
        await rig.manager.close()


async def test_disabled_generation_change_drains_existing_direct_children(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    reaped = asyncio.Event()

    async def launch():
        return object()

    async def terminate(_):
        reaped.set()

    try:
        async with (
            rig.manager.acquire("acp") as admitted,
            admitted.child(launch, terminate),
        ):
            await rig.settings.update({"upstream_host": "replacement.example"})
            with pytest.raises(ProxyError):
                async with rig.manager.acquire("acp"):
                    pytest.fail("the disabled generation was superseded")
            await asyncio.wait_for(reaped.wait(), timeout=1)
    finally:
        await rig.manager.close()


async def test_retained_lease_cannot_launch_after_durable_generation_changes(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()

    async def launch():
        pytest.fail("a superseded retained lease launched a child")

    async def terminate(_):
        pytest.fail("no child was admitted")

    try:
        async with rig.manager.acquire("acp") as lease:
            await rig.settings.update({"upstream_host": "replacement.example"})
            with pytest.raises(ProxyError, match="^proxy_lost$"):
                async with lease.child(launch, terminate):
                    pytest.fail("a superseded retained lease was admitted")
    finally:
        await rig.manager.close()


async def test_child_launch_excludes_config_write_and_registers_reap(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    launching, release = asyncio.Event(), asyncio.Event()
    child = object()
    reaped = []

    async def launch():
        launching.set()
        await release.wait()
        return child

    async def terminate(process):
        reaped.append(process)

    async def create(lease):
        async with lease.child(launch, terminate):
            pytest.fail("the cancelled caller must not receive the child")

    try:
        async with rig.manager.acquire("acp") as lease, asyncio.timeout(5):
            call = asyncio.create_task(create(lease))
            await launching.wait()
            writer = asyncio.create_task(
                rig.settings.update({"upstream_host": "replacement.example"})
            )
            try:
                done, _ = await asyncio.wait([writer], timeout=0.15)
                assert not done, "a writer committed while the child was starting"
            finally:
                call.cancel()
                release.set()
                await asyncio.gather(call, writer, return_exceptions=True)
            assert call.cancelled()
            assert writer.result().upstream_host == "replacement.example"
            assert reaped == [child]
    finally:
        await rig.manager.close()


async def test_direct_write_after_route_retirement_supersedes_pending_disable(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    restore = rig.manager._restore_routes
    committed = False

    async def retire_then_update(*args, **kwargs):
        nonlocal committed
        result = await restore(*args, **kwargs)
        if result and not committed:
            assert not await transitions.routes_owned()
            committed = True
            await rig.settings.update({"upstream_host": "replacement.example"})
        return result

    monkeypatch.setattr(rig.manager, "_restore_routes", retire_then_update)
    try:
        await rig.manager.start()
        saved = await rig.settings.get_nonsecret()
        assert (saved.enabled, saved.upstream_host) == (True, "replacement.example")
        assert await transitions.pending() is not None
        assert rig.manager.network_admission()[1] is not None
        assert (await rig.manager.retry()).phase != "disabled"
        assert (
            await rig.settings.get_nonsecret()
        ).upstream_host == "replacement.example"
    finally:
        await rig.manager.close()


async def test_disable_derives_candidate_after_entering_stage_writer(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable()
    staging, resume = asyncio.Event(), asyncio.Event()
    writer = rig.settings.writer
    other = ManagedProxySettingsService(database, rig.settings.credentials)

    @asynccontextmanager
    async def wait_before_stage():
        if not staging.is_set():
            staging.set()
            await resume.wait()
        async with writer() as db:
            yield db

    monkeypatch.setattr(rig.settings, "writer", wait_before_stage)
    disable = asyncio.create_task(rig.manager.disable())
    try:
        async with asyncio.timeout(5):
            await staging.wait()
            latest = await other.update(
                {
                    "upstream_host": "replacement.example",
                    "upstream_port": 4280,
                    "probe_interval_seconds": 72,
                }
            )
            resume.set()
            assert (await disable).phase == "disabled"
        assert await other.get() == latest.model_copy(update={"enabled": False})
    finally:
        resume.set()
        await asyncio.gather(disable, return_exceptions=True)
        await rig.manager.close()


@pytest.mark.parametrize("action", ["enable", "disable"])
async def test_superseded_publication_has_no_success_audit(
    database, tmp_path, monkeypatch, action
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    if action == "disable":
        await rig.enable()
    publishing, resume = asyncio.Event(), asyncio.Event()
    admission = rig.manager._transitions.admission
    other = ManagedProxySettingsService(database, rig.settings.credentials)
    attempts = 0

    @asynccontextmanager
    async def wait_before_publication(state, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == (2 if action == "enable" else 1):
            publishing.set()
            await resume.wait()
        async with admission(state, **kwargs):
            yield

    monkeypatch.setattr(rig.manager._transitions, "admission", wait_before_publication)
    attempt = asyncio.create_task(
        rig.enable() if action == "enable" else rig.manager.disable()
    )
    try:
        async with asyncio.timeout(5):
            await publishing.wait()
            newer = await other.update({"upstream_host": "replacement.example"})
            resume.set()
            result = await attempt
        assert result.phase in {"error", "suspended"}
        assert rig.manager.network_admission()[1] is not None
        assert await other.get() == newer
        outcomes = [
            (outcome, code)
            for name, outcome, code in await audits(database)
            if name == action
        ]
        assert outcomes == [
            (
                "failure",
                "proxy_configuration_error" if action == "enable" else "proxy_lost",
            )
        ]
    finally:
        resume.set()
        await asyncio.gather(attempt, return_exceptions=True)
        await rig.manager.close()


async def test_same_operation_checkpoint_edit_supersedes_disable_after_retirement(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    restore = rig.manager._restore_routes
    replaced = False

    async def restore_then_edit(*args, **kwargs):
        nonlocal replaced
        result = await restore(*args, **kwargs)
        if result and not replaced:
            assert not await transitions.routes_owned()
            async with database.begin() as db:
                row = await db.get(SystemSetting, "managed_proxy.transition")
                row.value = row.value | {"credential_committed": True}
            replaced = True
        return result

    monkeypatch.setattr(rig.manager, "_restore_routes", restore_then_edit)
    try:
        await rig.manager.start()
        assert (await rig.settings.get_nonsecret()).enabled
        assert (await transitions.pending()).credential_committed
        assert rig.manager.network_admission()[1] is not None
    finally:
        await rig.manager.close()


async def test_restoration_writer_excludes_configuration_drift_until_retirement(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    stopping, release = asyncio.Event(), asyncio.Event()
    original = rig.platform.stop

    async def pause_stop():
        stopping.set()
        await release.wait()
        await original()

    monkeypatch.setattr(rig.platform, "stop", pause_stop)
    startup = asyncio.create_task(rig.manager.start())
    writer = None
    try:
        async with asyncio.timeout(5):
            await stopping.wait()
            writer = asyncio.create_task(
                rig.settings.update({"upstream_host": "replacement.example"})
            )
            done, _ = await asyncio.wait([writer], timeout=0.15)
            assert not done, "a writer committed during the native stop"
            assert await transitions.routes_owned()
            release.set()
            await startup
            await writer
            assert not await transitions.routes_owned()
            assert (
                await rig.settings.get_nonsecret()
            ).upstream_host == "replacement.example"
            with pytest.raises(ProxyError):
                async with rig.manager.acquire("acp"):
                    pytest.fail("restoration admitted a superseded configuration")
    finally:
        release.set()
        await asyncio.gather(
            startup, *([writer] if writer else []), return_exceptions=True
        )
        await rig.manager.close()


@pytest.mark.parametrize("interruption", ["timeout", "cancel"])
async def test_launch_writer_outlives_interrupted_shielded_creation(
    database, tmp_path, monkeypatch, interruption
):
    from .fakes import Helper

    rig = Rig(database, tmp_path)
    spawning, cancelled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    child = Helper(rig.platform.events)
    creation = None

    async def create():
        spawning.set()
        await release.wait()
        return child

    async def start(path, upstream_ips, claim, *, upstream_port, route_mutation):
        nonlocal creation
        async with route_mutation():
            creation = asyncio.create_task(create())
            try:
                claim(await asyncio.shield(creation))
            finally:
                cancelled.set()

    original_stop = rig.platform.stop

    async def stop():
        if creation is not None:
            await (await asyncio.shield(creation)).terminate()
        await original_stop()

    monkeypatch.setattr(rig.platform, "start", start)
    monkeypatch.setattr(rig.platform, "stop", stop)
    await rig.manager.start()
    enabling = asyncio.create_task(
        rig.manager._apply(config(connect_timeout_seconds=1), None, True)
    )
    writer = None
    try:
        async with asyncio.timeout(5):
            await spawning.wait()
            if interruption == "cancel":
                enabling.cancel()
            await cancelled.wait()
            writer = asyncio.create_task(
                rig.settings.update({"upstream_host": "replacement.example"})
            )
            done, _ = await asyncio.wait([writer], timeout=0.15)
            assert not done, "a writer committed while native creation was in flight"
            release.set()
            await asyncio.gather(enabling, return_exceptions=True)
            await writer
            assert child.exit.is_set()
            assert rig.manager.network_admission()[1] is not None
    finally:
        release.set()
        await asyncio.gather(
            enabling, *([writer] if writer else []), return_exceptions=True
        )
        await rig.manager.close()


async def test_status_identifies_only_a_verified_live_tunnel(database, tmp_path):
    rig = Rig(database, tmp_path)
    manager = rig.manager
    await manager.start()
    try:
        assert (await manager.status()).interface_id is None
        rig.platform.dns_release.clear()
        enable = asyncio.create_task(rig.enable())
        async with asyncio.timeout(5):
            await rig.platform.dns_started.wait()
        assert (await manager.status()).interface_id is None
        rig.platform.dns_release.set()
        assert (await enable).interface_id == "17"
        rig.platform.processes[-1].exit.set()
        await rig.phase("suspended")
        assert (await manager.status()).interface_id is None
        assert (await manager.retry()).interface_id == "17"
        assert (await manager.disable()).interface_id is None
    finally:
        rig.platform.dns_release.set()
        await manager.close()


async def audits(database):
    async with database() as db:
        rows = await db.scalars(select(ProxyAuditEvent).order_by(ProxyAuditEvent.id))
        return [(row.action, row.outcome, row.error_code) for row in rows]


async def test_linux_conflict_before_creation_allows_explicit_disable(
    database, tmp_path
):
    from ipaddress import ip_address
    from types import SimpleNamespace

    from antigravity_proxy.managed_proxy.platforms.linux import LinuxTunnelPlatform
    from antigravity_proxy.managed_proxy.probes import TunnelProbes
    from antigravity_proxy.managed_proxy.transitions import ConfigTransitions

    rig = Rig(database, tmp_path)
    collision = False

    async def bootstrap(host, port):
        nonlocal collision
        collision = True  # external rule appears between preflight and launch
        return (ip_address("192.0.2.44"),)

    def fingerprint(*, require_unused=False):
        if collision and require_unused:
            raise ProxyError("proxy_route_failed")
        return ("2" if collision else "1") * 64

    async def spawn(helper, config):
        pytest.fail("helper spawned despite the reserved-rule conflict")

    kernel = SimpleNamespace(
        verify=lambda path: "1.14.8",
        namespace=lambda: "00000000-0000-0000-0000-000000000001:1:2",
        tunnel=lambda: None,
        route=lambda address: 2,
        fingerprint=fingerprint,
    )
    rig.manager.platform = LinuxTunnelPlatform(
        tmp_path / "helper", tmp_path / "native", kernel=kernel, spawn=spawn
    )
    rig.manager.probes = TunnelProbes(resolve=bootstrap, request=rig.network.request)
    await rig.manager.start()
    try:
        refused = await rig.enable()
        with pytest.raises(ProxyError):
            async with rig.manager.acquire("install"):
                pytest.fail("rejected enable admitted direct work")
        disabled = await rig.manager.disable()
        assert (disabled.phase, disabled.error_code) == ("disabled", None)
        assert (refused.phase, refused.error_code) == (
            "suspended",
            "proxy_route_failed",
        )
        assert not await ConfigTransitions(rig.settings).routes_owned()
        assert not (await rig.settings.get()).enabled
        async with rig.manager.acquire("install") as direct:
            assert direct.http_proxy_url is None
    finally:
        await rig.manager.close()


async def test_restoration_transitions_audit_and_idempotent_operations(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    manager = rig.manager
    await asyncio.gather(manager.start(), manager.start())
    assert (await manager.status()).phase == "disabled"
    async with manager.acquire("install") as direct:
        assert direct.http_proxy_url is None and not direct.environment
    rig.platform.preflight_release.clear()
    rig.platform.dns_release.clear()
    enabling = asyncio.create_task(rig.enable())
    async with asyncio.timeout(5):
        await rig.platform.preflight_started.wait()
        assert (await manager.status()).phase == "starting"
        rig.platform.preflight_release.set()
        await rig.platform.dns_started.wait()
        assert (await manager.status()).phase == "verifying"
        rig.platform.dns_release.set()
        assert (await enabling).phase == "ready"
    await asyncio.gather(manager.retry(), manager.retry())
    assert len(rig.platform.processes) == 1
    await asyncio.gather(manager.close(), manager.close())
    assert (await rig.settings.get()).enabled
    reopened = Rig(database, tmp_path)
    await asyncio.gather(reopened.manager.start(), reopened.manager.start())
    assert (await reopened.manager.status()).phase == "ready"
    await asyncio.gather(reopened.manager.disable(), reopened.manager.disable())
    assert len(reopened.platform.processes) == 1
    assert reopened.platform.events.count("restored") == 1
    assert [e for e in await audits(database) if e[0] != "config_update"] == [
        ("enable", "success", None),
        ("auto_restore", "success", None),
        ("disable", "success", None),
    ]
    await reopened.manager.close()


@pytest.mark.parametrize(
    ("stage", "code"),
    [
        ("privilege", "proxy_privilege_required"),
        ("route", "proxy_route_failed"),
        ("dns", "proxy_dns_failed"),
        ("tls", "proxy_google_probe_failed"),
        ("auth", "proxy_google_probe_failed"),
        ("refused", "proxy_google_probe_failed"),
    ],
)
async def test_hard_failure_persists_enable_and_closes_gate_immediately(
    database, tmp_path, stage, code
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    if stage in {"tls", "auth", "refused"}:
        failure = {
            "tls": httpx.ConnectError,
            "auth": httpx.ProxyError,
            "refused": ConnectionRefusedError,
        }[stage]
        rig.network.failures.append(failure("sensitive endpoint"))
    else:
        rig.platform.faults[stage] = code
    async with asyncio.timeout(5):
        failed = await rig.enable()
    assert (failed.phase, failed.error_code) == ("suspended", code)
    assert failed.last_failure_at and failed.duration_ms >= 0
    with pytest.raises(ProxyError, match=code):
        async with rig.manager.acquire("acp"):
            pytest.fail("suspended gate admitted work")
    assert (await rig.settings.get()).enabled and rig.clock.waits[2].empty()
    events = await audits(database)
    assert ("enable", "failure", code) in events
    assert ("fail_closed", "failure", code) in events
    await rig.manager.close()


async def test_timeout_retries_once_after_two_seconds_then_recovers(database, tmp_path):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    rig.network.failures.extend([httpx.ReadTimeout("private")] * 2)
    enabling = asyncio.create_task(rig.enable())
    async with asyncio.timeout(5):
        await rig.clock.tick(2)
        failed = await enabling
        assert failed.phase == "suspended"
        assert [e[0] for e in rig.platform.events if isinstance(e, tuple)].count(
            "https"
        ) == 2
        await rig.clock.tick()
        ready = await rig.phase("ready")
    assert ready.last_success_at and ready.last_failure_at
    assert ("auto_restore", "success", None) in await audits(database)
    await rig.manager.close()


async def test_failed_candidate_switch_revokes_old_lease_and_retries_new_candidate(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable()
    async with rig.manager.acquire("acp") as old:
        rig.platform.faults["dns"] = "proxy_dns_failed"
        candidate = config(upstream_host="replacement.example")
        assert (await rig.manager.apply(candidate, None, True)).phase == "suspended"
        assert (await rig.settings.get()) == candidate
        assert old.revoked
        with pytest.raises(ProxyError):
            async with rig.manager.acquire("detect"):
                pytest.fail("candidate failure reopened the old route")
        del rig.platform.faults["dns"]
        first, second = await asyncio.gather(rig.manager.retry(), rig.manager.retry())
        assert first.phase == second.phase == "ready"
        assert len(rig.platform.processes) == 3
        async with rig.manager.acquire("acp") as new:
            assert new.generation > old.generation and old.revoked
    assert ("retry", "success", None) in await audits(database)
    await rig.manager.close()


async def test_windows_requires_confirmation_before_first_mutation(database, tmp_path):
    rig = Rig(database, tmp_path)
    rig.platform.name = "win32"
    await rig.manager.start()
    with pytest.raises(ProxyError, match="proxy_configuration_error"):
        await rig.manager.apply(config(), None, False)
    assert (await rig.manager.status()).phase == "disabled"
    assert not (await rig.settings.get()).enabled and not rig.platform.processes
    await rig.manager.close()


async def test_restore_failure_preserves_closed_gate_and_enabled_intent(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable()
    rig.platform.faults["stop"] = "proxy_route_failed"
    failed = await rig.manager.disable()
    assert (failed.phase, failed.error_code) == ("error", "proxy_route_failed")
    assert (await rig.settings.get()).enabled
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        async with rig.manager.acquire("install"):
            pytest.fail("restore failure permitted a direct lease")
    assert ("disable", "failure", "proxy_route_failed") in await audits(database)
    del rig.platform.faults["stop"]
    assert (await rig.manager.disable()).phase == "disabled"
    await rig.manager.close()


@pytest.mark.parametrize("new_value", [None, "different secret"])
async def test_monitor_detects_external_keyring_change(database, tmp_path, new_value):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    ready = await rig.manager.apply(config(username="private-user"), "p@ss", True)
    assert ready.phase == "ready"
    async with rig.manager.acquire("usage") as lease:
        assert "p%40ss" in lease.http_proxy_url
        rig.keyring.value = new_value
        await rig.clock.tick()
        failed = await rig.phase("suspended")
        assert failed.error_code == "proxy_secret_unavailable" and lease.revoked
        for value in (
            "mixed.example",
            "192.0.2.44",
            "203.0.113.8",
            "p@ss",
            "private-user",
        ):
            assert value not in repr(asdict(failed)) + repr(lease)
    await rig.manager.close()


async def test_helper_exit_drains_inflight_spawn_and_all_participants_before_routes(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    manager = rig.manager
    await manager.start()
    await rig.enable()
    spawned, admit_child = asyncio.Event(), asyncio.Event()
    participant_entered, release_participant = asyncio.Event(), asyncio.Event()
    killed, finish_work = asyncio.Event(), asyncio.Event()
    calls = []

    class Participant:
        async def proxy_lost(self, code, generation):
            calls.append((code, generation))
            participant_entered.set()
            await release_participant.wait()

    unregister = manager.register(Participant())

    async def launch():
        spawned.set()
        await admit_child.wait()
        return object()

    async def kill(child):
        killed.set()

    async with manager.acquire("login") as lease:

        async def work():
            async with lease.child(launch, kill):
                await finish_work.wait()

        task = asyncio.create_task(work())
        async with asyncio.timeout(5):
            await spawned.wait()
            rig.platform.processes[0].exit.set()
            await participant_entered.wait()
            assert lease.revoked
            with pytest.raises(ProxyError, match="proxy_lost"):
                async with manager.acquire("models"):
                    pytest.fail("new waiter admitted during generation loss")
            assert "restored" not in rig.platform.events
            admit_child.set()
            await killed.wait()
            assert "restored" not in rig.platform.events
            release_participant.set()
            await rig.phase("suspended")
            finish_work.set()
            await asyncio.gather(task, return_exceptions=True)
        assert calls == [("proxy_lost", lease.generation)]
        assert (await manager.retry()).phase == "ready"
        with pytest.raises(ProxyError):
            async with lease.child(launch, kill):
                pytest.fail("old generation admitted an extra child")
        assert len(calls) == 1
    unregister()
    await manager.close()


class Interrupted(BaseException):
    pass


@pytest.mark.parametrize("previous", [None, "previous-password"])
async def test_interrupted_password_intent_cannot_restore_guest_or_stale_password(
    database, tmp_path, monkeypatch, previous
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    if previous:
        await rig.manager.apply(config(), previous, True)

    async def crash_before_native_write(password, *, guard):
        raise Interrupted()

    monkeypatch.setattr(rig.settings, "set_password", crash_before_native_write)
    with pytest.raises(Interrupted):
        await rig.manager.apply(
            config(upstream_host="replacement.example"), "next-password", True
        )
    await rig.manager.close()
    reopened = Rig(database, tmp_path)
    reopened.keyring.value = previous
    await reopened.manager.start()
    assert (await reopened.manager.status()).phase == "suspended"
    assert (await reopened.manager.retry()).error_code == "proxy_secret_unavailable"
    assert not reopened.platform.processes
    async with database() as db:
        row = await db.get(SystemSetting, "managed_proxy.transition")
        payload = json.dumps(row.value)
        assert "next-password" not in payload and "previous-password" not in payload
        assert (
            "managed-proxy-upstream" not in payload and "replacement.example" in payload
        )
    assert (
        await reopened.manager.apply(
            config(upstream_host="replacement.example"), "next-password", True
        )
    ).phase == "ready"
    assert reopened.keyring.value == "next-password"
    await reopened.manager.close()


async def test_explicit_disable_abandons_pending_candidate_but_preserves_secret(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "keep", True)

    async def crash(password, *, guard):
        raise Interrupted()

    monkeypatch.setattr(rig.settings, "set_password", crash)
    with pytest.raises(Interrupted):
        await rig.manager.apply(
            config(upstream_host="replacement.example"), "new", True
        )
    assert (await rig.manager.disable()).phase == "disabled"
    async with database() as db:
        assert await db.get(SystemSetting, "managed_proxy.transition") is None
    await rig.manager.close()
    reopened = Rig(database, tmp_path)
    reopened.keyring.value = rig.keyring.value
    await reopened.manager.start()
    assert (await reopened.manager.status()).phase == "disabled"
    assert reopened.keyring.value == "keep"
    await reopened.manager.close()


async def test_explicit_clear_reverifies_and_omitted_password_preserves_secret(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "retained", True)
    await rig.manager.apply(config(upstream_host="replacement.example"), None, True)
    assert rig.keyring.value == "retained"
    async with rig.manager.acquire("login") as old:
        cleared = await rig.manager.clear_password()
        assert old.revoked and cleared.phase == "ready"
    assert (
        rig.keyring.value is None and not (await rig.settings.get()).password_configured
    )
    await rig.manager.close()


async def test_concurrent_enable_of_same_config_preserves_verified_generation(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await asyncio.gather(rig.enable(), rig.enable())
    assert len(rig.platform.processes) == 1
    await rig.manager.close()


async def test_overlapping_retries_share_failed_attempt(database, tmp_path):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    rig.platform.faults["dns"] = "proxy_dns_failed"
    assert (await rig.enable()).phase == "suspended"
    rig.platform.preflight_started.clear()
    rig.platform.preflight_release.clear()
    async with asyncio.timeout(5):
        first = asyncio.create_task(rig.manager.retry())
        await rig.platform.preflight_started.wait()
        second = asyncio.create_task(rig.manager.retry())
        await asyncio.sleep(0)
        rig.platform.preflight_release.set()
        results = await asyncio.gather(first, second)
    assert [r.phase for r in results] == ["suspended", "suspended"]
    assert len(rig.platform.processes) == 2
    await rig.manager.close()


async def test_unchanged_enabled_candidate_with_missing_secret_revokes_ready_lease(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "required", True)
    async with rig.manager.acquire("usage") as old:
        rig.keyring.value = None
        result = await rig.manager.apply(config(), None, True)
        assert (result.phase, result.error_code) == (
            "suspended",
            "proxy_secret_unavailable",
        )
        assert old.revoked
    await rig.manager.close()


async def test_native_commit_crash_distinguishes_first_set_from_replacement(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    native_set = rig.settings.set_password

    async def crash_after_write(password, *, guard):
        await native_set(password, guard=guard)
        raise Interrupted()

    monkeypatch.setattr(rig.settings, "set_password", crash_after_write)
    with pytest.raises(Interrupted):
        await rig.manager.apply(config(), "first", True)
    await rig.manager.close()
    reopened = Rig(database, tmp_path)
    reopened.keyring.value = rig.keyring.value
    await reopened.manager.start()
    assert (await reopened.manager.status()).phase == "ready"
    native_set = reopened.settings.set_password
    monkeypatch.setattr(reopened.settings, "set_password", crash_after_write)
    with pytest.raises(Interrupted):
        await reopened.manager.apply(config(), "second", True)
    await reopened.manager.close()
    final = Rig(database, tmp_path)
    final.keyring.value = reopened.keyring.value
    await final.manager.start()
    assert (await final.manager.status()).error_code == "proxy_secret_unavailable"
    assert not final.platform.processes
    await final.manager.close()


async def test_interrupted_disable_verifies_route_restoration_on_restart(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "keep", True)
    stop = rig.platform.stop

    async def crash_during_restore():
        raise Interrupted()

    monkeypatch.setattr(rig.platform, "stop", crash_during_restore)
    with pytest.raises(Interrupted):
        await rig.manager.disable()
    monkeypatch.setattr(rig.platform, "stop", stop)
    await rig.manager.close()
    reopened = Rig(database, tmp_path)
    reopened.keyring.value = "keep"
    reopened.platform.faults["stop"] = "proxy_route_failed"
    await reopened.manager.start()
    assert (await reopened.manager.status()).phase == "error"
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        async with reopened.manager.acquire("acp"):
            pytest.fail("incomplete disable allowed direct work")
    del reopened.platform.faults["stop"]
    assert (await reopened.manager.disable()).phase == "disabled"
    assert reopened.keyring.value == "keep" and not reopened.platform.processes
    await reopened.manager.close()


async def stage_interrupted_disable(rig):
    from antigravity_proxy.managed_proxy.transitions import ConfigTransitions

    transitions = ConfigTransitions(rig.settings)
    await rig.settings.update(
        config().model_dump(include={"enabled", "upstream_host", "upstream_port"})
    )
    await transitions.mark_routes_owned(
        transitions.launch_authorization(await transitions.prepare_launch())
    )
    await transitions.stage(config(enabled=False), "unchanged", restore_required=True)
    return transitions


@pytest.mark.parametrize("resolver_answers", [False, True])
async def test_staged_disable_provisions_before_direct_admission(
    database, tmp_path, resolver_answers
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    calls = []

    async def provision():
        await transitions.require_disabled()
        calls.append((await rig.manager.status()).phase)
        assert rig.manager.network_admission()[1] is not None
        assert "restored" in rig.platform.events
        if not resolver_answers:
            raise ProxyError("proxy_dns_failed")

    try:
        await rig.manager.start(disabled_check=provision)
        assert calls == ["starting"]
        if not resolver_answers:
            assert (await rig.manager.status()).error_code == "proxy_dns_failed"
            assert rig.manager.network_admission()[1] == "proxy_dns_failed"
        else:
            assert (await rig.manager.status()).phase == "disabled"
            assert rig.manager.network_admission()[1] is None
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("operation", ["retry", "disable"])
async def test_staged_disable_after_route_failure_requires_provisioning(
    database, tmp_path, operation
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    rig.platform.faults["stop"] = "proxy_route_failed"
    calls = []

    async def reject_resolver():
        await transitions.require_disabled()
        calls.append(rig.manager.network_admission()[1] is not None)
        raise ProxyError("proxy_dns_failed")

    try:
        await rig.manager.start(disabled_check=reject_resolver)
        assert rig.manager.network_admission()[1] == "proxy_route_failed"
        assert (await rig.settings.get_nonsecret()).enabled
        assert await transitions.routes_owned() and await transitions.pending()
        assert calls == []

        del rig.platform.faults["stop"]
        recover = rig.manager.retry if operation == "retry" else rig.manager.disable
        result = await recover()
        assert (result.phase, result.error_code, calls) == (
            "suspended",
            "proxy_dns_failed",
            [True],
        )
        assert rig.manager.network_admission()[1] == "proxy_dns_failed"
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("automatic", [False, True], ids=["manual", "automatic"])
async def test_failed_staged_disable_retries_dns_until_admission(
    database, tmp_path, automatic
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    answers = False
    calls = []

    async def provision():
        await transitions.require_disabled()
        assert rig.manager.network_admission()[1] is not None
        calls.append(answers)
        if not answers:
            raise ProxyError("proxy_dns_failed")

    try:
        await rig.manager.start(disabled_check=provision)
        assert rig.manager.network_admission()[1] == "proxy_dns_failed"
        assert calls == [False]
        await transitions.require_disabled()

        if automatic:
            async with asyncio.timeout(5):
                await rig.clock.tick(30)
                # Re-arming the same interval proves the failed retry finished.
                next_retry = await rig.clock.waits[30].get()
        else:
            await rig.manager.retry()
        assert (rig.manager.network_admission()[1], calls) == (
            "proxy_dns_failed",
            [False, False],
        )
        answers = True
        if automatic:
            next_retry.set()
            await rig.phase("disabled")
        else:
            assert (await rig.manager.retry()).phase == "disabled"
        async with rig.manager.acquire("acp") as direct:
            assert direct.http_proxy_url is None
        assert (await rig.manager.retry()).phase == "disabled"
        assert calls == [False, False, True]
        assert not rig.platform.processes
        assert (await audits(database)).count(("config_update", "success", None)) == 2
    finally:
        await rig.manager.close()


async def test_failed_enabled_start_rejects_unstaged_disable_on_retry(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.settings.update(
        config().model_dump(include={"enabled", "upstream_host", "upstream_port"})
    )
    rig.platform.faults["privilege"] = "proxy_privilege_required"
    calls = []

    async def provision():
        calls.append(rig.manager.network_admission()[1])

    try:
        await rig.manager.start(disabled_check=provision)
        assert rig.manager.network_admission()[1] == "proxy_privilege_required"
        assert calls == []
        # An out-of-band settings edit did not stage a manager disable.
        await rig.settings.update({"enabled": False})
        for _ in range(2):
            assert (await rig.manager.retry()).error_code == "proxy_configuration_error"
            assert calls == []
        assert (await rig.manager.disable()).phase == "disabled"
        assert len(calls) == 1 and calls[0] is not None
    finally:
        await rig.manager.close()


async def test_staged_disable_checks_durable_intent_after_provisioning(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)

    async def provision():
        await transitions.require_disabled()
        # A separate SQLite writer changes network intent while DNS is in flight.
        await transitions.stage(config(), "unchanged", restore_required=False)

    try:
        await rig.manager.start(disabled_check=provision)
        assert await transitions.pending() is not None
        assert rig.manager.network_admission()[1] == "proxy_lost"
        assert (await rig.manager.retry()).phase == "ready"
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("enabled", [True, False], ids=["enable", "disable"])
async def test_startup_preserves_newer_commit_during_route_restoration(
    database, tmp_path, monkeypatch, enabled
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    restored, resume = asyncio.Event(), asyncio.Event()
    restore = rig.manager._restore_routes
    checks = []

    async def pause_after_restore(*args, **kwargs):
        result = await restore(*args, **kwargs)
        if not restored.is_set():
            restored.set()
            await resume.wait()
        return result

    async def provision():
        await transitions.require_disabled()
        checks.append(rig.manager.network_admission()[1])

    monkeypatch.setattr(rig.manager, "_restore_routes", pause_after_restore)
    startup = asyncio.create_task(rig.manager.start(disabled_check=provision))
    try:
        async with asyncio.timeout(5):
            await restored.wait()
            assert rig.manager.network_admission()[1] is not None
            newer = config(
                enabled=enabled, upstream_host="newer.example", upstream_port=9999
            )
            intent = await transitions.stage(newer, "unchanged", restore_required=False)
            assert (await transitions.commit(intent)).config == newer
            resume.set()
            await startup

        assert rig.manager.network_admission()[1] == "proxy_configuration_error"
        assert not checks
        saved = await rig.settings.get_nonsecret()
        assert (saved.enabled, saved.upstream_host, saved.upstream_port) == (
            enabled,
            "newer.example",
            9999,
        )
        assert await transitions.pending() is None
        assert not await transitions.routes_owned()

        recovered = await rig.manager.retry()
        if enabled:
            assert recovered.phase == "ready" and not checks
            assert ("bootstrap", "newer.example") in rig.platform.events
            assert await transitions.routes_owned()
        else:
            assert recovered.phase == "disabled" and not rig.platform.processes
            assert len(checks) == 1 and checks[0] is not None
            assert not await transitions.routes_owned()
    finally:
        resume.set()
        await startup
        await rig.manager.close()


@pytest.mark.parametrize("operation", ["retry", "disable"])
async def test_unreadable_start_preserves_staged_route_restoration(
    database, tmp_path, monkeypatch, operation
):
    rig = Rig(database, tmp_path)
    transitions = await stage_interrupted_disable(rig)
    # A crash can leave the disable intent after retiring the route ownership row.
    async with database.begin() as db:
        marker = await db.get(SystemSetting, "managed_proxy.route_ownership")
        await db.delete(marker)
    calls = []

    async def unreadable(_):
        raise OSError("temporary transition read failure")

    async def provision():
        await transitions.require_disabled()
        calls.append(rig.manager.network_admission()[1])

    try:
        with monkeypatch.context() as fault:
            fault.setattr(type(transitions), "pending", unreadable)
            await rig.manager.start(disabled_check=provision)
        assert rig.manager.network_admission()[1] == "proxy_configuration_error"
        rig.platform.faults["stop"] = "proxy_route_failed"
        recover = rig.manager.retry if operation == "retry" else rig.manager.disable
        result = await recover()
        assert (result.phase, result.error_code, calls) == (
            "error",
            "proxy_route_failed",
            [],
        )
        assert (await rig.settings.get_nonsecret()).enabled
        assert await transitions.pending() is not None
        del rig.platform.faults["stop"]
        assert (await recover()).phase == "disabled"
        assert len(calls) == 1 and calls[0] is not None
    finally:
        await rig.manager.close()


async def test_verified_generation_waits_for_success_audit_before_admitting_work(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    entered, resume = asyncio.Event(), asyncio.Event()
    writer = rig.settings.writer

    @asynccontextmanager
    async def slow_audit_commit():
        async with writer() as db:
            yield db
            if not entered.is_set() and await db.scalar(
                select(ProxyAuditEvent.id).where(
                    ProxyAuditEvent.action == "enable",
                    ProxyAuditEvent.outcome == "success",
                )
            ):
                entered.set()
                await resume.wait()

    monkeypatch.setattr(rig.settings, "writer", slow_audit_commit)
    enabling = asyncio.create_task(rig.enable())
    try:
        async with asyncio.timeout(5):
            await entered.wait()
            assert (await rig.manager.status()).phase == "verifying"
            assert ("enable", "success", None) not in await audits(database)
            with pytest.raises(ProxyError):
                async with rig.manager.acquire("install"):
                    pytest.fail("unaudited generation was admitted")
    finally:
        resume.set()
        assert (await enabling).phase == "ready"
        await rig.manager.close()


@pytest.mark.parametrize(
    "commit_first", [False, True], ids=["exit-first", "commit-first"]
)
async def test_helper_exit_and_publication_commit_settle_in_order(
    database, tmp_path, monkeypatch, commit_first
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    entered, resume = asyncio.Event(), asyncio.Event()
    writer = rig.settings.writer

    @asynccontextmanager
    async def pause_publication_commit():
        async with writer() as db:
            yield db
            publishing = not entered.is_set() and bool(
                await db.scalar(
                    select(ProxyAuditEvent.id).where(
                        ProxyAuditEvent.action == "enable",
                        ProxyAuditEvent.outcome == "success",
                    )
                )
            )
            if publishing and not commit_first:
                entered.set()
                await resume.wait()
        if publishing and commit_first:
            entered.set()
            await resume.wait()

    monkeypatch.setattr(rig.settings, "writer", pause_publication_commit)
    enabling = asyncio.create_task(rig.enable())
    try:
        async with asyncio.timeout(6):
            await entered.wait()
            assert (await rig.manager.status()).phase == (
                "ready" if commit_first else "verifying"
            )
            helper_exit = rig.manager._exit
            assert helper_exit is not None
            rig.platform.processes[0].exit.set()
            await asyncio.shield(helper_exit)
            assert rig.manager.network_admission()[1] == "proxy_lost"
            resume.set()
            result = await enabling
        assert (result.phase, result.error_code) == (
            ("ready", None) if commit_first else ("suspended", "proxy_lost")
        )
        await rig.phase("suspended")
        if commit_first:
            handler = rig.manager._exit_handler
            assert handler is not None
            await handler
        events = await audits(database)
        assert [audit for audit in events if audit[0] == "enable"] == [
            ("enable", "success", None)
            if commit_first
            else ("enable", "failure", "proxy_lost")
        ]
        assert ("fail_closed", "failure", "proxy_lost") in events
        assert not await ConfigTransitions(rig.settings).routes_owned()
    finally:
        resume.set()
        await asyncio.gather(enabling, return_exceptions=True)
        await rig.manager.close()


@pytest.mark.parametrize("startup_failure", ["preflight", "missing_secret"])
async def test_crashed_ready_routes_block_direct_on_restart(
    database, tmp_path, startup_failure
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "required", True)

    # Freeze the first manager on its fake clock. Boot against exactly the
    # durable state left at ready, without running any shutdown callback.
    restarted = Rig(database, tmp_path)
    restarted.platform.faults["stop"] = "proxy_route_failed"
    if startup_failure == "preflight":
        restarted.keyring.value = "required"
        restarted.platform.faults["privilege"] = "proxy_privilege_required"
    try:
        await restarted.manager.start()
        failed = await restarted.manager.disable()
        assert (failed.phase, failed.error_code) == ("error", "proxy_route_failed")
        with pytest.raises(ProxyError):
            async with restarted.manager.acquire("install"):
                pytest.fail("unrestored routes admitted direct work")
        del restarted.platform.faults["stop"]
        assert (await restarted.manager.disable()).phase == "disabled"
        assert not restarted.platform.processes
    finally:
        restarted.platform.faults.clear()
        await restarted.manager.close()
        await rig.manager.close()


async def test_clear_after_boot_failure_reads_authoritative_candidate(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.settings.update(
        {"enabled": True, "upstream_host": "saved.example", "upstream_port": 8111}
    )
    await rig.settings.set_password("old")
    rig.manager.files.cleanup_stale()

    def failed_cleanup():
        raise ProxyError("proxy_helper_invalid")

    monkeypatch.setattr(rig.manager.files, "cleanup_stale", failed_cleanup)
    await rig.manager.start()
    assert (await rig.manager.status()).phase == "suspended"
    try:
        cleared = await rig.manager.clear_password()
        assert cleared.phase == "ready"
        current = await rig.settings.get()
        assert (
            current.enabled
            and current.upstream_host == "saved.example"
            and current.upstream_port == 8111
        )
        assert not current.password_configured
    finally:
        await rig.manager.close()


async def test_explicit_disable_reopens_with_inner_credential_intent(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "original", True)
    original_set = rig.keyring.set_password

    def fail_after_replacing(service, username, password):
        original_set(service, username, password)
        raise RuntimeError()

    monkeypatch.setattr(rig.keyring, "set_password", fail_after_replacing)
    with pytest.raises(ProxyError, match="proxy_secret_unavailable"):
        await rig.settings.set_password("replacement")
    assert (await rig.manager.disable()).phase == "disabled"
    await rig.manager.close()
    reopened = Rig(database, tmp_path)
    reopened.keyring.value = rig.keyring.value
    try:
        await reopened.manager.start()
        assert (await reopened.manager.status()).phase == "disabled"
        async with reopened.manager.acquire("login") as lease:
            assert lease.http_proxy_url is None
        assert (await reopened.enable()).error_code == "proxy_secret_unavailable"
        async with database() as db:
            assert (
                await db.get(SystemSetting, "managed_proxy.pending_password")
                is not None
            )
        assert (
            not reopened.platform.processes and reopened.keyring.value == "replacement"
        )
    finally:
        await reopened.manager.close()


async def test_revoked_inflight_launch_never_observes_direct_inputs(database, tmp_path):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable()
    preparing, resume = asyncio.Event(), asyncio.Event()
    inputs = []
    killed = []
    async with rig.manager.acquire("update") as lease:

        async def launch():
            preparing.set()
            await resume.wait()
            inputs.append((lease.environment.get("HTTPS_PROXY"), lease.http_proxy_url))
            return "child"

        async def terminate(child):
            killed.append(child)

        async def work():
            async with lease.child(launch, terminate):
                pytest.fail("returned a revoked child")

        task = asyncio.create_task(work())
        await preparing.wait()
        rig.platform.processes[0].exit.set()
        await rig.phase("degraded")
        resume.set()
        with pytest.raises(ProxyError, match="proxy_lost"):
            await task
        await rig.phase("suspended")
        assert inputs == [("http://192.0.2.44:1080", "http://192.0.2.44:1080")]
        assert killed == ["child"]
    await rig.manager.close()


async def test_monitor_requires_fresh_native_readiness_and_fixed_recovery_interval(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable(probe_interval_seconds=300)

    async def lost_interface():
        raise ProxyError("proxy_tun_failed")

    monkeypatch.setattr(
        rig.platform.processes[0], "check_ready", lost_interface, raising=False
    )
    await rig.clock.tick(300)
    try:
        failed = await rig.phase("suspended")
        assert failed.error_code == "proxy_tun_failed" and not failed.checks.helper
        async with asyncio.timeout(1):
            await rig.clock.tick(30)
        assert (await rig.phase("ready")).checks.helper
    finally:
        await rig.manager.close()


async def test_suspension_recovery_uses_thirty_seconds_with_slow_healthy_interval(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    rig.platform.faults["route"] = "proxy_route_failed"
    assert (await rig.enable(probe_interval_seconds=300)).phase == "suspended"
    del rig.platform.faults["route"]
    try:
        async with asyncio.timeout(1):
            await rig.clock.tick(30)
        assert (await rig.phase("ready")).checks.route
    finally:
        await rig.manager.close()


async def test_partial_native_launch_is_reaped_before_route_restore(
    database, tmp_path, monkeypatch
):
    from .fakes import Helper

    rig = Rig(database, tmp_path)
    await rig.manager.start()
    provisional = Helper(rig.platform.events)

    async def partial(path, upstream_ips, claim=None, *, upstream_port, route_mutation):
        if claim is not None:
            claim(provisional)
        await asyncio.Event().wait()

    monkeypatch.setattr(rig.platform, "start", partial)
    failed = await rig.enable(connect_timeout_seconds=1)
    try:
        assert failed.phase == "suspended" and provisional.exit.is_set()
        assert rig.platform.events.index("terminated") < rig.platform.events.index(
            "restored"
        )
    finally:
        await rig.manager.close()


async def test_native_claim_during_stop_is_rejected_and_reaped_by_adapter(
    database, tmp_path, monkeypatch
):
    from .fakes import Helper

    rig = Rig(database, tmp_path)
    await rig.manager.start()
    provisional = Helper(rig.platform.events)
    completing = asyncio.Event()
    creation = None
    rejected = []

    async def create_native(claim):
        await completing.wait()
        try:
            claim(provisional)
        except ProxyError as exc:
            rejected.append(exc.code)
            await provisional.terminate()

    async def start(path, upstream_ips, claim, *, upstream_port, route_mutation):
        nonlocal creation
        creation = asyncio.create_task(create_native(claim))
        # Native creation outlives cancellation of the launcher's await.
        await asyncio.shield(creation)

    restore = rig.platform.stop

    async def stop():
        completing.set()
        await creation
        await restore()

    monkeypatch.setattr(rig.platform, "start", start)
    monkeypatch.setattr(rig.platform, "stop", stop)
    try:
        failed = await rig.enable(connect_timeout_seconds=1)
        assert (failed.phase, failed.error_code) == ("suspended", "proxy_tun_failed")
        assert rejected == ["proxy_tun_failed"]
        assert provisional.exit.is_set()
        assert rig.platform.events[-2:] == ["terminated", "restored"]
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("action", ["disable", "clear_password"])
async def test_unreadable_desired_config_fences_credential_and_disable_actions(
    database, tmp_path, monkeypatch, action
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.manager.apply(config(), "preserved", True)

    async def unreadable(*args):
        raise ProxyError("proxy_configuration_error")

    try:
        async with rig.manager.acquire("usage") as lease:
            if action == "disable":
                read = rig.settings.config_generation

                async def fail_stage(db):
                    monkeypatch.setattr(rig.settings, "config_generation", read)
                    await unreadable()

                monkeypatch.setattr(rig.settings, "config_generation", fail_stage)
            else:
                monkeypatch.setattr(rig.settings, "get_nonsecret", unreadable)
            failed = await getattr(rig.manager, action)()
            assert failed.phase == "suspended" and lease.revoked
            assert (
                rig.keyring.value == "preserved" and (await rig.settings.get()).enabled
            )
        event = "disable" if action == "disable" else "password_cleared"
        assert (event, "failure", "proxy_configuration_error") in await audits(database)
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("timeout_source", ["native", "deadline"])
async def test_native_readiness_timeout_retries_once_after_two_seconds(
    database, tmp_path, monkeypatch, timeout_source
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.enable(probe_timeout_seconds=1)
    calls = []

    async def check_ready():
        calls.append(timeout_source)
        if timeout_source == "native":
            raise TimeoutError()
        await asyncio.Event().wait()

    monkeypatch.setattr(rig.platform.processes[0], "check_ready", check_ready)
    try:
        await rig.clock.tick()
        async with asyncio.timeout(4):
            retry = await rig.clock.waits[2].get()
            assert calls == [timeout_source]
            retry.set()
            failed = await rig.phase("suspended")
        assert failed.error_code == "proxy_tun_failed" and not failed.checks.helper
        assert calls == [timeout_source, timeout_source]
        assert rig.clock.waits[2].empty()
    finally:
        await rig.manager.close()


async def test_upstream_with_old_binding_uses_no_nested_writer(database, tmp_path):
    rig = Rig(database, tmp_path)
    backend = MemoryBackend()
    backend.items["AntigravityProxy", PASSWORD_REF] = "shared credential"
    rig.settings.credentials = CredentialStore(backend)
    await rig.settings.update({"upstream_host": "mixed.example", "upstream_port": 1080})
    await rig.manager.start()
    engine = database.kw["bind"]

    @event.listens_for(engine.sync_engine, "connect")
    def short_lock_deadline(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA busy_timeout=50")
        cursor.close()

    try:
        # A pre-release installation could already be stamped with 0007.
        async with database.begin() as db:
            row = await db.get(SystemSetting, "managed_proxy.installation")
            row.value = {"id": "a" * 32, "legacy_candidate": True}
            row = await db.get(SystemSetting, "managed_proxy.config")
            row.value = row.value | {"password_secret_ref": PASSWORD_REF}
        await engine.dispose()
        tested = await rig.manager.test_upstream({})
        assert tested.error_code == "proxy_secret_unavailable"
        assert not rig.platform.events
        assert backend.items == {
            ("AntigravityProxy", PASSWORD_REF): "shared credential"
        }
        await rig.settings.set_password("explicit credential")
        assert (await rig.manager.test_upstream({})).upstream
    finally:
        await rig.manager.close()
        event.remove(engine.sync_engine, "connect", short_lock_deadline)


async def test_upgrade_during_pending_clear_requires_explicit_password_action(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    rig.settings.credentials = CredentialStore(MemoryBackend())
    await rig.settings.update(
        config().model_dump(include={"enabled", "upstream_host", "upstream_port"})
    )
    async with database.begin() as db:
        binding = await db.get(SystemSetting, "managed_proxy.installation")
        binding.value = {"id": "b" * 32, "legacy_candidate": False}
        row = await db.get(SystemSetting, "managed_proxy.config")
        row.value = row.value | {"password_secret_ref": PASSWORD_REF}
        db.add(
            SystemSetting(
                key="managed_proxy.pending_password",
                value={
                    "operation_id": "legacy-clear",
                    "action": "password_cleared",
                    "was_present": True,
                },
            )
        )
    try:
        await rig.manager.start()
        assert (await rig.manager.status()).error_code == "proxy_secret_unavailable"
        assert (await rig.manager.retry()).phase == "suspended"
        assert not rig.platform.preflight_started.is_set()
        assert (
            await rig.manager.apply(config(), "explicit credential", True)
        ).phase == "ready"
    finally:
        await rig.manager.close()


async def test_start_retry_and_test_are_fenced_until_binding_password_reentry(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    backend = MemoryBackend()
    legacy = ("AntigravityProxy", PASSWORD_REF)
    backend.items[legacy] = "old shared credential"
    rig.settings.credentials = CredentialStore(backend)
    await rig.settings.update(
        {"enabled": True, "upstream_host": "mixed.example", "upstream_port": 1080}
    )
    async with database.begin() as db:
        row = await db.get(SystemSetting, "managed_proxy.installation")
        row.value = {"id": "c" * 32, "legacy_candidate": True}
        row = await db.get(SystemSetting, "managed_proxy.config")
        row.value = row.value | {"password_secret_ref": PASSWORD_REF}

    try:
        _, tested_at_start = await asyncio.gather(
            rig.manager.start(), rig.manager.test_upstream({})
        )
        assert tested_at_start.error_code == "proxy_secret_unavailable"
        async with database() as db:
            before = (await db.get(SystemSetting, "managed_proxy.installation")).value
        retried, tested = await asyncio.gather(
            rig.manager.retry(), rig.manager.test_upstream({})
        )
        assert retried.phase == "suspended"
        assert retried.error_code == tested.error_code == "proxy_secret_unavailable"
        assert not rig.platform.preflight_started.is_set()
        assert backend.items == {legacy: "old shared credential"}
        # Race explicit mutation with retry and test; either probe ordering
        # is valid, but any probe that runs must use the local credential.
        applied, retried, tested = await asyncio.gather(
            rig.manager.apply(config(), "entered credential", True),
            rig.manager.retry(),
            rig.manager.test_upstream({}),
        )
        assert applied.phase == "ready"
        assert retried.phase in {"ready", "suspended"}
        assert tested.error_code in {None, "proxy_secret_unavailable"}
        assert backend.items[legacy] == "old shared credential"
        assert await rig.settings.password_value() == "entered credential"
        async with database() as db:
            after = (await db.get(SystemSetting, "managed_proxy.installation")).value
        assert before == after
    finally:
        await rig.manager.close()


async def stage_stale_transition(rig, database, *, restore_required=True):
    transitions = ConfigTransitions(rig.settings)
    staged = await transitions.stage(
        config(upstream_host="stale.example", upstream_port=9999),
        "set",
        restore_required=restore_required,
    )
    async with database.begin() as db:
        row = await db.get(SystemSetting, "managed_proxy.transition")
        binding = row.value["credential_binding"]
        different = "0" if binding["data_dir_fingerprint"] != "0" * 64 else "1"
        row.value = row.value | {
            "credential_binding": binding | {"data_dir_fingerprint": different * 64}
        }
    return staged


@pytest.mark.parametrize("route_marker", [False, True])
async def test_stale_transition_replay_cannot_restore_routes(
    database, tmp_path, route_marker
):
    rig = Rig(database, tmp_path)
    transitions = ConfigTransitions(rig.settings)
    if route_marker:
        await transitions.mark_routes_owned(
            transitions.launch_authorization(await transitions.prepare_launch())
        )
    await stage_stale_transition(rig, database)
    try:
        await rig.manager.start()
        for snapshot in (await rig.manager.status(), await rig.manager.retry()):
            assert snapshot.error_code == "proxy_secret_unavailable"
            assert snapshot.phase in {"error", "suspended"}
        assert rig.manager.network_admission()[1] == "proxy_secret_unavailable"
        assert "restored" not in rig.platform.events
        async with database() as db:
            assert (
                await db.get(SystemSetting, "managed_proxy.route_ownership") is not None
            ) == route_marker
            assert await db.get(SystemSetting, "managed_proxy.transition") is not None
    finally:
        await rig.manager.close()
    assert "restored" not in rig.platform.events


async def test_stage_does_not_carry_stale_transition_restore_claim(database, tmp_path):
    rig = Rig(database, tmp_path)
    await stage_stale_transition(rig, database)
    transitions = ConfigTransitions(rig.settings)
    explicit = await transitions.stage(
        config(upstream_host="explicit.example"), "set", restore_required=False
    )
    assert not explicit.restore_required
    assert explicit.candidate["upstream_host"] == "explicit.example"


async def test_clear_password_does_not_rebind_stale_transition_candidate(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    try:
        assert (
            await rig.manager.apply(
                config(upstream_host="saved.example"), "retained credential", True
            )
        ).phase == "ready"
        stale = await stage_stale_transition(rig, database)
        cleared = await rig.manager.clear_password()
        assert cleared.phase == "error"
        assert cleared.error_code == "proxy_secret_unavailable"
        assert (await rig.manager.desired_config()).upstream_host == "saved.example"
        assert rig.keyring.value == "retained credential"
        assert (await rig.settings.get_nonsecret()).upstream_host == "saved.example"
        assert ("bootstrap", "stale.example") not in rig.platform.events
        async with database() as db:
            row = await db.get(SystemSetting, "managed_proxy.transition")
            assert row.value["operation_id"] == stale.operation_id
            assert (
                await db.get(SystemSetting, "managed_proxy.route_ownership") is not None
            )
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("operation", ["startup", "monitor"])
async def test_audit_identity_failure_preserves_tunnel_recovery(
    database, tmp_path, monkeypatch, operation
):
    rig = Rig(database, tmp_path)
    manager = rig.manager
    await rig.settings.update(config().model_dump(exclude={"password_configured"}))
    if operation == "monitor":
        await manager.start()
        assert (await manager.status()).phase == "ready"
        rig.platform.faults["dns"] = "proxy_dns_failed"
        expected = "proxy_dns_failed"
    else:
        rig.platform.faults["privilege"] = "proxy_privilege_required"
        expected = "proxy_privilege_required"

    async def reject_audit(_):
        raise ProxyError("proxy_secret_unavailable")

    try:
        with monkeypatch.context() as fault:
            fault.setattr(rig.settings.audit, "_write_guard", reject_audit)
            if operation == "startup":
                await manager.start()
            else:
                await asyncio.wait_for(rig.clock.tick(30), 5)
            suspended = await rig.phase("suspended")
            assert suspended.error_code == expected
            assert manager.network_admission()[1] == expected
        rig.platform.faults.clear()
        await asyncio.wait_for(rig.clock.tick(30), 1)
        assert (await rig.phase("ready")).error_code is None
    finally:
        await manager.close()


@pytest.mark.parametrize("valid_candidate", [False, True])
async def test_audit_identity_failure_returns_structured_upstream_result(
    database, tmp_path, monkeypatch, valid_candidate
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    candidate = (
        {"upstream_host": "example.org", "upstream_port": 1080}
        if valid_candidate
        else {"unknown": "invalid"}
    )
    verify_audit_connection = rig.settings.audit._write_guard

    async def reject_audit(db):
        connection = await db.connection()
        name = "antigravity_proxy.sqlite_identity"
        identity = connection.info.pop(name)
        try:
            await verify_audit_connection(db)
        finally:
            connection.info[name] = identity

    try:
        with monkeypatch.context() as fault:
            fault.setattr(rig.settings.audit, "_write_guard", reject_audit)
            result = await rig.manager.test_upstream(candidate)
        assert not result.upstream
        assert result.error_code == (
            "proxy_secret_unavailable"
            if valid_candidate
            else "proxy_configuration_error"
        )
        assert rig.manager.network_admission()[1] == "proxy_secret_unavailable"
        assert (await rig.manager.status()).phase == "suspended"
    finally:
        await rig.manager.close()


async def invalidate_restore_transition(database):
    async with database.begin() as db:
        row = await db.get(SystemSetting, "managed_proxy.transition")
        binding = row.value["credential_binding"]
        different = "0" if binding["data_dir_fingerprint"] != "0" * 64 else "1"
        row.value = row.value | {
            "credential_binding": binding | {"data_dir_fingerprint": different * 64}
        }


async def test_failed_restore_does_not_replay_cached_claim_after_binding_drift(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await stage_interrupted_disable(rig)
    rig.platform.faults["stop"] = "proxy_route_failed"
    try:
        await rig.manager.start()
        assert (await rig.manager.status()).error_code == "proxy_route_failed"
        assert rig.platform.events.count("restored") == 1
        await invalidate_restore_transition(database)
        del rig.platform.faults["stop"]

        assert (await rig.manager.retry()).error_code == "proxy_secret_unavailable"
        assert rig.platform.events.count("restored") == 1
        assert rig.manager.network_admission()[1] == "proxy_secret_unavailable"
        async with database() as db:
            assert (
                await db.get(SystemSetting, "managed_proxy.route_ownership") is not None
            )
    finally:
        await rig.manager.close()


async def test_restore_does_not_retire_marker_after_binding_drift_before_stop(
    database, tmp_path, monkeypatch
):
    rig = Rig(database, tmp_path)
    await stage_interrupted_disable(rig)
    restore = rig.manager._transitions.restore_routes

    async def lose_binding_then_restore(*args, **kwargs):
        await invalidate_restore_transition(database)
        return await restore(*args, **kwargs)

    monkeypatch.setattr(
        rig.manager._transitions, "restore_routes", lose_binding_then_restore
    )
    try:
        await rig.manager.start()
        assert rig.manager.network_admission()[1] == "proxy_secret_unavailable"
        assert "restored" not in rig.platform.events
        async with database() as db:
            assert (
                await db.get(SystemSetting, "managed_proxy.route_ownership") is not None
            )
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("drift", ["binding", "transition", "config", "config_aba"])
async def test_preflight_cannot_authorize_prereplacement_configuration(
    database, tmp_path, drift
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    rig.platform.preflight_release.clear()
    enabling = asyncio.create_task(rig.enable())
    try:
        await asyncio.wait_for(rig.platform.preflight_started.wait(), 5)
        staged = None
        if drift == "binding":
            async with database.begin() as db:
                row = await db.get(SystemSetting, "managed_proxy.installation")
                row.value = row.value | {"installation_id": str(uuid4())}
        elif drift == "transition":
            staged = await ConfigTransitions(rig.settings).stage(
                config(upstream_host="new.example"), "unchanged", restore_required=False
            )
        else:
            await rig.settings.update({"upstream_host": "new.example"})
            if drift == "config_aba":
                await rig.settings.update({"upstream_host": config().upstream_host})
        rig.platform.preflight_release.set()
        result = await asyncio.wait_for(enabling, 5)
        assert result.phase in {"suspended", "error"}
        assert rig.manager.network_admission()[1] is not None
        assert not rig.platform.processes
        assert "restored" not in rig.platform.events
        async with database() as db:
            assert await db.get(SystemSetting, "managed_proxy.route_ownership") is None
            if staged is not None:
                pending = await db.get(SystemSetting, "managed_proxy.transition")
                assert pending.value == staged.model_dump()
    finally:
        rig.platform.preflight_release.set()
        await enabling
        await rig.manager.close()


@pytest.mark.parametrize("drift", ["binding", "transition"])
async def test_launch_preparation_rechecks_authority_before_route_mutation(
    database, tmp_path, monkeypatch, drift
):
    from types import SimpleNamespace

    from antigravity_proxy.managed_proxy.platforms.linux import LinuxTunnelPlatform

    rig = Rig(database, tmp_path)
    entered_start = asyncio.Event()
    continue_preparation = asyncio.Event()
    original_to_thread = asyncio.to_thread
    spawned = []
    verified = False

    def verify(path):
        return "1.14.8"

    async def pause_launch_check(function, *args, **kwargs):
        nonlocal verified
        if function is verify:
            if verified:
                entered_start.set()
                await continue_preparation.wait()
            verified = True
        return await original_to_thread(function, *args, **kwargs)

    async def spawn(helper, path):
        spawned.append(path)
        raise OSError

    kernel = SimpleNamespace(
        verify=verify,
        namespace=lambda: "00000000-0000-0000-0000-000000000001:1:2",
        tunnel=lambda: None,
        route=lambda address: 2,
        fingerprint=lambda **_: "1" * 64,
    )
    rig.manager.platform = LinuxTunnelPlatform(
        tmp_path / "helper", tmp_path / "native", kernel=kernel, spawn=spawn
    )
    # The second asset verification is inside LinuxTunnelPlatform.start(),
    # after the manager has written the durable route marker.
    monkeypatch.setattr(asyncio, "to_thread", pause_launch_check)
    await rig.manager.start()
    enabling = asyncio.create_task(rig.enable())
    try:
        await asyncio.wait_for(entered_start.wait(), 5)
        async with database.begin() as db:
            marker = await db.get(SystemSetting, "managed_proxy.route_ownership")
            assert marker is not None
            owner = marker.value
            if drift == "binding":
                row = await db.get(SystemSetting, "managed_proxy.installation")
                row.value = row.value | {"installation_id": str(uuid4())}
        staged = None
        if drift == "transition":
            staged = await ConfigTransitions(rig.settings).stage(
                config(upstream_host="new.example"), "unchanged", restore_required=False
            )
        continue_preparation.set()
        result = await asyncio.wait_for(enabling, 5)
        assert result.phase in {"suspended", "error"} and not spawned
        async with database() as db:
            assert (await db.get(SystemSetting, marker.key)).value == owner
            if staged is not None:
                pending = await db.get(SystemSetting, "managed_proxy.transition")
                assert pending.value == staged.model_dump()
    finally:
        continue_preparation.set()
        await enabling
        await rig.manager.close()


@pytest.mark.parametrize("drift", ["replaced", "missing", "same_operation_edited"])
async def test_restore_retirement_requires_exact_transition(
    database, tmp_path, monkeypatch, drift
):
    rig = Rig(database, tmp_path)
    await stage_interrupted_disable(rig)
    async with database() as db:
        owner = (await db.get(SystemSetting, "managed_proxy.route_ownership")).value
    restore = rig.manager._transitions.restore_routes

    async def change_intent_then_restore(*args, **kwargs):
        async with database.begin() as db:
            row = await db.get(SystemSetting, "managed_proxy.transition")
            if drift == "missing":
                await db.delete(row)
            elif drift == "replaced":
                row.value = row.value | {"operation_id": uuid4().hex}
            else:
                row.value = row.value | {
                    "candidate": row.value["candidate"] | {"probe_interval_seconds": 36}
                }
        return await restore(*args, **kwargs)

    try:
        with monkeypatch.context() as fault:
            fault.setattr(
                rig.manager._transitions, "restore_routes", change_intent_then_restore
            )
            await rig.manager.start()
        assert "restored" not in rig.platform.events
        assert rig.manager.network_admission()[1] is not None
        async with database() as db:
            assert (
                await db.get(SystemSetting, "managed_proxy.route_ownership")
            ).value == owner
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("with_pending_password", [False, True])
@pytest.mark.parametrize("recovery", ["timer", "retry"])
async def test_disabled_intent_recovers_after_audit_identity_failure(
    database, tmp_path, monkeypatch, recovery, with_pending_password
):
    rig = Rig(database, tmp_path)
    pending_key = "managed_proxy.pending_password"
    if with_pending_password:
        await rig.settings.update({"enabled": False})
        binding = await rig.settings.ensure_credential_binding()
        pending = {
            "operation_id": uuid4().hex,
            "credential_binding": binding.model_dump(),
            "action": "password_set",
            "was_present": True,
        }
        async with database.begin() as db:
            db.add(SystemSetting(key=pending_key, value=pending))
        # A replacement cannot be proven from keyring presence alone.
        rig.keyring.value = "ambiguous replacement"
    await rig.manager.start()
    assert rig.manager.network_admission()[1] is None
    guard = rig.settings.audit._write_guard
    keyring_reads = []
    get_password = rig.keyring.get_password

    def observe_keyring(service, username):
        keyring_reads.append((service, username))
        return get_password(service, username)

    async def unavailable_identity(db):
        connection = await db.connection()
        key = "antigravity_proxy.sqlite_identity"
        identity = connection.info.pop(key)
        try:
            await guard(db)
        finally:
            connection.info[key] = identity

    try:
        with monkeypatch.context() as fault:
            fault.setattr(rig.settings.audit, "_write_guard", unavailable_identity)
            probe = await rig.manager.test_upstream(config(), "test credential")
        assert probe.error_code == "proxy_secret_unavailable"
        assert rig.manager.network_admission()[1] == "proxy_secret_unavailable"
        monkeypatch.setattr(rig.keyring, "get_password", observe_keyring)
        if recovery == "timer":
            await asyncio.wait_for(rig.clock.tick(30), 5)
        else:
            await rig.manager.retry()
        async with asyncio.timeout(5):
            while rig.manager.network_admission()[1] is not None:
                await asyncio.sleep(0.001)
        snapshot = await rig.manager.status()
        assert snapshot.phase == "disabled"
        assert [
            event
            for event in await audits(database)
            if event[0] == ("auto_restore" if recovery == "timer" else "retry")
        ] == [("auto_restore" if recovery == "timer" else "retry", "success", None)]
        assert snapshot.error_code is None
        assert rig.manager.network_admission()[1] is None
        assert not rig.platform.processes
        assert keyring_reads == []
        if with_pending_password:
            async with database() as db:
                assert (await db.get(SystemSetting, pending_key)).value == pending
    finally:
        await rig.manager.close()
