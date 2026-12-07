import asyncio
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.db.models import (
    CliHealthSnapshot,
    CliQuotaSnapshot,
    SystemSetting,
)
from antigravity_proxy.scheduler.repository import TaskRepository
from antigravity_proxy.scheduler.service import Scheduler

pytestmark = pytest.mark.asyncio
USAGE = ("-p", "/usage", "--output-format", "json")
FIXTURES = Path(__file__).parents[1] / "fixtures" / "agy"


def output(name):
    return (FIXTURES / name).read_text()


def monitor_for(runtime, **kwargs):
    from antigravity_proxy.agy.monitor import AgyMonitor

    locator, agy = runtime.manager()
    runtime.binary(locator.managed_executable)
    scheduler = Scheduler(None, TaskRepository(runtime.sessions))
    return AgyMonitor(agy, scheduler, runtime.sessions, **kwargs), scheduler


async def test_probe_persists_evidence_tracks_failures_and_preserves_confirmed_catalog(
    runtime,
):
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("usage.json"))
    state = await monitor.probe()
    assert state.cli == "ready" and state.version == "1.2.3"
    assert state.login == "authenticated" and state.account == "available"
    assert state.catalog == ("gemini-3",)
    assert state.last_success == state.checked_at and state.consecutive_failures == 0
    runtime.replies[("models",)] = (0, '{"models":[{}]}')
    runtime.replies[USAGE] = (1, output("auth.json"))
    failed = await monitor.probe()
    assert failed.catalog == state.catalog and failed.models.diagnostics
    assert (
        failed.last_success == state.last_success and failed.consecutive_failures == 1
    )
    assert (
        failed.login == "required"
        and scheduler.snapshot().suspended_reason == "upstream_authentication_required"
    )
    async with runtime.sessions() as db:
        health = (await db.scalars(select(CliHealthSnapshot))).all()
        quota = (await db.scalars(select(CliQuotaSnapshot))).all()
        assert len(health) == len(quota) == 2
        assert "PRIVATE-CANARY" not in json.dumps(
            [r.details for r in (*health, *quota)]
        )
        assert quota[0].details["raw"]["future"] == {"revision": 2}
    runtime.replies[USAGE] = (0, output("restored.json"))
    runtime.replies[("models",)] = (0, "[]")
    restored = await monitor.probe()
    assert restored.consecutive_failures == 0 and restored.catalog == ()
    assert scheduler.snapshot().suspended_reason is None


async def test_partial_usage_and_network_loss_do_not_clear_exhaustion_or_proxy_owner(
    runtime,
):
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    assert (await monitor.probe()).usage.state == "exhausted"
    runtime.replies[USAGE] = (0, '{"weekly":{"remaining":1}}')
    assert (await monitor.probe()).usage.state == "unknown"
    assert scheduler.snapshot().suspended_reason == "insufficient_quota"

    # Simulate a real managed-gate denial before discovery/child launch.
    async def denied(argv):
        raise DomainError("proxy_dns_failed", 503)

    runtime.hook = denied
    outage = await monitor.probe()
    assert outage.network == "proxy_dns_failed" and outage.cli == "unknown"
    assert scheduler.snapshot().suspended_reason == "insufficient_quota"
    await scheduler.set_suspended("proxy_lost")
    runtime.hook = None
    runtime.replies[USAGE] = (0, output("restored.json"))
    assert (await monitor.probe()).usage.state == "available"
    assert scheduler.snapshot().suspended_reason == "proxy_lost"
    await scheduler.set_suspended(None)
    assert scheduler.snapshot().suspended_reason is None


async def test_scheduler_owners_preserve_quota_when_proxy_recovers(runtime):
    monitor, scheduler = monitor_for(runtime)
    await scheduler.set_suspended("proxy_lost")
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    await monitor.probe()
    await scheduler.set_suspended(None)
    assert scheduler.snapshot().suspended_reason == "insufficient_quota"


async def test_restart_with_inconclusive_probe_retains_quota_and_alias_catalog(runtime):
    monitor, _ = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    original = await monitor.probe()
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (1, "private stderr")
    runtime.replies[("models",)] = (0, "{")
    await monitor.start()
    try:
        assert monitor.snapshot.catalog == original.catalog
        assert monitor.snapshot.consecutive_failures == 1
        assert scheduler.snapshot().suspended_reason == "insufficient_quota"
    finally:
        await monitor.stop()


@pytest.mark.parametrize("interval", [None, 45])
async def test_background_probe_uses_startup_interval_and_stops(runtime, interval):
    waits, tick = asyncio.Queue(), asyncio.Queue()

    async def sleep(seconds):
        waits.put_nowait(seconds)
        await tick.get()

    monitor, scheduler = monitor_for(
        runtime, sleep=sleep, **({"interval": interval} if interval else {})
    )
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    await monitor.start()
    try:
        async with asyncio.timeout(4):
            assert await waits.get() == (interval or 900)
            assert scheduler.snapshot().suspended_reason == "insufficient_quota"
            runtime.replies[USAGE] = (0, output("restored.json"))
            tick.put_nowait(None)
            assert await waits.get() == (interval or 900)
            assert scheduler.snapshot().suspended_reason is None
    finally:
        await monitor.stop()
    assert tick.empty()


async def test_usage_command_failure_does_not_admit_or_report_healthy(runtime):
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    await monitor.probe()
    runtime.replies[USAGE] = (1, output("restored.json"))
    result = await monitor.probe()
    assert result.usage.state == "unknown"
    assert result.usage.diagnostics[0].code == "command_failed"
    assert scheduler.snapshot().suspended_reason == "insufficient_quota"


async def test_failed_snapshot_write_retains_quota_until_positive_refresh(
    runtime, monkeypatch
):
    from sqlalchemy.exc import OperationalError

    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("exhausted.json"))

    async def failed(state):
        raise OperationalError("insert", None, OSError())

    with monkeypatch.context() as patch:
        patch.setattr(monitor, "_save", failed)
        with pytest.raises(OperationalError):
            await monitor.probe()
    runtime.replies[USAGE] = (1, output("missing.json"))
    assert (await monitor.probe()).account_suspension == "insufficient_quota"
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()
    assert scheduler.snapshot().suspended_reason is None


@pytest.mark.parametrize("barrier", ["models", "drain"])
async def test_exhaustion_survives_shutdown_before_probe_finishes(
    runtime, monkeypatch, barrier
):
    tick, entered, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def sleep(_):
        await tick.wait()
        tick.clear()

    monitor, scheduler = monitor_for(runtime, sleep=sleep)
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.start()

    async def hook(argv):
        if barrier == "models" and argv[1:] == ("models",):
            entered.set()
            await release.wait()

    runtime.hook = hook
    suspend = scheduler._suspend

    async def drain(*args, **kwargs):
        if barrier == "drain":
            entered.set()
            await release.wait()
        await suspend(*args, **kwargs)

    monkeypatch.setattr(scheduler, "_suspend", drain)
    runtime.replies[USAGE] = (0, output("exhausted.json"))
    tick.set()
    async with asyncio.timeout(5):
        await entered.wait()
        # An independent connection must see a committed hold while the
        # scheduler drain or the model command is still held at its barrier.
        while True:
            async with runtime.sessions() as db:
                hold = await db.get(SystemSetting, "agy.account_suspension")
                if hold is not None and hold.value == "insufficient_quota":
                    break
            await asyncio.sleep(0.001)
        closing = asyncio.create_task(monitor.stop())
        await asyncio.sleep(0)
        release.set()
        await closing
    runtime.hook = None
    runtime.replies[USAGE] = (0, output("missing.json"))
    restarted, gate = monitor_for(runtime)
    await restarted.start()
    try:
        assert gate.snapshot().suspended_reason == "insufficient_quota"
        assert restarted.snapshot.catalog == ("gemini-3",)
    finally:
        await restarted.stop()


async def test_credential_bearing_model_path_never_reaches_snapshot_storage(runtime):
    monitor, _ = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("restored.json"))
    runtime.replies[("models",)] = (
        0,
        '{"models":[{"id":"models/ya29.SYNTHETIC-CANARY"}]}',
    )
    await monitor.probe()
    async with runtime.sessions() as db:
        entry = await db.scalar(select(CliHealthSnapshot.details))
    assert "SYNTHETIC-CANARY" not in json.dumps(entry)


async def test_restart_does_not_republish_unsafe_legacy_catalog(runtime):
    monitor, _ = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("restored.json"))
    state = await monitor.probe()
    async with runtime.sessions.begin() as db:
        db.add(
            CliHealthSnapshot(
                installation_id="agy",
                status="ready",
                details=state.model_dump(mode="json")
                | {"catalog": ["gemini-3", "old/ya29.SYNTHETIC-CANARY"]},
            )
        )
    runtime.replies[("models",)] = (0, "{")
    await monitor.start()
    try:
        assert monitor.snapshot.catalog == ("gemini-3",)
        assert "SYNTHETIC-CANARY" not in monitor.snapshot.model_dump_json()
    finally:
        await monitor.stop()


@pytest.mark.parametrize(
    ("reply", "auth", "quota", "ready"),
    [
        ("auth.json", "required", "unknown", False),
        ("exhausted.json", "authenticated", "exhausted", False),
        ("restored.json", "authenticated", "available", True),
        ("missing.json", "unknown", "unknown", False),
    ],
)
async def test_runtime_readiness_separates_tunnel_login_and_quota(
    runtime, reply, auth, quota, ready
):
    from antigravity_proxy.managed_proxy.manager import ManagedProxySnapshot
    from antigravity_proxy.managed_proxy.probes import ProbeSummary

    class Tunnel:
        async def status(self):
            return ManagedProxySnapshot(
                "ready", checks=ProbeSummary(True, True, True, True)
            )

        def network_admission(self):
            return 1, None

    monitor, scheduler = monitor_for(runtime, tunnel=Tunnel())
    runtime.replies[USAGE] = (0, output(reply))
    await monitor.probe()
    view = await monitor.runtime_readiness()
    assert view.network_ready and view.runtime_ready is ready
    assert (view.auth, view.quota) == (auth, quota)
    assert view.route and view.dns and view.https and view.helper
    if not ready:
        assert scheduler.snapshot().suspended_reason is not None


async def test_runtime_readiness_reports_suspended_network_without_guessing_login(
    runtime,
):
    from antigravity_proxy.managed_proxy.manager import ManagedProxySnapshot
    from antigravity_proxy.managed_proxy.probes import ProbeSummary

    class Tunnel:
        async def status(self):
            return ManagedProxySnapshot(
                "suspended", "proxy_dns_failed", checks=ProbeSummary(helper=True)
            )

        def network_admission(self):
            return 1, "proxy_dns_failed"

    monitor, _ = monitor_for(runtime, tunnel=Tunnel())
    view = await monitor.runtime_readiness()
    assert view.network_error == "proxy_dns_failed" and not view.network_ready
    assert view.helper and not view.dns and not view.route and not view.https
    assert (view.auth, view.quota) == ("unknown", "unknown") and not view.runtime_ready


async def test_proxy_denial_during_health_probe_cannot_create_a_second_recovery_hold(
    runtime,
):
    from antigravity_proxy.managed_proxy.manager import ManagedProxySnapshot

    class Tunnel:
        denial = None

        def network_admission(self):
            return 2, self.denial

        async def status(self):
            return ManagedProxySnapshot(
                "suspended" if self.denial else "disabled", self.denial
            )

    tunnel = Tunnel()
    monitor, scheduler = monitor_for(runtime, tunnel=tunnel)
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()

    async def blocked(argv):
        raise DomainError("proxy_lost", 503)

    runtime.hook = blocked
    tunnel.denial = "proxy_lost"
    failed = await monitor.probe()
    assert failed.consecutive_failures == 1 and failed.usage.state == "unknown"
    assert not (await monitor.runtime_readiness()).network_ready
    tunnel.denial = None
    assert scheduler.snapshot().suspended_reason is None
    restored = await monitor.runtime_readiness()
    assert restored.runtime_ready and restored.quota == "available"


async def test_unconfirmed_usage_fences_before_models_and_survives_failed_save(
    runtime, monkeypatch
):
    from sqlalchemy.exc import OperationalError

    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()
    assert (await monitor.runtime_readiness()).runtime_ready
    models, release = asyncio.Event(), asyncio.Event()

    async def paused_models(argv):
        if argv[1:] == ("models",):
            models.set()
            await release.wait()

    async def failed_save(_):
        raise OperationalError("write", None, OSError())

    runtime.replies[USAGE] = (0, output("missing.json"))
    runtime.hook = paused_models
    with monkeypatch.context() as patch:
        patch.setattr(monitor, "_save", failed_save)
        refresh = asyncio.create_task(monitor.probe())
        try:
            async with asyncio.timeout(2):
                await models.wait()
                assert scheduler.snapshot().suspended_reason == "runtime_unavailable"
                view = await monitor.runtime_readiness()
                assert not view.runtime_ready and view.quota == "unknown"
        finally:
            release.set()
            with pytest.raises(OperationalError):
                await refresh
    assert scheduler.snapshot().suspended_reason == "runtime_unavailable"
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()
    assert (await monitor.runtime_readiness()).runtime_ready
    assert scheduler.snapshot().suspended_reason is None


async def test_cli_lost_after_usage_blocks_admission_and_cached_readiness(runtime):
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()
    runtime.replies[("models",)] = DomainError("resource_not_found", 503)
    state = await monitor.probe()
    assert state.cli == "missing" and state.usage.state == "available"
    view = await monitor.runtime_readiness()
    assert view.network_ready and view.quota == "available" and not view.runtime_ready
    assert scheduler.snapshot().suspended_reason == "runtime_unavailable"
    del runtime.replies[("models",)]
    await monitor.probe()
    assert (await monitor.runtime_readiness()).runtime_ready
    assert scheduler.snapshot().suspended_reason is None


async def test_cli_missing_after_tunnel_blocked_usage_preserves_quota_but_denies_acp(
    runtime,
):
    monitor, scheduler = monitor_for(runtime)
    runtime.replies[USAGE] = (0, output("restored.json"))
    await monitor.probe()
    runtime.replies[USAGE] = DomainError("proxy_lost", 503)
    runtime.replies[("models",)] = DomainError("resource_not_found", 503)
    assert (await monitor.probe()).cli == "missing"
    view = await monitor.runtime_readiness()
    assert view.quota == "available" and not view.runtime_ready
    assert scheduler.snapshot().suspended_reason == "runtime_unavailable"
