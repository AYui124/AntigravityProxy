import asyncio
import sys
from ipaddress import ip_address
from uuid import uuid4

import pytest
from api.test_admin_managed_proxy import proxy_app
from managed_proxy.fakes import Keyring, Network, Platform, config

from antigravity_proxy.acp.session import AcpRuntimeError
from antigravity_proxy.agy.process_registry import AgyLaunchImage
from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.db.models import ApiKey, Workspace
from antigravity_proxy.main import create_app
from antigravity_proxy.managed_proxy import credentials
from antigravity_proxy.managed_proxy.windows_firewall import (
    PinnedUpstream,
    VerifiedAgy,
    WindowsGuard,
)
from antigravity_proxy.scheduler.models import SchedulerError, TaskSpec
from antigravity_proxy.services.workspaces import ResolvedWorkspace
from antigravity_proxy.settings import Settings


@pytest.mark.asyncio
async def test_scheduler_rejects_work_after_out_of_band_config_commit(tmp_path):
    platform = Platform()
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    async with app.router.lifespan_context(app):
        manager = app.state.managed_proxy
        scheduler = app.state.scheduler
        await scheduler.set_suspended(None, owner="readiness")
        async with manager.settings.factory.begin() as db:
            db.add(ApiKey(id="key", name="test", prefix="test", key_hash="unused"))
            db.add(Workspace(id="work", name="work", path=str(tmp_path)))
        spec = TaskSpec(
            "request",
            "key",
            ResolvedWorkspace("work", "work", tmp_path, tmp_path),
            "responses",
            "discard",
        )
        await manager.settings.update({"upstream_host": "replacement.example"})
        with pytest.raises(SchedulerError, match="^proxy_configuration_error$"):
            await scheduler.submit(spec)
        assert not scheduler.snapshot().queued and not scheduler.snapshot().running


@pytest.mark.asyncio
async def test_native_disabled_start_has_no_keyring_or_tunnel_side_effects(
    tmp_path, monkeypatch
):
    def forbidden(*args):
        pytest.fail("disabled startup touched a native credential or tunnel resource")

    monkeypatch.setattr(credentials, "_system_keyring", forbidden)
    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)
    async with app.router.lifespan_context(app):
        platform = app.state.managed_proxy.platform
        assert platform.name == sys.platform
        if sys.platform == "win32":
            registry = app.state.agy_manager.locator.provider.registry
            assert platform.verified_executable == registry.guard_identity
            assert platform.descendants_reaped == registry.descendants_reaped
        monkeypatch.setattr(type(platform), "preflight", forbidden)
        monkeypatch.setattr(type(platform), "stop", forbidden)
    async with app.router.lifespan_context(app):
        assert (await app.state.managed_proxy.status()).phase == "disabled"
    paths = app.state.paths
    assert not any(
        p.exists()
        for p in (
            paths.managed_proxy_assets,
            paths.managed_proxy_runtime,
            paths.managed_proxy_state,
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("failed", [False, True])
async def test_disabled_start_and_enabled_restore_once(tmp_path, failed):
    platform = Platform()
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    async with app.router.lifespan_context(app):
        manager = app.state.managed_proxy
        assert (await manager.status()).phase == "disabled"
        assert not platform.preflight_started.is_set() and not platform.events
        assert not app.state.paths.managed_proxy_assets.exists()
        await manager.settings.update(
            {"enabled": True, "upstream_host": "mixed.example", "upstream_port": 1080}
        )
    if failed:
        platform.faults["route"] = "proxy_route_failed"
    async with app.router.lifespan_context(app):
        manager = app.state.managed_proxy
        await manager.start()
        assert len(platform.processes) == 1
        status = await manager.status()
        assert status.phase == ("suspended" if failed else "ready"), status.error_code
        if failed:
            with pytest.raises(DomainError, match="proxy_route_failed"):
                await app.state.agy_manager.status()
    assert platform.processes[0].exit.is_set()


@pytest.mark.asyncio
async def test_shutdown_fences_work_and_waits_for_descendants_before_helper(tmp_path):
    platform = Platform()
    platform.name = "win32"
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    context = app.router.lifespan_context(app)
    await context.__aenter__()
    manager = app.state.managed_proxy
    assert (await manager.apply(config(), None, True)).phase == "ready"
    provider = app.state.agy_login.manager.locator.provider
    executable = tmp_path / "agy.exe"
    executable.write_bytes(b"fixture")
    executable.chmod(0o700)
    image = AgyLaunchImage(executable, VerifiedAgy.capture(executable))
    guard = WindowsGuard(
        provider.registry.guard_identity,
        lambda: (1, {1: "TUN", 2: "Ethernet"}),
        provider.registry.descendants_reaped,
        uuid4(),
        lambda action, rules: platform.events.append(action),
        upstream=lambda: PinnedUpstream((ip_address("192.0.2.44"),), 1080),
    )
    platform.guard = guard
    restore = platform.stop

    async def stop():
        await restore()
        await guard.remove()

    platform.stop = stop
    acp = app.state.create_acp_manager(AgyInstallation(executable, "1.0"))
    entered, draining, reaped = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def child(lease):
        await provider.guard_launch(lease, image, windows=True)
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            draining.set()
            await reaped.wait()
            platform.events.append("agy reaped")

    work = asyncio.create_task(provider.run("acp", child))
    await asyncio.wait_for(entered.wait(), 5)
    close = asyncio.create_task(context.__aexit__(None, None, None))
    try:
        await asyncio.wait_for(draining.wait(), 5)
        assert not provider.registry.descendants_reaped()
        assert "add" in platform.events and "remove" not in platform.events
        assert "terminated" not in platform.events and "restored" not in platform.events
        with pytest.raises(DomainError, match="proxy_lost"):
            await app.state.agy_manager.status()
        with pytest.raises(AcpRuntimeError, match="proxy_lost"):
            await acp.start()
        await acp.stop()
    finally:
        reaped.set()
        await close
    with pytest.raises(DomainError, match="proxy_lost"):
        await work
    assert provider.registry.descendants_reaped()
    assert platform.events[-4:] == ["agy reaped", "terminated", "restored", "remove"]


@pytest.mark.asyncio
async def test_shutdown_retries_transient_participant_reap_before_helper(tmp_path):
    platform = Platform()
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    context = app.router.lifespan_context(app)
    await context.__aenter__()
    manager = app.state.managed_proxy
    assert (await manager.apply(config(), None, True)).phase == "ready"

    class Descendant:
        async def proxy_lost(self, code, generation):
            if "reap deferred" not in platform.events:
                platform.events.append("reap deferred")
                raise OSError("private native reaper output")
            # Even on retry the helper and its durable route ownership are intact.
            assert not platform.processes[0].exit.is_set()
            assert (await manager.settings.get_nonsecret()).enabled
            assert await manager._transitions.routes_owned()
            platform.events.append("reaped")

    manager.register(Descendant())
    await context.__aexit__(None, None, None)
    assert platform.events[-4:] == ["reap deferred", "reaped", "terminated", "restored"]
    assert (await manager.status()).phase == "disabled"


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_at", [None, "restore", "login_cleanup"])
async def test_shutdown_surfaces_persistent_restoration_failure(tmp_path, cancel_at):
    import sqlite3

    from antigravity_proxy.managed_proxy.types import ProxyError

    platform = Platform()
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    context = app.router.lifespan_context(app)
    await context.__aenter__()
    manager = app.state.managed_proxy
    assert (await manager.apply(config(), None, True)).phase == "ready"
    started, release = asyncio.Event(), asyncio.Event()

    async def cannot_restore():
        platform.events.append("restore attempted")
        started.set()
        await release.wait()
        raise OSError("private native restoration evidence")

    platform.stop = cannot_restore
    login_started, login_release = asyncio.Event(), asyncio.Event()
    shutdown_login = app.state.agy_login.shutdown

    async def finish_login():
        await shutdown_login()
        login_started.set()
        await login_release.wait()

    app.state.agy_login.shutdown = finish_login
    close = asyncio.create_task(context.__aexit__(None, None, None))
    await asyncio.wait_for(started.wait(), 5)
    if cancel_at == "restore":
        close.cancel()
    release.set()
    await asyncio.wait_for(login_started.wait(), 5)
    if cancel_at == "login_cleanup":
        close.cancel()
    login_release.set()
    with pytest.raises(ProxyError, match="^proxy_route_failed$") as failure:
        await close
    assert failure.value.__context__ is None or failure.value.__suppress_context__
    assert platform.events.count("restore attempted") == 2
    assert platform.events.count("terminated") == 1
    assert (await manager.status()).phase == "error"
    with sqlite3.connect(app.state.paths.database) as db:
        marker = db.execute(
            "select value from system_settings where key = ?",
            ("managed_proxy.route_ownership",),
        ).fetchone()
        assert marker
