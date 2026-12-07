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
from antigravity_proxy.main import create_app
from antigravity_proxy.managed_proxy import credentials
from antigravity_proxy.managed_proxy.windows_firewall import (
    PinnedUpstream,
    VerifiedAgy,
    WindowsGuard,
)
from antigravity_proxy.settings import Settings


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
        assert (await manager.status()).phase == ("suspended" if failed else "ready")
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
