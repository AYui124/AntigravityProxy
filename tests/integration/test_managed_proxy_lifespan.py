import asyncio
import json
import sqlite3
import sys
from contextlib import asynccontextmanager, closing
from ipaddress import ip_address
from uuid import uuid4

import pytest
from api.test_admin_managed_proxy import proxy_app
from managed_proxy.fakes import Keyring, Network, Platform, config
from sqlalchemy import select
from test_runtime_gate import runtime_app  # noqa: F401

from antigravity_proxy.acp.events import TaskCompleted, TaskError
from antigravity_proxy.acp.session import AcpRuntimeError
from antigravity_proxy.agy.commands import run_process
from antigravity_proxy.agy.process_registry import AgyLaunchImage
from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.db.models import ApiKey, Request, Workspace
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
async def test_managed_cli_worker_cannot_spawn_after_durable_supersession(
    tmp_path,
):
    platform = Platform()
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), [])
    async with app.router.lifespan_context(app), asyncio.timeout(8):
        manager = app.state.managed_proxy
        provider = app.state.agy_manager.locator.provider
        staged, resume = asyncio.Event(), asyncio.Event()
        output_file = tmp_path / "child-launch.txt"

        async def operation(lease):
            staged.set()
            await resume.wait()
            return await run_process(
                (
                    sys.executable,
                    "-I",
                    "-c",
                    "from pathlib import Path; import sys; "
                    "Path(sys.argv[1]).write_text('launched')",
                    str(output_file),
                ),
                cwd=tmp_path,
                env=app.state.agy_manager.locator.environment(),
                timeout=5,
            )

        worker = asyncio.create_task(provider.run("models", operation))
        await staged.wait()
        try:
            await manager.settings.update({"upstream_host": "replacement.example"})
        finally:
            resume.set()
        with pytest.raises(DomainError, match="^proxy_lost$"):
            await worker
        assert not output_file.exists()


@pytest.mark.asyncio
async def test_reused_acp_service_discards_superseded_prompt_after_allocation(
    runtime_app,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    app, _, _ = runtime_app
    async with app.router.lifespan_context(app), asyncio.timeout(12):
        scheduler, tunnel = app.state.scheduler, app.state.managed_proxy
        workspace = ResolvedWorkspace("work", "work", tmp_path, tmp_path)
        async with app.state.session_factory.begin() as db:
            db.add(ApiKey(id="key", name="key", prefix="key", key_hash="key"))
            db.add(Workspace(id="work", name="work", path=str(tmp_path)))

        def spec(name, content):
            return TaskSpec(name, "key", workspace, "responses", content, "gemini")

        occupied = [await scheduler.submit(spec(i, "hold")) for i in ("one", "two")]
        streams = [handle.events() for handle in occupied]
        for stream in streams:
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"

        transport = scheduler._manager.process._service.transport
        sender_lock = transport._sender._lock
        reached, resume = asyncio.Event(), asyncio.Event()
        send = transport.send

        async def pause_after_allocation(message):
            if message.get("method") == "session/prompt":
                reached.set()
                await resume.wait()
            await send(message)

        monkeypatch.setattr(transport, "send", pause_after_allocation)
        obsolete = await scheduler.submit(spec("obsolete", "never-send"))
        await reached.wait()
        queued = await scheduler.submit(spec("queued", "never-send-queued"))
        assert scheduler.snapshot().queued == (queued.id,)
        async with sender_lock:
            await tunnel.settings.update({"upstream_host": "replacement.example"})
            resume.set()
        assert await obsolete.wait() == TaskError("proxy_lost")
        assert await queued.wait() == TaskError("proxy_lost")
        assert [await handle.wait() for handle in occupied] == [
            TaskError("proxy_lost"),
            TaskError("proxy_lost"),
        ]
        for stream in streams:
            terminal = [event async for event in stream]
            assert terminal == [TaskError("proxy_lost")]
        for handle in (obsolete, queued):
            events = [event async for event in handle.events()]
            assert events[-1] == TaskError("proxy_lost")
            assert sum(isinstance(event, TaskError) for event in events) == 1
        async with app.state.session_factory() as db:
            rows = (await db.scalars(select(Request))).all()
        assert len(rows) == 4
        assert all(row.completed_at is not None for row in rows)
        frames = [
            json.loads(line)
            for line in (app.state.paths.cli_home / "requests.jsonl")
            .read_text()
            .splitlines()
        ]
        assert [
            frame["params"]["prompt"][0]["text"]
            for frame in frames
            if frame["method"] == "session/prompt"
        ] == ["hold", "hold"]


@pytest.mark.asyncio
async def test_slow_sdk_drain_releases_waiting_prompt_writer_before_busy_timeout(
    runtime_app,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    app, _, _ = runtime_app
    async with app.router.lifespan_context(app), asyncio.timeout(15):
        scheduler, tunnel = app.state.scheduler, app.state.managed_proxy
        workspace = ResolvedWorkspace("work", "work", tmp_path, tmp_path)
        sessions = scheduler._manager
        first = await sessions.create_session(workspace, "gemini")
        second = await sessions.create_session(workspace, "gemini")
        generation, denial = tunnel.network_admission()
        assert denial is None
        sender = sessions.process._service.transport._sender
        writer = sender._writer.writer
        real_send, real_write, real_drain = sender.send, writer.write, writer.drain
        draining, unblock, waiting = asyncio.Event(), asyncio.Event(), asyncio.Event()
        drain_owner = None
        wire = []

        @asynccontextmanager
        async def authority():
            async with tunnel.hold_admission(generation):
                yield lambda: None

        def assert_writer_excluded():
            with (
                closing(sqlite3.connect(app.state.paths.database, timeout=0)) as db,
                pytest.raises(sqlite3.OperationalError, match="database is locked"),
            ):
                db.execute("BEGIN IMMEDIATE")

        async def send(message):
            if message.get("method") == "session/prompt" and (
                message["params"]["prompt"][0]["text"] == "unsent"
            ):
                waiting.set()
            await real_send(message)

        def write(data):
            nonlocal drain_owner
            message = json.loads(data)
            wire.append(message)
            if message.get("method") == "session/prompt":
                assert_writer_excluded()
                if message["params"]["prompt"][0]["text"] == "hold":
                    drain_owner = asyncio.current_task()
            real_write(data)

        async def drain():
            if asyncio.current_task() is drain_owner:
                draining.set()
                await unblock.wait()
            await real_drain()

        monkeypatch.setattr(sender, "send", send)
        monkeypatch.setattr(writer, "write", write)
        monkeypatch.setattr(writer, "drain", drain)
        first_stream = first.prompt("hold", before_send=authority)
        second_stream = second.prompt("unsent", before_send=authority)
        try:
            assert (await anext(first_stream)).kind == "started"
            await draining.wait()
            assert await tunnel.verify_admission() == generation
            assert (await anext(second_stream)).kind == "started"
            await waiting.wait()
            assert sender._lock.locked()
            assert_writer_excluded()
            # The same SQLite writer needed by other requests must become
            # available while the preceding frame stays blocked in drain.
            assert await tunnel.verify_admission() == generation
            assert [event async for event in second_stream] == [
                TaskError("prompt_failed")
            ]
            assert tunnel.network_admission() == (generation, None)
        finally:
            unblock.set()
            await first_stream.aclose()
            await second_stream.aclose()

        fresh = [event async for event in second.prompt("fresh", before_send=authority)]
        assert fresh[-1] == TaskCompleted("end_turn")
        assert [
            message["params"]["prompt"][0]["text"]
            for message in wire
            if message.get("method") == "session/prompt"
        ] == ["hold", "fresh"]
        assert not any(message.get("method") == "$/cancel_request" for message in wire)
        await first.retire()
        await second.retire()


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
