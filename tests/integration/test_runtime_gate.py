import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from api.test_admin_managed_proxy import sign_in
from fastapi.testclient import TestClient
from managed_proxy.fakes import Keyring, Network, Platform, config

from antigravity_proxy.acp import process
from antigravity_proxy.acp.client import SessionUpdateTransport
from antigravity_proxy.acp.events import TaskCancelled, TaskCompleted, TaskError
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.types import CommandResult
from antigravity_proxy.db.models import ApiKey, Workspace
from antigravity_proxy.main import create_app
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.probes import TunnelProbes
from antigravity_proxy.scheduler.models import SchedulerError, TaskSpec
from antigravity_proxy.services.workspaces import ResolvedWorkspace
from antigravity_proxy.settings import Settings

FIXTURES = Path(__file__).parents[1] / "fixtures"
USAGE = ("-p", "/usage", "--output-format", "json")


@pytest.fixture
def runtime_app(tmp_path, monkeypatch):
    replies = {
        ("--version",): "agy 1.2.3",
        ("acp", "--help"): "Usage: agy acp [options]",
        ("models",): (FIXTURES / "agy/models.json").read_text(),
        USAGE: (FIXTURES / "agy/usage.json").read_text(),
    }
    settings = Settings(
        data_dir=tmp_path, agy_executable=Path(sys.executable).resolve()
    )
    original = AgyManager.from_settings

    def create(config, factory, *, provider):
        manager = original(config, factory, provider=provider)

        async def runner(argv, *, cwd, env, timeout):
            assert Path(argv[0]) == settings.agy_executable
            assert cwd == manager.locator.paths.cli_home == Path(env["HOME"])
            return CommandResult(0, replies[argv[1:]])

        manager.locator.runner = runner
        return manager

    monkeypatch.setattr(AgyManager, "from_settings", create)
    launch = process._open_service

    def spawn(argv, *, cwd, env):
        return launch(
            (argv[0], "-I", "-B", str(FIXTURES / "fake_acp_agent.py"), *argv[1:]),
            cwd=cwd,
            env=env,
        )

    monkeypatch.setattr(process, "_open_service", spawn)
    tokens = []
    platform = Platform()
    network = Network(platform)
    return (
        create_app(
            settings,
            output_sink=tokens.append,
            platform_factory=lambda *_: platform,
            probe_factory=lambda: TunnelProbes(
                resolve=network.resolve, request=network.request
            ),
            store_factory=lambda: CredentialStore(Keyring()),
        ),
        replies,
        tokens,
    )


def test_admin_read_refresh_csrf_and_alias_status(runtime_app):
    app, replies, tokens = runtime_app
    health = "/admin/api/agy/health"
    refresh = "/admin/api/agy/refresh"
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get(health).status_code == client.post(refresh).status_code == 401
        csrf = sign_in(client, tokens[0])
        assert client.post(refresh).status_code == 403
        client.headers["X-CSRF-Token"] = csrf
        assert client.get(health).json()["model_count"] == 2
        assert client.get(health).json()["usage"]["weekly"]["remaining"] == 310
        alias = client.post(
            "/admin/api/models", json={"alias": "external", "target_model": "gemini"}
        ).json()
        alias_url = "/admin/api/models/" + alias["id"]
        assert alias["status"] == "available"
        replies[("models",)] = '["gemini-3"]'
        assert client.get(alias_url).json()["status"] == "available"
        client.post(refresh).raise_for_status()
        assert client.get(alias_url).json()["status"] == "abnormal"
        assert client.patch(alias_url, json={"enabled": True}).status_code == 404
        replies[("models",)] = '["gemini"]'
        client.post(refresh).raise_for_status()
        assert client.get(alias_url).json()["status"] == "available"


@pytest.mark.asyncio
async def test_fake_acp_quota_at_wire_boundary_and_only_new_work_resumes(
    runtime_app, tmp_path, monkeypatch
):
    app, replies, _ = runtime_app
    async with app.router.lifespan_context(app), asyncio.timeout(12):
        scheduler = app.state.scheduler
        monitor = app.state.agy_monitor
        workspace = ResolvedWorkspace("work", "work", tmp_path, tmp_path)
        async with app.state.session_factory.begin() as db:
            db.add(ApiKey(id="key", name="key", prefix="key", key_hash="key"))
            db.add(Workspace(id="work", name="work", path=str(tmp_path)))

        def spec(name, prompt):
            return TaskSpec(name, "key", workspace, "responses", prompt, "gemini")

        # Keep two slots past session/prompt. Backpressure a preceding NDJSON
        # frame so that the SDK writer lock blocks the third prompt.
        one, two = [await scheduler.submit(spec(i, "hold")) for i in ("one", "two")]
        for handle in (one, two):
            events = handle.events()
            assert (await anext(events)).kind == "started"
            assert (await anext(events)).text == "ready"
            # Retain active stream references until both turns are cancelled.
            if handle is one:
                events_one = events
            else:
                events_two = events
        arrived, release, draining = asyncio.Event(), asyncio.Event(), asyncio.Event()
        enter_sender, waiting_for_sender = asyncio.Event(), asyncio.Event()
        usage_observed, publish_usage = asyncio.Event(), asyncio.Event()
        acp = scheduler._manager.process
        transport = acp._service.transport
        sender = transport._sender
        drain = sender._writer.drain
        send = sender.send
        observe_usage = monitor._usage

        async def backpressure():
            if block is asyncio.current_task():
                draining.set()
                await release.wait()
            await drain()

        async def waiting(message):
            if message.get("method") == "session/prompt":
                waiting_for_sender.set()
            await send(message)

        async def delay_usage(state):
            await observe_usage(state)
            usage_observed.set()
            await publish_usage.wait()

        block = None
        monkeypatch.setattr(sender._writer, "drain", backpressure)
        monkeypatch.setattr(sender, "send", waiting)
        monkeypatch.setattr(monitor, "_usage", delay_usage)
        original = SessionUpdateTransport.send

        async def pause(self, message):
            nonlocal block
            if message.get("method") == "session/prompt" and block is None:
                block = asyncio.create_task(
                    original(self, {"jsonrpc": "2.0", "method": "test/backpressure"})
                )
                await draining.wait()
                assert sender._lock.locked()
                arrived.set()
                await enter_sender.wait()
            return await original(self, message)

        monkeypatch.setattr(SessionUpdateTransport, "send", pause)
        third = await scheduler.submit(spec("three", "unsent"))
        try:
            await arrived.wait()
            queued = await scheduler.submit(spec("four", "queued"))
            assert scheduler.snapshot().queued == (queued.id,)
            replies[USAGE] = (FIXTURES / "agy/exhausted.json").read_text()
            refresh = asyncio.create_task(monitor.probe())
            # Complete the usage read before the prompt holds the writer, then
            # publish the resulting hold while the prompt waits for the sender.
            await usage_observed.wait()
            enter_sender.set()
            await waiting_for_sender.wait()
            publish_usage.set()
            while scheduler.snapshot().suspended_reason is None:
                await asyncio.sleep(0.001)
        finally:
            enter_sender.set()
            publish_usage.set()
            release.set()
        await refresh
        await block
        assert (
            await third.wait() == await queued.wait() == TaskError("insufficient_quota")
        )
        with pytest.raises(SchedulerError, match="insufficient_quota"):
            await scheduler.submit(spec("five", "rejected"))
        assert set(scheduler.snapshot().running) == {one.id, two.id}
        await one.cancel("admin_cancelled")
        await two.cancel("admin_cancelled")
        assert await one.wait() == await two.wait() == TaskCancelled()
        await events_one.aclose()
        await events_two.aclose()
        replies[USAGE] = (FIXTURES / "agy/restored.json").read_text()
        await monitor.probe()
        fresh = await scheduler.submit(spec("six", "tools"))
        events = [event async for event in fresh.events()]
        assert await fresh.wait() == TaskCompleted("end_turn")
        assert {"tool_started", "tool_result", "usage", "completed"} <= {
            e.kind for e in events
        }
        requests = [
            json.loads(line)
            for line in (app.state.paths.cli_home / "requests.jsonl")
            .read_text()
            .splitlines()
        ]
        assert [
            r["params"]["prompt"][0]["text"]
            for r in requests
            if r["method"] == "session/prompt"
        ] == ["hold", "hold", "tools"]
        assert len([r for r in requests if r["method"] == "session/cancel"]) == 2
        assert len([r for r in requests if r["method"] == "session/close"]) == 4
        assert not acp._service.callbacks.sessions and not acp._workspaces

        error = await scheduler.submit(spec("seven", "out-of-order"))
        assert await error.wait() == TaskError("invalid_update")
        assert not acp._service.callbacks.sessions and not acp._workspaces

        # The worker exists remotely before the session/new response reaches
        # create_session. An interrupted owner still has to obtain and close it.
        created, deliver = asyncio.Event(), asyncio.Event()
        new_session = type(acp._service.agent).new_session

        async def delayed_response(agent, **kwargs):
            response = await new_session(agent, **kwargs)
            created.set()
            await deliver.wait()
            return response

        monkeypatch.setattr(type(acp._service.agent), "new_session", delayed_response)
        allocating = await scheduler.submit(spec("eight", "allocating"))
        await created.wait()
        cancelled = asyncio.create_task(allocating.cancel("admin_cancelled"))
        while allocating._stop is None:
            await asyncio.sleep(0)
        deliver.set()
        await cancelled
        assert await allocating.wait() == TaskCancelled()
        assert not acp._service.callbacks.sessions and not acp._workspaces
        frames = [
            json.loads(line)
            for line in (app.state.paths.cli_home / "requests.jsonl")
            .read_text()
            .splitlines()
        ]
        assert sum(r["method"] == "session/new" for r in frames) == sum(
            r["method"] == "session/close" for r in frames
        )


@pytest.mark.asyncio
@pytest.mark.skipif(
    os.getenv("AGY_REAL_SMOKE") != "1", reason="opt-in authenticated real agy smoke"
)
async def test_real_agy_authenticated_readonly_smoke():
    from antigravity_proxy.agy.parsers import parse_models, parse_usage
    from antigravity_proxy.db.session import (
        create_engine,
        run_migrations,
        session_factory,
    )

    # Use the dedicated, already-authenticated CLI home selected by the operator.
    executable = Path(os.environ["AGY_REAL_EXECUTABLE"])
    assert executable.is_absolute()
    settings = Settings(
        data_dir=Path(os.environ["AGY_REAL_DATA_DIR"]), agy_executable=executable
    )
    # Honor managed network settings from this instance's database.
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    try:
        manager = AgyManager.from_settings(settings, session_factory(engine))
        installed = (await manager.status()).installation
        assert installed and installed.executable == executable.resolve()
        models = await manager.run_readonly(("models",))
        model_count = len(parse_models(models.stdout).ids)
        assert models.returncode == 0 and model_count > 0
        usage = await manager.run_readonly(USAGE, timeout=45)
        # Assert only the classification; never display the raw vendor response.
        status = parse_usage(usage.stdout).state
        assert usage.returncode == 0 and status in {"available", "exhausted"}
    finally:
        await engine.dispose()


def test_authenticated_readiness_is_cached_and_omits_vendor_evidence(runtime_app):
    app, replies, tokens = runtime_app
    base = "/admin/api/agy"
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get(base + "/readiness").status_code == 401
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        replies[USAGE] = json.dumps(
            {"error": {"code": "UNAUTHENTICATED"}, "203.0.113.19-secret-user": 11}
        )
        replies[("models",)] = "203.0.113.19\nprivate-model-name"
        replies[("--version",)] = "agy 1.2.3-198.51.100.42"
        health = client.post(base + "/refresh")
        assert health.status_code == 200
        for endpoint in (
            health,
            client.get(base + "/health"),
            client.get(base + "/readiness"),
        ):
            endpoint.raise_for_status()
            for private in ("203.0.113.19", "198.51.100.42", "private-model-name"):
                assert private not in endpoint.text
        assert health.json()["version"] == "1.2.3"
        replies.clear()
        cached = client.get(base + "/health").json()
        view = client.get(base + "/readiness").json()
        assert cached["readiness"] == view
        assert view["network_ready"] and not view["runtime_ready"]
        assert view["phase"] == "disabled"
        assert all(view[key] is None for key in ("route", "dns", "https", "helper"))
        assert view["auth"] == "required" and view["quota"] == "unknown"


@pytest.mark.asyncio
async def test_lifespan_outage_reaps_acp_and_never_replays_a_queued_prompt(
    runtime_app, tmp_path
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

        handles = []
        streams = []
        for i in range(3):
            handle = await scheduler.submit(spec(str(i), "hold"))
            handles.append(handle)
            stream = handle.events()
            streams.append(stream)
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"
        queued = await scheduler.submit(spec("queued", "never-send"))
        tunnel.platform.faults["route"] = "proxy_route_failed"
        assert (await tunnel.apply(config(), None, True)).phase == "suspended"
        outcomes = [await handle.wait() for handle in [*handles, queued]]
        assert outcomes == [TaskError("proxy_lost")] * 4
        assert not scheduler.snapshot().running and not scheduler.snapshot().queued
        assert not scheduler._manager.process.supervising
        with pytest.raises(SchedulerError, match="proxy_route_failed"):
            await scheduler.submit(spec("denied", "never-send"))
        view = await app.state.agy_monitor.runtime_readiness()
        assert view.helper and view.dns and not view.route and not view.https
        assert view.network_error == "proxy_route_failed" and not view.runtime_ready
        assert (await tunnel.disable()).phase == "disabled"
        fresh = await scheduler.submit(spec("fresh", "tools"))
        assert isinstance(await fresh.wait(), TaskCompleted)
        assert await queued.wait() == TaskError("proxy_lost")
        lines = (app.state.paths.cli_home / "requests.jsonl").read_text().splitlines()
        prompts = [
            msg["params"]["prompt"][0]["text"]
            for line in lines
            if (msg := json.loads(line))["method"] == "session/prompt"
        ]
        assert prompts == ["hold", "hold", "hold", "tools"]
        for stream in streams:
            await stream.aclose()


def test_cached_admin_checks_follow_failed_route_and_verified_recovery(runtime_app):
    app, _, tokens = runtime_app
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        root = "/admin/api/managed-proxy"
        client.patch(
            root + "/config",
            json={
                "upstream_host": "mixed.example",
                "upstream_port": 1080,
                "username": "private-user",
            },
        ).raise_for_status()
        client.put(
            root + "/password", json={"password": "private-pass"}
        ).raise_for_status()
        platform = app.state.managed_proxy.platform
        platform.faults["route"] = "proxy_route_failed"
        assert (
            client.post(
                root + "/enable", json={"confirm_global_route": True}
            ).status_code
            == 503
        )
        assert client.get("/admin/api/agy/status").status_code == 503
        downloads = []

        async def forbidden_download(*args, **kwargs):
            downloads.append(True)
            raise AssertionError("installer reached in suspended network")

        app.state.agy_manager.downloader = forbidden_download
        with client.websocket_connect(
            "wss://testserver/admin/api/agy/lifecycle",
            headers={"origin": "https://testserver"},
        ) as ws:
            ws.send_json({"type": "csrf", "token": client.headers["X-CSRF-Token"]})
            ws.send_json({"type": "install", "confirm": "true"})
            assert ws.receive_json() == {"type": "status", "value": "failed"}
        assert not downloads
        response = client.get("/admin/api/agy/health")
        response.raise_for_status()
        view = response.json()["readiness"]
        assert [view[k] for k in ("helper", "dns", "route", "https")] == [
            True,
            True,
            False,
            False,
        ]
        assert view["auth"] == "authenticated" and view["quota"] == "available"
        assert (
            not view["runtime_ready"] and view["network_error"] == "proxy_route_failed"
        )
        assert all(
            marker not in response.text
            for marker in (
                "private-user",
                "private-pass",
                "mixed.example",
                "192.0.2.44",
                "203.0.113.8",
                "managed-proxy-upstream",
            )
        )
        platform.faults.clear()
        client.post(root + "/retry").raise_for_status()
        view = client.get("/admin/api/agy/readiness").json()
        assert all(
            view[k]
            for k in (
                "network_ready",
                "runtime_ready",
                "helper",
                "dns",
                "route",
                "https",
            )
        )
        assert view["network_error"] is None


@pytest.mark.asyncio
async def test_warm_acp_denies_new_prompts_during_unconfirmed_account_read(
    runtime_app, tmp_path, monkeypatch
):
    from antigravity_proxy.api.errors import DomainError

    app, replies, _ = runtime_app
    async with app.router.lifespan_context(app), asyncio.timeout(10):
        monitor, scheduler = app.state.agy_monitor, app.state.scheduler
        workspace = ResolvedWorkspace("work", "work", tmp_path, tmp_path)
        async with app.state.session_factory.begin() as db:
            db.add(ApiKey(id="key", name="key", prefix="key", key_hash="key"))
            db.add(Workspace(id="work", name="work", path=str(tmp_path)))

        def spec(name, content):
            return TaskSpec(name, "key", workspace, "responses", content, "gemini")

        active = await scheduler.submit(spec("active", "hold"))
        stream = active.events()
        assert (await anext(stream)).kind == "started"
        assert (await anext(stream)).text == "ready"
        models, release = asyncio.Event(), asyncio.Event()
        original = monitor.manager.run_readonly

        async def unavailable(argv):
            if argv == ("models",):
                models.set()
                await release.wait()
                raise DomainError("resource_not_found", 503)
            return await original(argv)

        with monkeypatch.context() as patch:
            patch.setattr(monitor.manager, "run_readonly", unavailable)
            replies[USAGE] = (FIXTURES / "agy/missing.json").read_text()
            probe = asyncio.create_task(monitor.probe())
            try:
                await models.wait()
                with pytest.raises(SchedulerError, match="runtime_unavailable"):
                    await scheduler.submit(spec("unknown", "never-send"))
            finally:
                release.set()
                await probe
            replies[USAGE] = (FIXTURES / "agy/restored.json").read_text()
            await monitor.probe()
            assert not (await monitor.runtime_readiness()).runtime_ready
            with pytest.raises(SchedulerError, match="runtime_unavailable"):
                await scheduler.submit(spec("missing", "never-send"))
        assert scheduler.snapshot().running == (active.id,)
        await active.cancel("admin_cancelled")
        await stream.aclose()
        await monitor.probe()
        fresh = await scheduler.submit(spec("fresh", "tools"))
        assert isinstance(await fresh.wait(), TaskCompleted)
        frames = (app.state.paths.cli_home / "requests.jsonl").read_text().splitlines()
        assert [
            msg["params"]["prompt"][0]["text"]
            for line in frames
            if (msg := json.loads(line))["method"] == "session/prompt"
        ] == ["hold", "tools"]
