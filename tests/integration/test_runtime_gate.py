import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from api.test_admin_managed_proxy import sign_in
from fastapi.testclient import TestClient

from antigravity_proxy.acp import process
from antigravity_proxy.acp.client import SessionUpdateTransport
from antigravity_proxy.acp.events import TaskCancelled, TaskCompleted, TaskError
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.types import CommandResult
from antigravity_proxy.db.models import ApiKey, Workspace
from antigravity_proxy.main import create_app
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
    return create_app(settings, output_sink=tokens.append), replies, tokens


def test_admin_read_refresh_csrf_and_alias_status(runtime_app):
    app, replies, tokens = runtime_app
    health = "/admin/api/agy/health"
    refresh = "/admin/api/agy/refresh"
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get(health).status_code == client.post(refresh).status_code == 401
        csrf = sign_in(client, tokens[0])
        assert client.post(refresh).status_code == 403
        client.headers["X-CSRF-Token"] = csrf
        assert client.get(health).json()["usage"]["weekly"]["remaining"] == 310
        alias = client.post(
            "/admin/api/models", json={"alias": "external", "target_model": "gemini"}
        ).json()
        alias_url = "/admin/api/models/" + alias["id"]
        assert alias["status"] == "available"
        replies[("models",)] = '["gemini-3"]'
        assert client.get(alias_url).json()["status"] == "available"
        assert client.post(refresh).json()["catalog"] == ["gemini-3"]
        assert client.get(alias_url).json()["status"] == "abnormal"
        assert client.patch(alias_url, json={"enabled": True}).status_code == 404
        replies[("models",)] = '["gemini"]'
        assert client.post(refresh).json()["catalog"] == ["gemini"]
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
        acp = scheduler._manager.process
        transport = acp._service.transport
        sender = transport._sender
        drain = sender._writer.drain

        async def backpressure():
            if block is asyncio.current_task():
                draining.set()
                await release.wait()
            await drain()

        block = None
        monkeypatch.setattr(sender._writer, "drain", backpressure)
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
            return await original(self, message)

        monkeypatch.setattr(SessionUpdateTransport, "send", pause)
        third = await scheduler.submit(spec("three", "unsent"))
        await arrived.wait()
        queued = await scheduler.submit(spec("four", "queued"))
        assert scheduler.snapshot().queued == (queued.id,)
        replies[USAGE] = (FIXTURES / "agy/exhausted.json").read_text()
        refresh = asyncio.create_task(monitor.probe())
        while scheduler.snapshot().suspended_reason is None:
            await asyncio.sleep(0.001)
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
