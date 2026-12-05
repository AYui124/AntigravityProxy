import asyncio
import json
from pathlib import Path

import psutil
import pytest


def requests(home: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in (home / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    ]


async def collect(session, content):
    return [event async for event in session.prompt(content)]


@pytest.mark.asyncio
async def test_initializes_a_single_process_and_configures_new_session(runtime):
    manager = runtime.manager()
    await asyncio.gather(manager.start(), manager.start())
    session = await manager.create_session(runtime.workspace, "gemini", "high")
    log = requests(runtime.home)
    assert [entry["method"] for entry in log] == [
        "spawn",
        "initialize",
        "session/new",
        "session/set_config_option",
        "session/set_config_option",
    ]
    assert log[2]["params"]["cwd"] == str(runtime.workspace.path)
    assert [
        (entry["params"]["configId"], entry["params"]["value"]) for entry in log[3:]
    ] == [
        ("agent-model", "gemini"),
        ("reasoning-budget", "high"),
    ]
    assert session.workspace == runtime.workspace
    assert await manager.resume_session(session.id) is session


@pytest.mark.asyncio
async def test_rejects_protocol_version_mismatch(runtime):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    runtime.home.mkdir(parents=True)
    (runtime.home / "wrong-protocol").touch()
    with pytest.raises(AcpRuntimeError, match="protocol_version"):
        await manager.start()


@pytest.mark.asyncio
@pytest.mark.parametrize("load_only", [False, True])
async def test_restores_explicit_session_without_replaying_its_prompt(
    runtime, load_only
):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    await manager.stop()
    if load_only:
        (runtime.home / "load-only").touch()
    await manager.start()
    resumed = await manager.resume_session(session.id)
    events = await collect(resumed, "again")
    assert resumed.id == session.id
    assert resumed is not session
    assert [event.kind for event in events] == [
        "started",
        "text_delta",
        "text_delta",
        "completed",
    ]
    assert [event.text for event in events[1:3]] == ["hel", "lo"]
    methods = [entry["method"] for entry in requests(runtime.home)]
    assert methods.count("session/load" if load_only else "session/resume") == 1
    assert methods.count("session/prompt") == 1


@pytest.mark.asyncio
async def test_process_crash_fails_every_active_session_without_replay(runtime):
    manager = runtime.manager()
    await manager.start()
    sibling = await manager.create_session(runtime.workspace)
    crashing = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = sibling.prompt("hold")
        assert (await anext(stream)).kind == "started"
        assert (await anext(stream)).text == "ready"
        crash_events = await collect(crashing, "crash")
        sibling_events = [event async for event in stream]
        assert [event.kind for event in crash_events] == [
            "started",
            "text_delta",
            "error",
        ]
        assert crash_events[-1].code == sibling_events[-1].code == "service_lost"
        assert len(sibling_events) == 1
        while (
            sum(entry["method"] == "initialize" for entry in requests(runtime.home)) < 2
        ):
            await asyncio.sleep(0.01)
        replacement = await manager.create_session(runtime.workspace)
        assert (await collect(replacement, "fresh"))[-1].kind == "completed"
    assert [
        entry["params"]["prompt"][0]["text"]
        for entry in requests(runtime.home)
        if entry["method"] == "session/prompt"
    ] == ["hold", "crash", "fresh"]
    assert manager.last_exit.returncode == 17
    assert "untrusted stderr marker" not in repr(manager.last_exit)


@pytest.mark.asyncio
async def test_restart_budget_is_bounded_when_the_agent_cannot_start(runtime):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    await manager.start()
    (runtime.home / "reject-start").touch()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        assert (await collect(session, "crash"))[-1].code == "service_lost"
        with pytest.raises(AcpRuntimeError, match="service_unavailable"):
            await manager.create_session(runtime.workspace)
    assert [entry["method"] for entry in requests(runtime.home)].count("spawn") == 4


@pytest.mark.asyncio
async def test_stop_reaps_workers_and_fails_inflight_turns(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = session.prompt("spawn-helper")
        await anext(stream)
        helper_pid = int((await anext(stream)).text)
        await manager.stop()
        events = [event async for event in stream]
    assert len(events) == 1
    assert events[-1].code == "service_stopped"
    try:
        assert psutil.Process(helper_pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        pass


@pytest.mark.asyncio
async def test_unavailable_model_releases_the_new_agent_session(runtime):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    await manager.start()
    with pytest.raises(AcpRuntimeError, match="model_unavailable"):
        await manager.create_session(runtime.workspace, model="unavailable")
    assert [entry["method"] for entry in requests(runtime.home)][-2:] == [
        "session/new",
        "session/close",
    ]
