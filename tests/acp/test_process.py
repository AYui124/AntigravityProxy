import asyncio
import json
from dataclasses import replace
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
    assert [entry["method"] for entry in requests(runtime.home)] == [
        "spawn",
        "initialize",
    ]


@pytest.mark.asyncio
async def test_first_initialize_crash_records_exit_and_restarts(runtime):
    manager = runtime.manager()
    runtime.home.mkdir(parents=True)
    (runtime.home / "crash-initialize-once").touch()
    async with asyncio.timeout(8):
        await manager.start()
        session = await manager.create_session(runtime.workspace)
        assert (await collect(session, "fresh"))[-1].kind == "completed"
    assert manager.last_exit.returncode == 18
    assert [entry["method"] for entry in requests(runtime.home)][:4] == [
        "spawn",
        "initialize",
        "spawn",
        "initialize",
    ]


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
@pytest.mark.parametrize("load_only", [False, True])
async def test_resume_revalidates_removed_workspace(runtime, load_only):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    await manager.start()
    selected = runtime.workspace.root / "selected"
    selected.mkdir()
    session = await manager.create_session(replace(runtime.workspace, path=selected))
    await manager.stop()
    selected.rmdir()
    if load_only:
        (runtime.home / "load-only").touch()
    await manager.start()
    with pytest.raises(AcpRuntimeError, match="invalid_workspace"):
        await manager.resume_session(session.id)
    assert not any(
        entry["method"] in {"session/resume", "session/load"}
        for entry in requests(runtime.home)
    )


@pytest.mark.parametrize("replace_root", [False, True])
def test_revalidate_workspace_checks_canonical_root_and_directory(
    tmp_path, monkeypatch, replace_root
):
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import (
        ResolvedWorkspace,
        revalidate_workspace,
    )

    root = tmp_path.resolve() / "root"
    selected = root / "selected"
    other = root / "other"
    selected.mkdir(parents=True)
    other.mkdir()
    workspace = ResolvedWorkspace("workspace", "workspace", root, selected)
    assert revalidate_workspace(workspace) == selected
    original_resolve = Path.resolve
    replaced = root if replace_root else selected

    def resolve(path, strict=False):
        if path == replaced:
            return other
        return original_resolve(path, strict=strict)

    with monkeypatch.context() as paths:
        paths.setattr(Path, "resolve", resolve)
        with pytest.raises(ResourceError):
            revalidate_workspace(workspace)
    selected.rmdir()
    other.rmdir()
    root.rmdir()
    with pytest.raises(ResourceError):
        revalidate_workspace(workspace)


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
@pytest.mark.parametrize("initial_start", [False, True])
async def test_restart_budget_is_bounded_when_the_agent_cannot_start(
    runtime, initial_start
):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    if initial_start:
        runtime.home.mkdir(parents=True)
        (runtime.home / "reject-start").touch()
        async with asyncio.timeout(8):
            with pytest.raises(AcpRuntimeError, match="service_unavailable"):
                await manager.start()
        assert manager.last_exit.returncode == 8
        assert [entry["method"] for entry in requests(runtime.home)].count("spawn") == 4
        return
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


@pytest.mark.asyncio
async def test_generation_loss_fails_active_session_and_does_not_restart(
    runtime, tmp_path
):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.agy.environment import AgyEnvironmentProvider

    manager = runtime.manager()
    locator = manager._locator
    rig = Rig(locator.repository.sessions, tmp_path)
    provider = AgyEnvironmentProvider(rig.manager)
    locator.provider = provider
    rig.manager.register(provider.registry)
    await rig.manager.start()
    try:
        async with asyncio.timeout(8):
            await manager.start()
            session = await manager.create_session(runtime.workspace)
            stream = session.prompt("hold")
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"
            await rig.enable()
            events = [event async for event in stream]
            assert [event.code for event in events] == ["proxy_lost"]
            assert manager.last_exit.reason == "proxy_lost"
            assert [entry["method"] for entry in requests(runtime.home)].count(
                "spawn"
            ) == 1
    finally:
        await manager.stop()
        await rig.manager.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["session/new", "session/load", "session/resume"])
async def test_pending_rpc_preserves_originating_loss(runtime, tmp_path, method):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.acp.session import AcpRuntimeError
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider

    manager = runtime.manager()
    locator = manager._locator
    rig = Rig(locator.repository.sessions, tmp_path)
    locator.provider = AgyEnvironmentProvider(rig.manager)
    locator.windows = False  # fixture uses Python as a stand-in for the CLI
    rig.manager.register(locator.provider.registry)
    await rig.manager.start()
    await rig.enable()
    runtime.home.mkdir(parents=True, exist_ok=True)
    (runtime.home / "hold-rpc").write_text(method)
    if method == "session/load":
        (runtime.home / "load-only").touch()
    try:
        async with asyncio.timeout(8):
            await manager.start()
            work = asyncio.create_task(
                manager.create_session(runtime.workspace)
                if method == "session/new"
                else manager.resume_session("existing", cwd=runtime.workspace)
            )
            while not any(
                entry["method"] == method for entry in requests(runtime.home)
            ):
                await asyncio.sleep(0.01)
            rig.platform.faults["dns"] = "proxy_dns_failed"
            await rig.clock.tick()
            with pytest.raises(AcpRuntimeError) as caught:
                await work
            assert caught.value.code == "proxy_dns_failed"
    finally:
        await manager.stop()
        await rig.manager.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["new_session", "load_session", "resume_session"])
async def test_loss_hides_pending_rpc_exception_chain(
    runtime, tmp_path, monkeypatch, method
):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.acp.session import AcpRuntimeError
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider

    manager = runtime.manager()
    locator = manager._locator
    locator.windows = False
    rig = Rig(locator.repository.sessions, tmp_path)
    locator.provider = AgyEnvironmentProvider(rig.manager)
    rig.manager.register(locator.provider.registry)
    await rig.manager.start()
    await rig.enable()
    runtime.home.mkdir(parents=True, exist_ok=True)
    if method == "load_session":
        (runtime.home / "load-only").touch()
    entered, finish = asyncio.Event(), asyncio.Event()
    marker = "private-pending-rpc-output"

    async def failure(*args, **kwargs):
        entered.set()
        await finish.wait()
        raise OSError(marker)

    try:
        async with asyncio.timeout(7):
            await manager.start()
            monkeypatch.setattr(manager._service.agent, method, failure)
            call = asyncio.create_task(
                manager.create_session(runtime.workspace)
                if method == "new_session"
                else manager.resume_session("existing", cwd=runtime.workspace)
            )
            await entered.wait()
            rig.platform.faults["dns"] = "proxy_dns_failed"
            await rig.clock.tick()
            await rig.phase("suspended")
            finish.set()
            with pytest.raises(AcpRuntimeError) as caught:
                await call
            assert caught.value.code == "proxy_dns_failed"
            chain = []
            exc = caught.value
            while exc:
                chain.append(str(exc))
                exc = exc.__context__ or exc.__cause__
            assert marker not in str(chain)
            assert caught.value.__context__ is None
            assert caught.value.__cause__ is None
    finally:
        finish.set()
        await manager.stop()
        await rig.manager.close()


@pytest.mark.asyncio
async def test_retiring_one_shot_leaves_continuation_owned_session_live(runtime):
    manager = runtime.manager()
    await manager.start()
    continuation = await manager.create_session(runtime.workspace)
    transient = await manager.create_session(runtime.workspace)
    await collect(transient, "hello")
    await transient.retire()
    await transient.retire()
    assert (
        set(manager._workspaces)
        == set(manager._service.callbacks.sessions)
        == {continuation.id}
    )
    assert await manager.resume_session(continuation.id) is continuation
    assert (await collect(continuation, "again"))[-1].kind == "completed"
    assert [
        entry["params"]["sessionId"]
        for entry in requests(runtime.home)
        if entry["method"] == "session/close"
    ] == [transient.id]


@pytest.mark.asyncio
async def test_retiring_active_session_reaps_only_its_terminals(runtime):
    import sys

    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    manager = runtime.manager(client_factory=WorkspaceAcpClient)
    await manager.start()
    client = manager._service.client
    one, two = [await manager.create_session(runtime.workspace) for _ in range(2)]
    streams = [s.prompt("hold") for s in (one, two)]
    try:
        for stream in streams:
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"
        for s in (one, two):
            await client.create_terminal(
                s.id, sys.executable, args=["-Ic", "import time; time.sleep(30)"]
            )
        retiring = asyncio.create_task(one.retire())
        await asyncio.wait_for(asyncio.shield(retiring), 3)
        assert [t.owner for t in client._terminals.values()] == [two.id]
        assert set(manager._service.callbacks.sessions) == {two.id}
    finally:
        for stream in streams:
            await stream.aclose()


@pytest.mark.asyncio
async def test_resume_waits_for_retirement_of_same_session(runtime, monkeypatch):
    from antigravity_proxy.acp.session import AcpRuntimeError

    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    agent = manager._service.agent
    close_session = type(agent).close_session
    entered, release = asyncio.Event(), asyncio.Event()

    async def slow_close(connection, **params):
        entered.set()
        await release.wait()
        return await close_session(connection, **params)

    monkeypatch.setattr(type(agent), "close_session", slow_close)
    retiring = asyncio.create_task(session.retire())
    try:
        await asyncio.wait_for(entered.wait(), 3)
        with pytest.raises(AcpRuntimeError, match="session_busy"):
            await manager.resume_session(session.id, cwd=runtime.workspace)
    finally:
        release.set()
        await retiring
