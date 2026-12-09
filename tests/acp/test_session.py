import asyncio
import json
from contextlib import asynccontextmanager
from unittest.mock import Mock

import psutil
import pytest
from test_process import collect, requests


@pytest.mark.asyncio
async def test_turn_yields_ordered_text_deltas(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    events = await collect(session, "hello")
    assert [event.kind for event in events] == [
        "started",
        "text_delta",
        "text_delta",
        "completed",
    ]
    assert [event.text for event in events[1:3]] == ["hel", "lo"]
    assert events[-1].stop_reason == "end_turn"


@pytest.mark.asyncio
async def test_yields_internal_tool_events_and_both_usage_forms(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    events = await collect(session, "tools")
    assert [event.kind for event in events] == [
        "started",
        "tool_started",
        "tool_progress",
        "tool_result",
        "usage",
        "usage",
        "completed",
    ]
    assert [event.update.tool_call_id for event in events[1:4]] == ["call"] * 3
    assert events[3].update.raw_output == {"files": 2}
    assert (events[4].used, events[4].size) == (19, 1024)
    assert (
        events[5].input_tokens,
        events[5].output_tokens,
        events[5].total_tokens,
    ) == (8, 11, 19)


@pytest.mark.asyncio
async def test_callback_factory_surfaces_terminal_elicitation_and_keeps_session(
    runtime,
):
    from acp import CancelElicitationResponse
    from acp.schema import (
        ClientCapabilities,
        ElicitationCapabilities,
        ElicitationFormCapabilities,
    )

    from antigravity_proxy.acp.client import AcpClient

    class CallbackClient(AcpClient):
        capabilities = ClientCapabilities(
            elicitation=ElicitationCapabilities(form=ElicitationFormCapabilities()),
        )

        async def create_elicitation(self, message, mode, **kwargs):
            assert kwargs["field_meta"] == {"fixture": "question"}
            assert self.context.workspace_for(mode.session_id) == runtime.workspace
            self.context.elicitation(mode.session_id, message)
            return CancelElicitationResponse(action="cancel")

    manager = runtime.manager(client_factory=CallbackClient)
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        events = await collect(session, "elicitation")
        assert [event.kind for event in events] == ["started", "text_delta", "waiting"]
        assert events[-1].question == "Which branch?"
        assert (await collect(session, "follow-up"))[-1].kind == "completed"
    assert requests(runtime.home)[1]["params"]["clientCapabilities"]["elicitation"] == {
        "form": {}
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("prompt", ["malformed", "out-of-order"])
async def test_bad_update_ends_only_its_session_even_if_agent_responds(runtime, prompt):
    manager = runtime.manager()
    await manager.start()
    broken = await manager.create_session(runtime.workspace)
    sibling = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = sibling.prompt("hold")
        assert (await anext(stream)).kind == "started"
        assert (await anext(stream)).text == "ready"
        events = await collect(broken, prompt)
        assert events[-1].code == "invalid_update"
        assert [event.kind for event in events] == (
            ["started", "text_delta", "error"]
            if prompt == "malformed"
            else ["started", "error"]
        )
        replacement = await manager.create_session(runtime.workspace)
        assert (await collect(replacement, "complete-sibling"))[-1].kind == "completed"
        assert [event.kind async for event in stream] == ["text_delta", "completed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("prompt", ["hold", "never-cancel"])
async def test_concurrent_cancel_calls_yield_one_terminal_event(runtime, prompt):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    sibling = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = session.prompt(prompt)
        assert (await anext(stream)).kind == "started"
        assert (await anext(stream)).text == "ready"
        await asyncio.gather(session.cancel(), session.cancel())
        assert [event.kind async for event in stream] == ["cancelled"]
        assert (await collect(sibling, "hello"))[-1].kind == "completed"
    assert [entry["method"] for entry in requests(runtime.home)].count(
        "session/cancel"
    ) == 1
    closed = [
        entry["params"]["sessionId"]
        for entry in requests(runtime.home)
        if entry["method"] == "session/close"
    ]
    assert closed == ([session.id] if prompt == "never-cancel" else [])
    if prompt == "never-cancel":
        (pid,) = [
            entry["params"]["pid"]
            for entry in requests(runtime.home)
            if entry["method"] == "worker-started"
        ]
        with pytest.raises(psutil.NoSuchProcess):
            psutil.Process(pid)


@pytest.mark.asyncio
async def test_consumer_cancellation_is_preserved_and_retires_turn(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = session.prompt("hold")
        await anext(stream)
        await anext(stream)
        waiting = asyncio.create_task(anext(stream))
        await asyncio.sleep(0)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert (await collect(session, "next"))[-1].kind == "completed"


@pytest.mark.asyncio
async def test_update_after_prompt_response_never_reaches_the_stream(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    events = await collect(session, "late-update")
    assert [event.kind for event in events] == ["started", "error"]
    assert events[-1].code == "invalid_update"


@pytest.mark.asyncio
async def test_context_usage_after_prompt_response_is_not_turn_usage(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    events = await collect(session, "late-usage")
    assert [event.kind for event in events] == ["started", "completed"]
    assert (await collect(session, "another turn"))[-1].kind == "completed"


@pytest.mark.parametrize(
    "changes",
    [{"id": 1}, {"method": []}, {"jsonrpc": "1.0"}],
)
def test_session_update_validator_rejects_bad_envelopes(changes):
    from antigravity_proxy.acp.client import parse_session_update

    update = {
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "example",
            "update": {"sessionUpdate": "usage_update", "used": 1, "size": 10},
        },
    }
    assert parse_session_update(update).session_id == "example"
    with pytest.raises(ValueError):
        parse_session_update(update | changes)


@pytest.mark.asyncio
async def test_invalid_envelopes_are_attributed_by_the_transport_in_isolation():
    from antigravity_proxy.acp.client import SessionUpdateTransport

    reader = asyncio.StreamReader()
    invalid = []
    valid = []
    transport = SessionUpdateTransport(
        reader,
        Mock(spec=asyncio.StreamWriter),
        valid.append,
        invalid.append,
        Mock(),
    )
    frames = [
        {"jsonrpc": "2.0", "method": [], "params": {"sessionId": "one"}},
        {
            "jsonrpc": "2.0",
            "method": "session/update",
            "id": 1,
            "params": {"sessionId": "two"},
        },
        {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "three",
                "update": {"sessionUpdate": "usage_update", "used": 1, "size": 10},
            },
        },
        {"jsonrpc": "2.0", "id": 2, "result": {}},
    ]
    reader.feed_data("".join(json.dumps(frame) + "\n" for frame in frames).encode())
    assert await transport.receive() == frames[-1]
    assert invalid == ["one", "two"]
    assert [update.session_id for update in valid] == ["three"]
    assert not transport.disconnected.is_set()


@pytest.mark.asyncio
async def test_cancel_before_dispatch_sends_no_prompt(runtime):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        stream = session.prompt("unsubmitted")
        assert (await anext(stream)).kind == "started"
        await session.cancel()
        assert [event.kind async for event in stream] == ["cancelled"]
    assert [entry["method"] for entry in requests(runtime.home)] == [
        "spawn",
        "initialize",
        "session/new",
    ]


@pytest.mark.asyncio
async def test_cancelling_a_sender_wait_releases_admission_without_a_frame(
    runtime, monkeypatch
):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    sender = manager._service.transport._sender
    waiting = asyncio.Event()
    held = False
    held_at_sender = []
    send = sender.send

    @asynccontextmanager
    async def hold_admission():
        nonlocal held
        held = True
        try:
            yield lambda: None
        finally:
            held = False

    async def observe(message):
        held_at_sender.append(held)
        waiting.set()
        await send(message)

    monkeypatch.setattr(sender, "send", observe)
    async with asyncio.timeout(5), sender._lock:
        stream = session.prompt("never send", before_send=hold_admission)
        assert (await anext(stream)).kind == "started"
        await waiting.wait()
        await session.cancel()
        assert [event.kind async for event in stream] == ["cancelled"]
    assert held_at_sender == [True]
    assert not held
    assert [entry["method"] for entry in requests(runtime.home)] == [
        "spawn",
        "initialize",
        "session/new",
    ]


@pytest.mark.asyncio
async def test_reused_session_holds_admission_through_write_and_releases_before_drain(
    runtime, monkeypatch
):
    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    assert (await collect(session, "warmup"))[-1].kind == "completed"
    writer = manager._service.transport._writer.writer
    original_write, original_drain = writer.write, writer.drain
    checkpoints = []
    held = False

    @asynccontextmanager
    async def hold_admission():
        nonlocal held
        held = True
        try:
            yield lambda: None
        finally:
            held = False

    def write(data):
        if json.loads(data).get("method") == "session/prompt":
            checkpoints.append(("write", held))
        original_write(data)

    async def drain():
        checkpoints.append(("drain", held))
        await original_drain()

    monkeypatch.setattr(writer, "write", write)
    monkeypatch.setattr(writer, "drain", drain)
    async with asyncio.timeout(5):
        events = [
            event async for event in session.prompt("again", before_send=hold_admission)
        ]
    assert events[-1].kind == "completed"
    assert checkpoints == [("write", True), ("drain", False)]


@pytest.mark.asyncio
async def test_admission_change_after_session_start_reaches_wire_send_boundary(runtime):
    from antigravity_proxy.acp.events import TaskError

    manager = runtime.manager()
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    denial = None

    @asynccontextmanager
    async def hold_admission():
        yield lambda: denial

    stream = session.prompt("never send", before_send=hold_admission)
    async with asyncio.timeout(5):
        assert (await anext(stream)).kind == "started"
        denial = TaskError("insufficient_quota")
        assert [e async for e in stream] == [denial]
    assert [entry["method"] for entry in requests(runtime.home)] == [
        "spawn",
        "initialize",
        "session/new",
    ]
