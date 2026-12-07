"""Exercise the real SDK transport against deterministic ACP wire messages."""

import json
import os
import subprocess
import sys
from pathlib import Path

HOME = Path.cwd()
assert sys.argv[1:] == ["acp", "--process-per-session", "--sandbox"]
assert Path(os.environ["HOME"]) == HOME == Path(os.environ["USERPROFILE"])
assert Path(os.environ["XDG_CONFIG_HOME"]) == HOME / ".config"
assert Path(os.environ["TEMP"]) == HOME / "tmp"


def send(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def record(method, params):
    with (HOME / "requests.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({"method": method, "params": params}) + "\n")


def update(session, update_type, **fields):
    send(
        method="session/update",
        params={
            "sessionId": session,
            "update": {"sessionUpdate": update_type, **fields},
        },
    )


def text(session, value):
    update(session, "agent_message_chunk", content={"type": "text", "text": value})


def option(option_id, category, current, choices):
    return {
        "id": option_id,
        "type": "select",
        "name": option_id,
        "category": category,
        "currentValue": current,
        "options": [{"value": value, "name": value} for value in choices],
    }


record("spawn", {})
if (HOME / "reject-start").exists():
    sys.exit(8)

options = [
    option("agent-model", "model", "default", ("default", "gemini")),
    option("reasoning-budget", "thought_level", "medium", ("medium", "high")),
]
pending = {}
workers = {}
elicitation_session = None
sessions = set()
next_session = 0
for line in sys.stdin:
    message = json.loads(line)
    request_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}
    record(method or "callback/result", params)
    if (block := HOME / "hold-rpc").exists() and block.read_text() == method:
        continue
    session = params.get("sessionId")
    if method == "initialize":
        assert params["protocolVersion"] == 1
        if (marker := HOME / "crash-initialize-once").exists():
            marker.unlink()
            sys.exit(18)
        protocol = 0 if (HOME / "wrong-protocol").exists() else 1
        capabilities = {"loadSession": True}
        if not (HOME / "load-only").exists():
            capabilities["sessionCapabilities"] = {"resume": {}, "close": {}}
        send(
            id=request_id,
            result={
                "protocolVersion": protocol,
                "agentCapabilities": capabilities,
                "authMethods": [],
            },
        )
    elif method == "session/new":
        assert Path(params["cwd"]).is_absolute() and Path(params["cwd"]).is_dir()
        assert params["mcpServers"] == []
        next_session += 1
        session = f"{os.getpid()}-{next_session}"
        sessions.add(session)
        send(id=request_id, result={"sessionId": session, "configOptions": options})
    elif method in ("session/resume", "session/load"):
        assert Path(params["cwd"]).is_dir() and params["mcpServers"] == []
        sessions.add(session)
        if method == "session/load":
            text(session, "replayed history")
        send(id=request_id, result={"configOptions": options})
    elif method == "session/set_config_option":
        assert session in sessions
        for current in options:
            if current["id"] == params["configId"]:
                assert params["value"] in [
                    choice["value"] for choice in current["options"]
                ]
                current["currentValue"] = params["value"]
        send(id=request_id, result={"configOptions": options})
    elif method == "session/close":
        sessions.remove(session)
        pending.pop(session, None)
        if (worker := workers.pop(session, None)) is not None:
            worker.terminate()
            worker.wait(timeout=2)
        send(id=request_id, result={})
    elif method == "session/prompt":
        assert session in sessions
        prompt = params["prompt"][0]["text"]
        if prompt in {"hold", "never-cancel", "elicitation"}:
            pending[session] = (request_id, prompt)
            if prompt == "never-cancel":
                worker = subprocess.Popen(
                    [sys.executable, "-I", "-B", "-c", "import time; time.sleep(20)"]
                )
                workers[session] = worker
                record("worker-started", {"sessionId": session, "pid": worker.pid})
            text(session, "ready")
            if prompt == "elicitation":
                elicitation_session = session
                send(
                    id="question",
                    method="elicitation/create",
                    params={
                        "sessionId": session,
                        "message": "Which branch?",
                        "mode": "form",
                        "requestedSchema": {"type": "object", "properties": {}},
                        "_meta": {"fixture": "question"},
                    },
                )
            continue
        if prompt == "crash":
            text(session, "before exit")
            print("untrusted stderr marker", file=sys.stderr, flush=True)
            sys.exit(17)
        if prompt == "malformed":
            text(session, "valid first")
            update(session, "agent_message_chunk", content={"type": "text"})
            text(session, "invalid tail")
        elif prompt == "out-of-order":
            update(
                session, "tool_call_update", toolCallId="missing", status="completed"
            )
        elif prompt in {"late-update", "late-usage"}:
            response = {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"stopReason": "end_turn"},
            }
            late = {
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "late"},
                    }
                    if prompt == "late-update"
                    else {
                        "sessionUpdate": "usage_update",
                        "used": 13,
                        "size": 1024,
                    },
                },
            }
            print(f"{json.dumps(response)}\n{json.dumps(late)}", flush=True)
            continue
        elif prompt == "spawn-helper":
            helper = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", "import time; time.sleep(20)"]
            )
            text(session, str(helper.pid))
            pending[session] = (request_id, "hold")
            continue
        elif prompt == "tools":
            update(
                session, "tool_call", toolCallId="call", title="Inspect", kind="read"
            )
            update(session, "tool_call_update", toolCallId="call", status="in_progress")
            update(
                session,
                "tool_call_update",
                toolCallId="call",
                status="completed",
                rawOutput={"files": 2},
            )
            update(session, "usage_update", used=19, size=1024)
            send(
                id=request_id,
                result={
                    "stopReason": "end_turn",
                    "usage": {"inputTokens": 8, "outputTokens": 11, "totalTokens": 19},
                },
            )
            continue
        elif prompt == "complete-sibling":
            for sibling, (held_id, _) in list(pending.items()):
                text(sibling, "unaffected")
                send(id=held_id, result={"stopReason": "end_turn"})
                del pending[sibling]
        else:
            text(session, "hel")
            text(session, "lo")
        send(id=request_id, result={"stopReason": "end_turn"})
    elif method == "session/cancel" and session in pending:
        held_id, prompt = pending[session]
        if prompt != "never-cancel":
            del pending[session]
            send(id=held_id, result={"stopReason": "cancelled"})
    elif request_id == "question" and elicitation_session in pending:
        held_id, _ = pending.pop(elicitation_session)
        send(id=held_id, result={"stopReason": "end_turn"})
    elif method is None or request_id is None:
        pass
    else:
        send(id=request_id, error={"code": -32601, "message": "Unsupported"})
