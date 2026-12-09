import asyncio
import base64
import json
import os
import signal
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import psutil
import pytest
import pytest_asyncio
from acp import RequestError, connect_to_agent
from acp.schema import ElicitationFormSessionMode, PermissionOption, ToolCallUpdate
from test_process import collect, requests

from antigravity_proxy.acp.client import AcpClientContext
from antigravity_proxy.acp.session import AcpRuntimeError
from antigravity_proxy.services.workspaces import ResolvedWorkspace


def test_advertises_workspace_capabilities():
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    capabilities = WorkspaceAcpClient.capabilities
    assert capabilities.fs.read_text_file and capabilities.fs.write_text_file
    assert capabilities.terminal
    assert capabilities.elicitation.form is not None


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path.resolve() / "workspace"
    cwd = root / "selected"
    cwd.mkdir(parents=True)
    return ResolvedWorkspace("test", "test", root, cwd)


@pytest_asyncio.fixture
async def client(workspace) -> AsyncIterator:
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    instance = WorkspaceAcpClient(
        AcpClientContext(
            lambda session: workspace if session == "test" else None,
            lambda session, question: pytest.fail("Unexpected elicitation"),
        )
    )
    try:
        yield instance
    finally:
        await instance.close()


@pytest.mark.asyncio
async def test_reads_utf8_lines_and_writes_within_root(client, workspace):
    path = workspace.root / "note.txt"
    path.touch()
    await client.write_text_file("test", str(path), "first\r\nca fé\nlast")
    assert path.read_bytes() == "first\r\nca fé\nlast".encode()
    result = await client.read_text_file("test", str(path), line=2, limit=1)
    assert result.content == "ca fé\n"
    if sys.platform in {"linux", "win32"}:
        await client.write_text_file("test", "new.txt", "selected")
        assert (workspace.path / "new.txt").read_text(encoding="utf-8") == "selected"


@pytest.mark.asyncio
async def test_failed_terminal_release_reserves_session_until_sibling_reaped(
    runtime, monkeypatch
):
    from antigravity_proxy.acp import workspace_client

    manager = runtime.manager(client_factory=workspace_client.WorkspaceAcpClient)
    await manager.start()
    one, continuation = [
        await manager.create_session(runtime.workspace) for _ in range(2)
    ]
    client = manager._service.client
    stream = one.prompt("hold")
    failed, parked, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    native_open = workspace_client._open_child

    @asynccontextmanager
    async def controlled_open(argv, **kwargs):
        async with native_open(argv, **kwargs) as child:
            yield child
        if argv[-1] == "failure":
            failed.set()
            raise OSError("private-child-output")
        parked.set()
        await release.wait()

    monkeypatch.setattr(workspace_client, "_open_child", controlled_open)
    try:
        async with asyncio.timeout(6):
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"
            for name in ("failure", "parked"):
                await client.create_terminal(
                    one.id,
                    sys.executable,
                    args=["-Ic", "import time; time.sleep(30)", name],
                )
            retiring = asyncio.create_task(one.retire())
            try:
                await asyncio.gather(failed.wait(), parked.wait())
                # A complete sibling round trip also verifies continued service
                # while native cleanup holds this session's reservation.
                assert (await collect(continuation, "hello"))[-1].kind == "completed"
                with pytest.raises(AcpRuntimeError, match="session_busy"):
                    await manager.resume_session(one.id, cwd=runtime.workspace)
                assert not retiring.done()
                assert not any(
                    r["method"] == "session/close" for r in requests(runtime.home)
                )
            finally:
                release.set()
                with pytest.raises(RequestError) as caught:
                    await retiring
                assert "private-child-output" not in repr(caught.value)
            assert not client._terminals and not manager._service.callbacks.loading
            assert [
                r["params"]["sessionId"]
                for r in requests(runtime.home)
                if r["method"] == "session/close"
            ] == [one.id]
            assert await manager.resume_session(continuation.id) is continuation
            await manager.stop()
    finally:
        release.set()
        await stream.aclose()


@pytest.mark.asyncio
async def test_bounds_text_by_utf8_bytes_and_rejects_binary(client, workspace):
    path = workspace.path / "payload"
    path.touch()
    await client.write_text_file("test", "payload", "é" * (2 * 1024 * 1024))
    assert path.stat().st_size == 4 * 1024 * 1024
    with pytest.raises(RequestError):
        await client.write_text_file("test", "payload", "é" * (2 * 1024 * 1024 + 1))
    assert path.stat().st_size == 4 * 1024 * 1024
    with path.open("ab") as stream:
        stream.write(b"\nx")
    with pytest.raises(RequestError):
        await client.read_text_file("test", "payload", line=2, limit=1)
    for binary in (b"text\x00", b"\xffprivate-input"):
        path.write_bytes(binary)
        with pytest.raises(RequestError) as exc:
            await client.read_text_file("test", "payload")
        assert "private-input" not in repr(exc.value)


@pytest.mark.asyncio
async def test_denies_file_callbacks_outside_the_root_and_for_unknown_sessions(
    client, workspace, tmp_path
):
    other = tmp_path / "outside"
    other.write_text("original", encoding="utf-8")
    for session, path in [
        ("test", str(other)),
        ("test", "../../outside"),
        ("unknown", str(workspace.path / "inside.txt")),
    ]:
        with pytest.raises(RequestError):
            await client.write_text_file(session, path, "replacement")
        with pytest.raises(RequestError):
            await client.read_text_file(session, path)
    assert other.read_text(encoding="utf-8") == "original"


@pytest.mark.asyncio
@pytest.mark.parametrize("symbolic", [False, True])
async def test_rejects_final_file_replaced_at_open(
    client, workspace, monkeypatch, symbolic
):
    from antigravity_proxy.security import workspace_policy

    inside = workspace.path / "inside.txt"
    sibling = workspace.root / "untouched.txt"
    replacement = workspace.path / "replacement.txt"
    inside.write_text("old", encoding="utf-8")
    sibling.write_text("untouched", encoding="utf-8")
    if symbolic:
        try:
            replacement.symlink_to(sibling)
        except OSError:
            pytest.skip("file symlink creation is unavailable")
    else:
        replacement.write_text("replacement", encoding="utf-8")

    open_regular = workspace_policy._open_regular

    def swap_before_open(*args, **kwargs):
        inside.unlink()
        replacement.rename(inside)
        return open_regular(*args, **kwargs)

    monkeypatch.setattr(workspace_policy, "_open_regular", swap_before_open)
    with pytest.raises(RequestError):
        await client.write_text_file("test", str(inside), "changed")
    assert sibling.read_text(encoding="utf-8") == "untouched"
    if not symbolic:
        assert inside.read_text(encoding="utf-8") == "replacement"


def tool(kind, *locations):
    return ToolCallUpdate.model_validate(
        {
            "toolCallId": "call",
            "kind": kind,
            "locations": [{"path": str(location)} for location in locations],
            "rawInput": {"path": "ignored"},
        }
    )


@pytest.mark.asyncio
async def test_permissions_require_recognized_allowed_locations(
    client, workspace, tmp_path
):
    path = workspace.root / "readme"
    path.touch()
    options = [
        PermissionOption(optionId="always", name="Always", kind="allow_always"),
        PermissionOption(optionId="once", name="This time", kind="allow_once"),
    ]
    for request in [
        tool("read", path),
        tool(
            "edit",
            workspace.path / "new" if sys.platform in {"linux", "win32"} else path,
        ),
        tool("search", workspace.root),
        tool("execute"),
    ]:
        response = await client.request_permission("test", request, options)
        assert response.outcome.model_dump() == {
            "outcome": "selected",
            "option_id": "once",
            "field_meta": None,
        }
    for request in [
        tool("read"),
        tool("other", path),
        tool("move", path),
        tool("read", path, tmp_path / "outside"),
        tool("execute", tmp_path / "outside"),
    ]:
        response = await client.request_permission("test", request, options)
        assert response.outcome.outcome == "cancelled"
    response = await client.request_permission("test", tool("read", path), options * 2)
    assert response.outcome.outcome == "cancelled"
    workspace.path.rmdir()
    response = await client.request_permission("test", tool("execute"), options)
    assert response.outcome.outcome == "cancelled"


@pytest.mark.asyncio
async def test_uses_selected_cwd_and_rejects_outside_terminal_cwd(
    client, workspace, tmp_path
):
    with pytest.raises(RequestError):
        await client.create_terminal("test", sys.executable, cwd=str(tmp_path))
    terminal = await client.create_terminal(
        "test",
        sys.executable,
        args=["-Ic", "from pathlib import Path; print(Path.cwd())"],
    )
    status = await client.wait_for_terminal_exit("test", terminal.terminal_id)
    output = await client.terminal_output("test", terminal.terminal_id)
    assert status.exit_code == 0
    assert Path(output.output.strip()) == workspace.path
    assert not output.truncated
    await client.release_terminal("test", terminal.terminal_id)
    with pytest.raises(RequestError):
        await client.terminal_output("test", terminal.terminal_id)


@pytest.mark.asyncio
async def test_process_launch_receives_a_pinned_cwd(
    client, workspace, tmp_path, monkeypatch
):
    from antigravity_proxy.acp import process

    cwd = workspace.path / "parent" / "child"
    cwd.mkdir(parents=True)
    moved = tmp_path / "moved-parent"
    verified = cwd.stat()
    protected = False

    if sys.platform == "win32":
        import _winapi

        def simulate_launch(*args):
            nonlocal protected
            assert Path(args[7]) == cwd
            try:
                cwd.parent.rename(moved)
            except PermissionError:
                protected = True
            raise OSError("test launch stopped before starting a process")

        monkeypatch.setattr(_winapi, "CreateProcess", simulate_launch)
    else:

        def simulate_launch(*args, pass_fds, **kwargs):
            nonlocal protected
            source = workspace.path / "parent"
            source.rename(moved)
            source.joinpath("child").mkdir(parents=True)
            protected = any(os.path.samestat(os.fstat(fd), verified) for fd in pass_fds)
            raise OSError("test launch stopped before starting a process")

        monkeypatch.setattr(process.subprocess, "Popen", simulate_launch)

    with pytest.raises(RequestError):
        await client.create_terminal("test", sys.executable, cwd=str(cwd))
    assert protected


def test_posix_launcher_executes_inherited_directory_and_passes_original_environment(
    monkeypatch,
    tmp_path,
):
    from antigravity_proxy.acp import process

    env = {"PATH": "/opt/café:/bin/\udcfe", "NOMé": "café\udcff"}
    argv = ("café", "text with spaces", "$literal\udcff")
    monkeypatch.setenv("HTTP_PROXY", "ambient-secret")
    monkeypatch.setenv("ftp_proxy", "ambient-secret")
    monkeypatch.setenv("LD_LIBRARY_PATH", str(tmp_path))
    monkeypatch.setattr(
        os, "fsencode", lambda value: value.encode("latin-1", "surrogateescape")
    )

    class Launched(Exception):
        pass

    def observe_spawn(command, *, pass_fds, env, start_new_session, **kwargs):
        assert command[:4] == (sys.executable, "-I", "-S", "-c")
        assert command[5:] == tuple(map(str, pass_fds))
        assert pass_fds[0] == 37
        assert start_new_session
        assert env["LD_LIBRARY_PATH"] == str(tmp_path)
        assert "HTTP_PROXY" not in env
        assert "FTP_PROXY" not in {key.upper() for key in env}
        assert os.environ["LD_LIBRARY_PATH"] == str(tmp_path)
        payload = json.loads(os.read(pass_fds[1], 4096))
        assert [base64.b64decode(arg) for arg in payload["argv"]] == [
            b"caf\xe9",
            b"text with spaces",
            b"$literal\xff",
        ]
        assert {
            base64.b64decode(key): base64.b64decode(value)
            for key, value in payload["env"]
        } == {b"PATH": b"/opt/caf\xe9:/bin/\xfe", b"NOM\xe9": b"caf\xe9\xff"}
        raise Launched

    monkeypatch.setattr(process.subprocess, "Popen", observe_spawn)
    with pytest.raises(Launched):
        process._spawn_posix_at_directory(37, argv, env, process.subprocess.STDOUT)


@pytest.mark.parametrize("fail_exec", [False, True], ids=["exec", "exec-error"])
def test_posix_exec_helper_changes_directory_before_exec(
    monkeypatch, tmp_path, fail_exec
):
    from antigravity_proxy.acp.process import _POSIX_DIRECTORY_EXEC

    environment = tmp_path / "environment.json"
    encode = base64.b64encode
    environment.write_text(
        json.dumps(
            {
                "argv": [
                    encode(b"ag\xe9nt").decode(),
                    encode(b"$literal\xff").decode(),
                ],
                "env": [
                    [encode(b"PATH").decode(), encode(b"/caf\xe9:/path\xff").decode()],
                    [encode(b"EXAMPLE").decode(), encode(b"$literal\xff").decode()],
                ],
            }
        ),
        encoding="utf-8",
    )
    events = []

    class Executed(Exception):
        pass

    class ExecFailed(Exception):
        pass

    def execvpe(executable, argv, env):
        events.append(("exec", executable, argv, env))
        if fail_exec:
            raise FileNotFoundError
        raise Executed

    def exit_failed(code):
        assert code == 127
        raise ExecFailed

    with (
        environment.open("rb") as source,
        environment.open("rb") as location,
        environment.open("rb") as status,
    ):
        # The simulated POSIX helper owns duplicated fds and closes them itself.
        directory_fd = os.dup(location.fileno())
        env_fd = os.dup(source.fileno())
        status_fd = status.fileno()
        os.set_inheritable(status_fd, True)
        monkeypatch.setattr(
            os, "fchdir", lambda fd: events.append(("cwd", fd)), raising=False
        )
        monkeypatch.setattr(os, "execve", execvpe)
        monkeypatch.setattr(os, "_exit", exit_failed)
        monkeypatch.setattr(signal, "SIGPIPE", 13, raising=False)
        defaults = []
        monkeypatch.setattr(
            signal, "signal", lambda sig, action: defaults.append((sig, action))
        )
        monkeypatch.setattr(
            sys,
            "argv",
            ["-c", str(directory_fd), str(env_fd), str(status_fd)],
        )
        monkeypatch.setattr(
            os, "write", lambda fd, data: events.append(("status", fd, data))
        )
        with pytest.raises(ExecFailed if fail_exec else Executed):
            exec(_POSIX_DIRECTORY_EXEC, {})
        expected = [
            ("cwd", directory_fd),
            ("status", status_fd, b"R"),
            (
                "exec",
                b"/caf\xe9/ag\xe9nt",
                [b"ag\xe9nt", b"$literal\xff"],
                {b"PATH": b"/caf\xe9:/path\xff", b"EXAMPLE": b"$literal\xff"},
            ),
        ]
        if fail_exec:
            expected.extend(
                [
                    ("exec", b"/path\xff/ag\xe9nt", expected[-1][2], expected[-1][3]),
                    ("status", status_fd, b"!"),
                ]
            )
        assert events == expected
        assert not os.get_inheritable(status_fd)
        assert (signal.SIGPIPE, signal.SIG_DFL) in defaults


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("received", "starts"),
    [(b"", False), (b"!", False), (b"R!", False), (b"R", True)],
    ids=["bootstrap-exited", "setup-failed", "exec-failed", "exec-succeeded"],
)
async def test_posix_exec_status_requires_readiness_before_eof(
    monkeypatch, received, starts
):
    from antigravity_proxy.acp.process import _wait_for_posix_exec

    class Transport:
        closed = False

        def close(self):
            self.closed = True

    transport = Transport()

    async def connect_read_pipe(protocol_factory, pipe):
        protocol = protocol_factory()
        protocol.data_received(received)
        protocol.eof_received()
        return transport, protocol

    monkeypatch.setattr(
        asyncio.get_running_loop(), "connect_read_pipe", connect_read_pipe
    )
    if starts:
        await _wait_for_posix_exec(None)
    else:
        with pytest.raises(OSError, match="Could not launch ACP terminal"):
            await _wait_for_posix_exec(None)
    assert transport.closed


@pytest.mark.asyncio
async def test_output_is_truncated_at_utf8_boundaries_and_bounds_each_response(client):
    script = "import sys; sys.stderr.buffer.write(b'a' * 1100000 + bytes([195, 169]))"
    terminal = await client.create_terminal(
        "test", sys.executable, args=["-Ic", script], output_byte_limit=2 * 1024 * 1024
    )
    await client.wait_for_terminal_exit("test", terminal.terminal_id)
    output = await client.terminal_output("test", terminal.terminal_id)
    assert output.truncated
    assert output.output == "a" * 65534 + "é"
    tiny = await client.create_terminal(
        "test", sys.executable, args=["-Ic", script], output_byte_limit=1
    )
    await client.wait_for_terminal_exit("test", tiny.terminal_id)
    output = await client.terminal_output("test", tiny.terminal_id)
    assert output.truncated and output.output == ""


@pytest.mark.asyncio
async def test_terminal_replacement_characters_respect_requested_byte_limit(client):
    terminal = await client.create_terminal(
        "test",
        sys.executable,
        args=["-Ic", "import sys; sys.stdout.buffer.write(bytes([255]))"],
        output_byte_limit=1,
    )
    await client.wait_for_terminal_exit("test", terminal.terminal_id)
    output = await client.terminal_output("test", terminal.terminal_id)
    assert output.truncated and output.output == ""


@pytest.mark.asyncio
async def test_callback_transport_bounds_buffered_wire_frames(monkeypatch):
    from antigravity_proxy.acp import client as acp_client

    monkeypatch.setattr(acp_client, "MAX_WIRE_FRAME_BYTES", 36, raising=False)
    reader = asyncio.StreamReader(limit=16)
    transport = acp_client.SessionUpdateTransport(
        reader, None, lambda _: None, lambda _: None, lambda _: None
    )
    reader.feed_data(b'{"jsonrpc":"2.0","method":"x"}\n')
    assert (await transport.receive())["method"] == "x"
    reader.feed_data(b'{"jsonrpc":"2.0","method":"x","params":{"content":"data"}}\n')
    with pytest.raises(ConnectionError, match="ACP frame limit exceeded"):
        await transport.receive()
    assert transport.disconnected.is_set()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "params"),
    [
        ("fs/write_text_file", {"sessionId": "test", "content": "private-marker"}),
        ("elicitation/create", {"sessionId": "test", "message": "private-marker"}),
    ],
)
async def test_wire_validation_errors_exclude_callback_content(client, method, params):
    from antigravity_proxy.acp.client import SessionUpdateTransport

    class Writer:
        def __init__(self):
            self.frames = asyncio.Queue()

        def write(self, data):
            self.frames.put_nowait(data)

        async def drain(self):
            pass

        def is_closing(self):
            return False

        def close(self):
            pass

        async def wait_closed(self):
            pass

    reader = asyncio.StreamReader()
    writer = Writer()
    transport = SessionUpdateTransport(
        reader, writer, lambda _: None, lambda _: None, lambda _: None
    )
    agent = connect_to_agent(client, transport, use_unstable_protocol=True)
    try:
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        reader.feed_data(json.dumps(request).encode() + b"\n")
        response = await asyncio.wait_for(writer.frames.get(), 1)
        assert b"private-marker" not in response
        assert json.loads(response)["error"]["code"] == -32602
    finally:
        await agent.close()


def test_argv_limit_counts_command_in_the_budget():
    from antigravity_proxy.acp.workspace_client import _terminal_arguments

    assert len(_terminal_arguments("python", [""] * 255)) == 256
    with pytest.raises(RequestError, match="Invalid params"):
        _terminal_arguments("python", [""] * 256)


@pytest.mark.asyncio
async def test_rejects_oversized_terminal_command_arguments(client):
    for args in [["x"] * 257, ["é" * 16385]]:
        with pytest.raises(RequestError, match="Invalid params"):
            await client.create_terminal("test", sys.executable, args=args)


async def start_tree(client, session_id, cwd):
    script = (
        "import os, subprocess, sys, time; from pathlib import Path; "
        "child = subprocess.Popen([sys.executable, '-Ic', "
        "'import time; time.sleep(60)']); "
        "Path('pids.tmp').write_text(f'{os.getpid()} {child.pid}'); "
        "Path('pids.tmp').rename('pids.txt'); time.sleep(60)"
    )
    terminal = await client.create_terminal(
        session_id, sys.executable, args=["-Ic", script]
    )
    pid_file = cwd / "pids.txt"
    async with asyncio.timeout(8):
        while not pid_file.exists():
            await asyncio.sleep(0.01)
    return terminal.terminal_id, [
        psutil.Process(int(pid)) for pid in pid_file.read_text().split()
    ]


async def assert_tree_stopped(processes):
    def alive(process):
        try:
            return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False

    async with asyncio.timeout(8):
        while any(alive(process) for process in processes):
            await asyncio.sleep(0.01)


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["kill_terminal", "release_terminal", "close"])
async def test_stops_parent_and_descendants(client, workspace, action):
    terminal_id, processes = await start_tree(client, "test", workspace.path)
    method = getattr(client, action)
    if action == "close":
        await method()
    else:
        with pytest.raises(RequestError):
            await method("wrong-owner", terminal_id)
        assert processes[0].is_running()
        await method("test", terminal_id)
    await assert_tree_stopped(processes)
    if action == "kill_terminal":
        assert (await client.terminal_output("test", terminal_id)).exit_status


@pytest.mark.asyncio
async def test_terminal_expires_and_enforces_client_limit(client, monkeypatch):
    from antigravity_proxy.acp import workspace_client

    group = await asyncio.gather(
        *[
            client.create_terminal(
                "test", sys.executable, args=["-Ic", "import time; time.sleep(60)"]
            )
            for _ in range(16)
        ]
    )
    with pytest.raises(RequestError):
        await client.create_terminal("test", sys.executable)
    await asyncio.gather(
        *[client.release_terminal("test", item.terminal_id) for item in group]
    )
    monkeypatch.setattr(workspace_client, "TERMINAL_LIFETIME_SECONDS", 0.05)
    terminal = await client.create_terminal(
        "test", sys.executable, args=["-Ic", "import time; time.sleep(60)"]
    )
    async with asyncio.timeout(8):
        status = await client.wait_for_terminal_exit("test", terminal.terminal_id)
    assert status.exit_code != 0


@pytest.mark.asyncio
async def test_uses_factory_and_ends_turn_with_one_wire_elicitation(runtime):
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    manager = runtime.manager(client_factory=WorkspaceAcpClient)
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    async with asyncio.timeout(8):
        events = await collect(session, "elicitation")
        assert [event.kind for event in events] == ["started", "text_delta", "waiting"]
        assert events[-1].question == "Which branch?"
        assert (await collect(session, "follow-up"))[-1].kind == "completed"
    capabilities = requests(runtime.home)[1]["params"]["clientCapabilities"]
    assert capabilities["elicitation"] == {"form": {}}
    assert capabilities["fs"] == {"readTextFile": True, "writeTextFile": True}
    assert capabilities["terminal"] is True


@pytest.mark.asyncio
async def test_does_not_forward_oversized_elicitation(workspace):
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    questions = []
    client = WorkspaceAcpClient(
        AcpClientContext(
            lambda session: workspace,
            lambda session, text: questions.append(text) is None,
        )
    )
    mode = ElicitationFormSessionMode.model_validate(
        {"sessionId": "test", "requestedSchema": {"type": "object", "properties": {}}}
    )
    try:
        await client.create_elicitation("é" * 8193, mode)
        assert questions == []
        response = await client.create_elicitation("é" * 8192, mode)
        assert questions == ["é" * 8192]
        assert response.action == "cancel"
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("abort", [False, True])
async def test_manager_reaps_terminals_on_stop_or_service_loss(runtime, abort):
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    clients = []

    def factory(context):
        client = WorkspaceAcpClient(context)
        clients.append(client)
        return client

    manager = runtime.manager(client_factory=factory)
    await manager.start()
    session = await manager.create_session(runtime.workspace)
    stream = session.prompt("hold")
    try:
        async with asyncio.timeout(8):
            assert (await anext(stream)).kind == "started"
            assert (await anext(stream)).text == "ready"
        terminal_id, processes = await start_tree(
            clients[0], session.id, runtime.workspace.path
        )
        if abort:
            crashed = await manager.create_session(runtime.workspace)
            assert (await collect(crashed, "crash"))[-1].kind == "error"
        else:
            await manager.stop()
        await assert_tree_stopped(processes)
        with pytest.raises(RequestError):
            await clients[0].terminal_output(session.id, terminal_id)
    finally:
        await stream.aclose()


@pytest.mark.asyncio
async def test_failed_initialize_closes_callback_client(runtime):
    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient

    closed = asyncio.Event()

    class Client(WorkspaceAcpClient):
        async def close(self):
            await super().close()
            closed.set()

    runtime.home.mkdir(parents=True)
    (runtime.home / "wrong-protocol").touch()
    manager = runtime.manager(client_factory=Client)
    with pytest.raises(AcpRuntimeError, match="protocol_version"):
        await manager.start()
    assert closed.is_set()


@pytest.mark.parametrize(
    "key",
    [
        "HTTP_PROXY",
        "https_proxy",
        "All_Proxy",
        "NO_PROXY",
        "ftp_proxy",
        "PROXY_PASSWORD",
    ],
)
@pytest.mark.asyncio
async def test_agent_terminal_rejects_forwarded_proxy_credentials(
    client, key, monkeypatch
):
    from acp.schema import EnvVariable

    from antigravity_proxy.acp.workspace_client import _terminal_environment

    monkeypatch.setenv(key, "ambient-secret")
    assert key not in _terminal_environment(None)
    with pytest.raises(RequestError) as error:
        await client.create_terminal(
            "test", sys.executable, env=[EnvVariable(name=key, value="managed-secret")]
        )
    assert "managed-secret" not in repr(error.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        "redirect=http://UsEr%2fname:p%40ss%2fword@192.0.2.44:1080",
        "opaque-p@ss/word-suffix",
        "opaque-uSeR%252fname-suffix",
    ],
)
async def test_terminal_override_cannot_forward_managed_value(workspace, value):
    from acp.schema import EnvVariable

    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient
    from antigravity_proxy.managed_proxy.manager import AgyExecutionLease

    http = "http://user%2Fname:p%40ss%2Fword@192.0.2.44:1080"
    lease = AgyExecutionLease(10, {"HTTP_PROXY": http}, http)
    context = AcpClientContext(
        lambda session: workspace, lambda session, text: False, lease=lease
    )
    client = WorkspaceAcpClient(context)
    try:
        assert value not in repr(context) and http not in repr(context)
        with pytest.raises(RequestError) as caught:
            await client.create_terminal(
                "test",
                sys.executable,
                ["-V"],
                env=[EnvVariable(name="EXTRA", value=value)],
            )
        assert value not in repr(caught.value)
        terminal = await client.create_terminal(
            "test",
            sys.executable,
            ["-V"],
            env=[EnvVariable(name="EXTRA", value="ordinary")],
        )
        await client.release_terminal("test", terminal.terminal_id)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_service_supplies_live_credentials_to_actual_workspace_client(
    runtime, tmp_path
):
    import sys

    from acp import RequestError
    from acp.schema import EnvVariable
    from managed_proxy.fakes import Rig, config

    from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider

    clients = []

    def client_factory(context):
        client = WorkspaceAcpClient(context)
        clients.append(client)
        return client

    manager = runtime.manager(client_factory=client_factory)
    locator = manager._locator
    locator.windows = False
    rig = Rig(locator.repository.sessions, tmp_path)
    locator.provider = AgyEnvironmentProvider(rig.manager)
    rig.manager.register(locator.provider.registry)
    await rig.manager.start()
    try:
        await rig.manager.apply(config(username="user/name"), "literal%2Fsecret", True)
        await manager.start()
        session = await manager.create_session(runtime.workspace)
        stream = session.prompt("hold")
        assert (await anext(stream)).kind == "started"
        assert (await anext(stream)).text == "ready"
        with pytest.raises(RequestError):
            await clients[0].create_terminal(
                session.id,
                sys.executable,
                ["-V"],
                env=[EnvVariable(name="CUSTOM", value="prefix-literal%252fsecret")],
            )
        allowed = await clients[0].create_terminal(
            session.id,
            sys.executable,
            ["-V"],
            env=[EnvVariable(name="CUSTOM", value="literal/secret")],
        )
        await clients[0].release_terminal(session.id, allowed.terminal_id)
    finally:
        await manager.stop()
        await rig.manager.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", ["layers", "total_bytes"])
async def test_terminal_decode_work_has_fixed_request_bounds(
    workspace, monkeypatch, shape
):
    from acp.schema import EnvVariable

    from antigravity_proxy.acp import workspace_client
    from antigravity_proxy.managed_proxy.manager import AgyExecutionLease

    proxy = "http://example:literal%252Fsecret@192.0.2.44:1080"
    lease = AgyExecutionLease(1, {"HTTP_PROXY": proxy}, proxy)
    client = workspace_client.WorkspaceAcpClient(
        AcpClientContext(lambda _: workspace, lambda *_: False, lease=lease)
    )
    sizes = []
    unquote = workspace_client.unquote

    def measure(value):
        if value.startswith("sample"):
            sizes.append(len(value.encode("utf-8")))
        return unquote(value)

    monkeypatch.setattr(workspace_client, "unquote", measure)
    values = (
        ["sample%" + "25" * 20 + "41"]
        if shape == "layers"
        else ["sample" + "é" * 7800 + "%25252541"] * 4
    )
    env = [
        EnvVariable(name="E" + str(i), value=value) for i, value in enumerate(values)
    ]
    try:
        with pytest.raises(RequestError):
            await client.create_terminal("test", sys.executable, ["-V"], env=env)
        assert len(sizes) <= 4 * len(values)
        assert sum(sizes) <= 128 * 1024
    finally:
        await client.close()
