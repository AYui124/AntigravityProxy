"""Workspace-scoped file, terminal and permission callbacks for ACP."""

import asyncio
import codecs
import io
import os
import re
import signal
import subprocess
import sys
from collections.abc import Callable
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from uuid import uuid4

from acp import RequestError
from acp.schema import (
    AllowedOutcome,
    CancelElicitationResponse,
    ClientCapabilities,
    CreateElicitationResponse,
    CreateTerminalResponse,
    DeniedOutcome,
    ElicitationCapabilities,
    ElicitationFormCapabilities,
    ElicitationFormSessionMode,
    ElicitationMode,
    EnvVariable,
    FileSystemCapabilities,
    KillTerminalResponse,
    PermissionOption,
    ReadTextFileResponse,
    ReleaseTerminalResponse,
    RequestPermissionResponse,
    TerminalExitStatus,
    TerminalOutputResponse,
    ToolCallUpdate,
    WaitForTerminalExitResponse,
    WriteTextFileResponse,
)

from antigravity_proxy.acp.client import AcpClient, AcpClientContext
from antigravity_proxy.acp.process import _open_child
from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.environment import is_proxy_variable
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease
from antigravity_proxy.security.workspace_policy import MAX_PATH_BYTES, WorkspacePolicy
from antigravity_proxy.services.resources import ResourceError

MAX_TEXT_BYTES = 4 * 1024 * 1024
MAX_TERMINALS = 16
MAX_TERMINAL_RETAINED_BYTES = 1024 * 1024
MAX_TERMINAL_RESPONSE_BYTES = 64 * 1024
TERMINAL_LIFETIME_SECONDS = 300
MAX_ELICITATION_BYTES = 16 * 1024
MAX_ARGUMENTS = 256
MAX_ARGUMENT_BYTES = 32 * 1024
MAX_ARGV_BYTES = 1024 * 1024
MAX_ENV_VARIABLES = 128
MAX_ENV_BYTES = 64 * 1024
MAX_ENV_SCAN_BYTES = 2 * MAX_ENV_BYTES
MAX_ENV_DECODE_LAYERS = 4
_PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
MAX_PERMISSION_LOCATIONS = 128
MAX_PERMISSION_OPTIONS = 16
MAX_IDENTIFIER_BYTES = 1024


def _workspace_denied() -> RequestError:
    return RequestError.invalid_params({"reason": "workspace_denied"})


def _fits(value: str, maximum: int) -> bool:
    if len(value) > maximum or "\0" in value:
        return False
    try:
        return len(value.encode()) <= maximum
    except UnicodeError:
        return False


def _read_text(
    policy: WorkspacePolicy, path: str, line: int | None, limit: int | None
) -> ReadTextFileResponse:
    with policy.open_file(path) as fd, open(fd, "rb", closefd=False) as stream:
        data = stream.read(MAX_TEXT_BYTES + 1)
    if len(data) > MAX_TEXT_BYTES or b"\0" in data:
        raise RequestError.invalid_params()
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise RequestError.invalid_params() from None
    if line is not None or limit is not None:
        with io.StringIO(text, newline="") as lines:
            for _ in range((line or 1) - 1):
                if not lines.readline():
                    break
            start = lines.tell()
            if limit is None:
                text = text[start:]
            else:
                for _ in range(limit):
                    if not lines.readline():
                        break
                text = text[start : lines.tell()]
    return ReadTextFileResponse(content=text)


def _write_text(policy: WorkspacePolicy, path: str, content: str) -> None:
    data = content.encode("utf-8")
    with (
        policy.open_file(path, write=True) as fd,
        open(fd, "wb", closefd=False) as stream,
    ):
        stream.write(data)
        stream.truncate()


def _terminal_arguments(command: str, args: list[str] | None) -> tuple[str, ...]:
    if not command or (args is not None and len(args) >= MAX_ARGUMENTS):
        raise RequestError.invalid_params()
    argv = (command, *(args or []))
    total = 0
    for value in argv:
        if not _fits(value, MAX_ARGUMENT_BYTES):
            raise RequestError.invalid_params()
        total += len(value.encode()) + 1
        if total > MAX_ARGV_BYTES:
            raise RequestError.invalid_params()
    return argv


def _private_terminal_values(lease: AgyExecutionLease | None) -> tuple[str, ...]:
    if lease is None or lease.http_proxy_url is None:
        return ()
    auth = urlsplit(lease.http_proxy_url)
    pieces = (
        lease.http_proxy_url,
        lease.environment.get("ALL_PROXY"),
        auth.username,
        auth.password,
    )
    # Each component in the trusted URL is quoted exactly once. A literal "%2F"
    # in the stored password is distinct from a slash in an ordinary override.
    return tuple(unquote(piece).casefold() for piece in pieces if piece)


def _check_terminal_value(value: str, needles: tuple[str, ...], remaining: int) -> int:
    for depth in range(MAX_ENV_DECODE_LAYERS + 1):
        remaining -= len(value.encode())
        if remaining < 0:
            break
        folded = value.casefold()
        if any(needle in folded for needle in needles):
            break
        if not _PERCENT_ESCAPE.search(value):
            return remaining
        if depth < MAX_ENV_DECODE_LAYERS:
            value = unquote(value)
    raise RequestError.invalid_params()


def _terminal_environment(
    variables: list[EnvVariable] | None, lease: AgyExecutionLease | None = None
) -> dict[str, str]:
    if lease is not None and lease.revoked:
        raise RequestError.invalid_params()
    if variables is not None and len(variables) > MAX_ENV_VARIABLES:
        raise RequestError.invalid_params()
    # Keep system command discovery without inheriting proxy secrets or CLI state.
    environment = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "PATHEXT")
        if key in os.environ
    }
    seen: set[str] = set()
    total = 0
    needles = _private_terminal_values(lease)
    remaining = MAX_ENV_SCAN_BYTES
    for variable in variables or []:
        name, value = variable.name, variable.value
        if (
            not name
            or is_proxy_variable(name)
            or "=" in name
            or not _fits(name, 256)
            or not _fits(value, MAX_ARGUMENT_BYTES)
        ):
            raise RequestError.invalid_params()
        key = name.upper() if sys.platform == "win32" else name
        total += len(key.encode()) + len(value.encode()) + 2
        if key in seen or total > MAX_ENV_BYTES:
            raise RequestError.invalid_params()
        if needles:
            remaining = _check_terminal_value(value, needles, remaining)
        seen.add(key)
        environment[key] = value
    return environment


class _TerminalOutput:
    def __init__(self, limit: int):
        self._buffer = bytearray(limit)
        self._end = 0
        self._length = 0
        self._discarded = False

    async def capture(self, stream: asyncio.StreamReader) -> None:
        while chunk := await stream.read(8192):
            self._append(chunk)

    def _append(self, chunk: bytes) -> None:
        limit = len(self._buffer)
        self._discarded |= self._length + len(chunk) > limit
        if limit == 0:
            return
        chunk = chunk[-limit:]
        head = min(len(chunk), limit - self._end)
        self._buffer[self._end : self._end + head] = chunk[:head]
        self._buffer[: len(chunk) - head] = chunk[head:]
        self._end = (self._end + len(chunk)) % limit
        self._length = min(limit, self._length + len(chunk))

    def snapshot(self, finished: bool) -> tuple[str, bool]:
        limit = min(len(self._buffer), MAX_TERMINAL_RESPONSE_BYTES)
        count = min(self._length, limit)
        if count == 0:
            return "", self._discarded
        start = (self._end - count) % len(self._buffer)
        raw = self._buffer[start : start + count]
        if len(raw) < count:
            raw += self._buffer[: count - len(raw)]
        truncated = self._discarded or count < self._length
        if truncated:
            # A ring/snapshot boundary can cut the leading UTF-8 character.
            first = 0
            while first < len(raw) and raw[first] & 0xC0 == 0x80:
                first += 1
            raw = raw[first:]
        decode = codecs.getincrementaldecoder("utf-8")("replace")
        text = decode.decode(raw, final=finished)
        encoded = text.encode("utf-8")
        if len(encoded) > limit:
            # Replacement characters for invalid bytes can increase the byte count.
            return encoded[-limit:].decode("utf-8", "ignore"), True
        return text, truncated


@dataclass(eq=False, repr=False)
class _Terminal:
    owner: str
    output: _TerminalOutput
    ready: asyncio.Future[bool]
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    status: WaitForTerminalExitResponse | None = None
    task: asyncio.Task[None] = field(init=False)


def _terminal_status(code: int) -> WaitForTerminalExitResponse:
    if code >= 0:
        return WaitForTerminalExitResponse(exit_code=code)
    try:
        name = signal.Signals(-code).name
    except ValueError:
        name = str(-code)
    return WaitForTerminalExitResponse(signal=name)


async def _run_terminal(
    terminal: _Terminal,
    argv: tuple[str, ...],
    cwd: Callable[[], AbstractContextManager[Path | int]],
    env: dict[str, str],
) -> None:
    try:
        if terminal.stop.is_set():
            return
        async with _open_child(
            argv, cwd=cwd, env=env, stderr=subprocess.STDOUT
        ) as child:
            child.writer.close()
            reader = asyncio.create_task(terminal.output.capture(child.reader))
            terminal.ready.set_result(True)
            try:
                with suppress(TimeoutError):
                    async with asyncio.timeout(TERMINAL_LIFETIME_SECONDS):
                        while child.exit_code() is None and not terminal.stop.is_set():
                            if reader.done():
                                reader.result()
                            with suppress(TimeoutError):
                                await asyncio.wait_for(terminal.stop.wait(), 0.02)
                if child.exit_code() is not None:
                    # A descendant may retain the pipe after the leader exits.
                    with suppress(TimeoutError):
                        await asyncio.wait_for(asyncio.shield(reader), 0.1)
            finally:
                reader.cancel()
                await asyncio.gather(reader, return_exceptions=True)
        if (code := child.exit_code()) is not None:
            terminal.status = _terminal_status(code)
    except Exception:
        # The owner sees a fixed callback error without command or output data.
        pass
    finally:
        if not terminal.ready.done():
            terminal.ready.set_result(False)


class WorkspaceAcpClient(AcpClient):
    capabilities = ClientCapabilities(
        fs=FileSystemCapabilities(read_text_file=True, write_text_file=True),
        terminal=True,
        elicitation=ElicitationCapabilities(form=ElicitationFormCapabilities()),
    )

    def __init__(self, context: AcpClientContext) -> None:
        super().__init__(context)
        self._files = asyncio.Lock()
        self._terminals: dict[str, _Terminal] = {}
        self._closing: asyncio.Task[None] | None = None

    def _policy(self, session_id: str) -> WorkspacePolicy:
        if self._closing is None and _fits(session_id, MAX_IDENTIFIER_BYTES):
            if (workspace := self.context.workspace_for(session_id)) is not None:
                return WorkspacePolicy(workspace)
        raise _workspace_denied()

    async def read_text_file(
        self,
        session_id: str,
        path: str,
        line: int | None = None,
        limit: int | None = None,
        **kwargs: Any,
    ) -> ReadTextFileResponse:
        if (line is not None and not 1 <= line <= MAX_TEXT_BYTES + 1) or (
            limit is not None and not 0 <= limit <= MAX_TEXT_BYTES
        ):
            raise RequestError.invalid_params()
        async with self._files:
            policy = self._policy(session_id)
            try:
                return await wait_for_cleanup(
                    asyncio.create_task(
                        asyncio.to_thread(_read_text, policy, path, line, limit)
                    )
                )
            except ResourceError:
                raise _workspace_denied() from None

    async def write_text_file(
        self, session_id: str, path: str, content: str, **kwargs: Any
    ) -> WriteTextFileResponse | None:
        if not _fits(content, MAX_TEXT_BYTES):
            raise RequestError.invalid_params()
        async with self._files:
            policy = self._policy(session_id)
            try:
                await wait_for_cleanup(
                    asyncio.create_task(
                        asyncio.to_thread(_write_text, policy, path, content)
                    )
                )
            except ResourceError:
                raise _workspace_denied() from None
        return WriteTextFileResponse()

    async def request_permission(
        self,
        session_id: str,
        tool_call: ToolCallUpdate,
        options: list[PermissionOption],
        **kwargs: Any,
    ) -> RequestPermissionResponse:
        denied = RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
        if not 1 <= len(options) <= MAX_PERMISSION_OPTIONS:
            return denied
        if any(
            not opt.option_id or not _fits(opt.option_id, MAX_IDENTIFIER_BYTES)
            for opt in options
        ):
            return denied
        ids = {opt.option_id for opt in options}
        allowed = [opt for opt in options if opt.kind == "allow_once"]
        if len(ids) != len(options) or len(allowed) != 1:
            return denied
        operation = {"read": "read", "search": "search", "edit": "write"}.get(
            tool_call.kind or ""
        )
        locations = tool_call.locations or []
        if len(locations) > MAX_PERMISSION_LOCATIONS:
            return denied
        try:
            policy = self._policy(session_id)
            if tool_call.kind == "execute":
                await asyncio.to_thread(policy.directory, None)
                for item in locations:
                    await asyncio.to_thread(policy.resolve, item.path)
            elif operation is not None and locations:
                for item in locations:
                    if not await asyncio.to_thread(policy.allows, item.path, operation):
                        return denied
            else:
                return denied
        except (RequestError, ResourceError):
            return denied
        return RequestPermissionResponse(
            outcome=AllowedOutcome(outcome="selected", option_id=allowed[0].option_id)
        )

    async def create_elicitation(
        self, message: str, mode: ElicitationMode, **kwargs: Any
    ) -> CreateElicitationResponse:
        if (
            isinstance(mode, ElicitationFormSessionMode)
            and self._closing is None
            and message
            and _fits(message, MAX_ELICITATION_BYTES)
            and _fits(mode.session_id, MAX_IDENTIFIER_BYTES)
        ):
            self.context.elicitation(mode.session_id, message)
        return CancelElicitationResponse(action="cancel")

    async def create_terminal(
        self,
        session_id: str,
        command: str,
        args: list[str] | None = None,
        env: list[EnvVariable] | None = None,
        cwd: str | None = None,
        output_byte_limit: int | None = None,
        **kwargs: Any,
    ) -> CreateTerminalResponse:
        self._policy(session_id)
        if len(self._terminals) >= MAX_TERMINALS:
            raise RequestError.invalid_params({"reason": "terminal_limit"})
        if (cwd is not None and not _fits(cwd, MAX_PATH_BYTES)) or (
            output_byte_limit is not None and output_byte_limit < 0
        ):
            raise RequestError.invalid_params()
        argv = _terminal_arguments(command, args)
        environment = _terminal_environment(env, self.context.lease)
        limit = MAX_TERMINAL_RETAINED_BYTES
        if output_byte_limit is not None:
            limit = min(output_byte_limit, limit)
        terminal_id = uuid4().hex
        terminal = _Terminal(
            session_id,
            _TerminalOutput(limit),
            asyncio.get_running_loop().create_future(),
        )
        self._terminals[terminal_id] = terminal
        terminal.task = asyncio.create_task(
            _run_terminal(
                terminal,
                argv,
                lambda: self._policy(session_id).launch_directory(cwd),
                environment,
            )
        )
        try:
            if not await asyncio.shield(terminal.ready):
                raise RequestError.invalid_params({"reason": "terminal_start_failed"})
        except BaseException:
            await self._release(terminal_id, terminal)
            raise
        return CreateTerminalResponse(terminal_id=terminal_id)

    def _terminal(self, session_id: str, terminal_id: str) -> _Terminal:
        if self._closing is None and _fits(terminal_id, MAX_IDENTIFIER_BYTES):
            terminal = self._terminals.get(terminal_id)
            if terminal is not None and terminal.owner == session_id:
                return terminal
        raise RequestError.resource_not_found()

    async def terminal_output(
        self, session_id: str, terminal_id: str, **kwargs: Any
    ) -> TerminalOutputResponse:
        terminal = self._terminal(session_id, terminal_id)
        status = terminal.status
        if status is None and terminal.task.done():
            raise RequestError.internal_error()
        text, truncated = terminal.output.snapshot(status is not None)
        return TerminalOutputResponse(
            output=text,
            truncated=truncated,
            exit_status=(
                TerminalExitStatus(exit_code=status.exit_code, signal=status.signal)
                if status is not None
                else None
            ),
        )

    async def wait_for_terminal_exit(
        self, session_id: str, terminal_id: str, **kwargs: Any
    ) -> WaitForTerminalExitResponse:
        terminal = self._terminal(session_id, terminal_id)
        await asyncio.shield(terminal.task)
        if terminal.status is None:
            raise RequestError.internal_error()
        return terminal.status

    async def kill_terminal(
        self, session_id: str, terminal_id: str, **kwargs: Any
    ) -> KillTerminalResponse | None:
        terminal = self._terminal(session_id, terminal_id)
        terminal.stop.set()
        await wait_for_cleanup(terminal.task)
        if terminal.status is None:
            raise RequestError.internal_error()
        return KillTerminalResponse()

    async def _release(self, terminal_id: str, terminal: _Terminal) -> None:
        terminal.stop.set()
        try:
            await wait_for_cleanup(terminal.task)
            if terminal.ready.result() and terminal.status is None:
                raise RequestError.internal_error()
        finally:
            self._terminals.pop(terminal_id, None)

    async def release_terminal(
        self, session_id: str, terminal_id: str, **kwargs: Any
    ) -> ReleaseTerminalResponse | None:
        await self._release(terminal_id, self._terminal(session_id, terminal_id))
        return ReleaseTerminalResponse()

    async def release_session(self, session_id: str) -> None:
        releases = [
            asyncio.create_task(self._release(key, terminal))
            for key, terminal in self._terminals.items()
            if terminal.owner == session_id
        ]
        try:
            await asyncio.gather(*releases)
        except BaseException:
            # Keep the first failure and the session reservation while sibling
            # releases finish their native process cleanup.
            await wait_for_cleanup(asyncio.gather(*releases, return_exceptions=True))
            raise

    async def _shutdown(self) -> None:
        results = await asyncio.gather(
            *(
                self._release(key, terminal)
                for key, terminal in self._terminals.items()
            ),
            return_exceptions=True,
        )
        if any(isinstance(result, BaseException) for result in results):
            raise RequestError.internal_error()

    async def close(self) -> None:
        if self._closing is None:
            self._closing = asyncio.create_task(self._shutdown())
        await wait_for_cleanup(self._closing)
