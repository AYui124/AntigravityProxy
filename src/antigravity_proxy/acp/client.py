"""SDK transport hooks and the default ACP callback client."""

import asyncio
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, AsyncExitStack, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, cast

from acp import AGENT_METHODS, CLIENT_METHODS, Client, RequestError
from acp._transport import NdjsonTransport
from acp.meta import PROTOCOL_METHODS
from acp.schema import (
    ClientCapabilities,
    DeniedOutcome,
    ElicitationMode,
    PermissionOption,
    RequestPermissionResponse,
    SessionNotification,
    ToolCallUpdate,
)
from acp.task import MessageSender

from antigravity_proxy.managed_proxy.manager import AgyExecutionLease
from antigravity_proxy.services.workspaces import ResolvedWorkspace

_TYPED_CLIENT_METHODS = frozenset(CLIENT_METHODS.values())
# A 4 MiB UTF-8 file may use six JSON bytes per ASCII control character.
MAX_WIRE_FRAME_BYTES = 24 * 1024 * 1024 + 64 * 1024
# An unsent prompt must release its SQLite writer before the default 5-second
# SQLite busy timeout can deny concurrent admission.
PROMPT_SENDER_WAIT_SECONDS = 1.0


def parse_session_update(message: dict[str, Any]) -> SessionNotification:
    if (
        message.get("jsonrpc") != "2.0"
        or message.get("method") != CLIENT_METHODS["session_update"]
        or any(key in message for key in ("id", "result", "error"))
    ):
        raise ValueError("Invalid ACP session update envelope")
    return SessionNotification.model_validate(message.get("params"), strict=True)


@dataclass(frozen=True)
class AcpClientContext:
    workspace_for: Callable[[str], ResolvedWorkspace | None]
    elicitation: Callable[[str, str], bool]
    lease: AgyExecutionLease | None = field(default=None, repr=False, compare=False)


class AcpClient(Client):
    """Base for a callback client. The default grants no filesystem or tool access."""

    capabilities = ClientCapabilities()

    def __init__(self, context: AcpClientContext) -> None:
        self.context = context

    async def close(self) -> None:
        """Release any resources owned by this callback client."""

    async def release_session(self, session_id: str) -> None:
        """Release callback resources owned by a retiring session."""

    async def request_permission(
        self,
        session_id: str,
        tool_call: ToolCallUpdate,
        options: list[PermissionOption],
        **kwargs: Any,
    ) -> RequestPermissionResponse:
        return RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))

    # ACP discovers these methods through its Client protocol.
    async def read_text_file(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["fs_read_text_file"])

    async def write_text_file(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["fs_write_text_file"])

    async def create_terminal(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["terminal_create"])

    async def terminal_output(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["terminal_output"])

    async def wait_for_terminal_exit(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["terminal_wait_for_exit"])

    async def kill_terminal(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["terminal_kill"])

    async def release_terminal(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["terminal_release"])

    async def create_elicitation(
        self, message: str, mode: ElicitationMode, **kwargs: Any
    ) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["elicitation_create"])

    async def mcp_message(self, *args: Any, **kwargs: Any) -> Any:
        raise RequestError.method_not_found(CLIENT_METHODS["mcp_message"])

    async def ext_method(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        raise RequestError.method_not_found(f"_{method}")


class PromptNotAdmitted(Exception):
    """The transport definitively discarded an unsent prompt."""


class PromptSenderTimeout(PromptNotAdmitted):
    """A preceding frame held the sender lock past the prompt's deadline."""


@dataclass
class _PromptFrame:
    admit: Callable[[], bool]
    authority: AsyncExitStack
    sender_wait: asyncio.Timeout
    written: bool = False


class _AdmittingWriter:
    """The SDK calls write synchronously under its own MessageSender lock."""

    def __init__(self, writer: asyncio.StreamWriter):
        self.writer = writer
        self.frame: ContextVar[_PromptFrame | None] = ContextVar(
            "prompt_frame", default=None
        )

    def write(self, data: bytes) -> None:
        frame = self.frame.get()
        if frame is not None:
            # The SDK has acquired its lock. This write and its final stop check
            # are synchronous, and the drain must not inherit the lock deadline.
            frame.sender_wait.reschedule(None)
            if not frame.admit():
                return
        self.writer.write(data)
        if frame is not None:
            frame.written = True

    async def drain(self) -> None:
        frame = self.frame.get()
        if frame is not None:
            # The SDK has written or discarded the complete frame synchronously.
            # Release durable authority before waiting on stream backpressure.
            await frame.authority.aclose()
        if frame is None or frame.written:
            await self.writer.drain()


class SessionUpdateTransport(NdjsonTransport):
    """Keep SDK decoding and schemas while routing notifications in wire order."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        on_update: Callable[[SessionNotification], None],
        on_invalid_update: Callable[[str], None],
        on_prompt_response: Callable[[str], None],
        hold_prompt: Callable[
            [str], AbstractAsyncContextManager[Callable[[], bool]]
        ] = lambda _: nullcontext(lambda: True),
    ):
        self._writer = _AdmittingWriter(writer)
        self._hold_prompt = hold_prompt
        # MessageSender consumes the write/drain interface of StreamWriter.
        super().__init__(
            reader, MessageSender(cast(asyncio.StreamWriter, self._writer))
        )
        self.on_update = on_update
        self.on_invalid_update = on_invalid_update
        self.on_prompt_response = on_prompt_response
        self.disconnected = asyncio.Event()
        self._prompt_requests: dict[int, str] = {}

    async def _read_line(self) -> bytes:
        # The SDK joins arbitrarily many stream chunks into a single frame.
        # Bound this before handing the assembled frame to its JSON decoder.
        chunks: list[bytes] = []
        length = 0
        try:
            while True:
                try:
                    tail = await self._wait_for_reader(self._reader.readuntil(b"\n"))
                except asyncio.LimitOverrunError as exc:
                    if length + exc.consumed > MAX_WIRE_FRAME_BYTES:
                        raise ConnectionError("ACP frame limit exceeded") from None
                    chunk = await self._wait_for_reader(
                        self._reader.readexactly(exc.consumed)
                    )
                    chunks.append(chunk)
                    length += len(chunk)
                else:
                    break
        except asyncio.IncompleteReadError as exc:
            tail = exc.partial
        if length + len(tail) > MAX_WIRE_FRAME_BYTES:
            raise ConnectionError("ACP frame limit exceeded")
        chunks.append(tail)
        return b"".join(chunks)

    async def send(self, message: dict[str, Any]) -> None:
        error = message.get("error")
        if isinstance(error, dict) and error.get("code") == -32602:
            data = error.get("data")
            if isinstance(data, dict) and "errors" in data:
                # SDK validation details include the input that failed validation.
                message["error"] = RequestError.invalid_params().to_error_obj()
        method = message.get("method")
        if method == AGENT_METHODS["session_prompt"]:
            await self._send_prompt(message)
            return
        elif method == PROTOCOL_METHODS["cancel_request"]:
            self._prompt_requests.pop(message["params"]["requestId"], None)
        await super().send(message)

    async def _send_prompt(self, message: dict[str, Any]) -> None:
        session_id = message["params"]["sessionId"]
        frame = None
        try:
            async with AsyncExitStack() as authority:
                admit = await authority.enter_async_context(
                    self._hold_prompt(session_id)
                )
                sender_wait = asyncio.timeout(PROMPT_SENDER_WAIT_SECONDS)
                frame = _PromptFrame(admit, authority, sender_wait)
                self._prompt_requests[message["id"]] = session_id
                token = self._writer.frame.set(frame)
                try:
                    async with sender_wait:
                        await super().send(message)
                except TimeoutError:
                    if sender_wait.expired() and not frame.written:
                        # The SDK drops this request without a wire cancel.
                        raise PromptSenderTimeout() from None
                    raise
                finally:
                    self._writer.frame.reset(token)
        except asyncio.CancelledError:
            if frame is not None and frame.written:
                raise
        finally:
            if frame is None or not frame.written:
                self._prompt_requests.pop(message["id"], None)
        if frame is None or not frame.written:
            # Raise outside the SDK sender so the connection stays usable.
            # Its request registry drops this ID without a wire cancel.
            raise PromptNotAdmitted()

    async def receive(self) -> dict[str, Any] | None:
        # The SDK logs and drops malformed session notifications before calling
        # the Client. Validate here so we can terminate just the owning turn.
        try:
            while (message := await super().receive()) is not None:
                method = message.get("method")
                request_id = message.get("id")
                params = message.get("params")
                if method == CLIENT_METHODS["session_update"]:
                    try:
                        update = parse_session_update(message)
                    except ValueError:
                        self._invalid_update(params)
                    else:
                        self.on_update(update)
                    continue
                if message.get("jsonrpc") != "2.0" or (
                    "method" in message and (not isinstance(method, str) or not method)
                ):
                    self._invalid_update(params)
                    continue
                if "method" not in message and type(request_id) is int:
                    if (
                        session_id := self._prompt_requests.pop(request_id, None)
                    ) is not None:
                        self.on_prompt_response(session_id)
                if isinstance(method, str) and method in _TYPED_CLIENT_METHODS:
                    if isinstance(params, dict) and isinstance(
                        metadata := params.get("_meta"), dict
                    ):
                        # The SDK expands _meta into callback keyword arguments.
                        # Keep it nested so it cannot replace typed parameters.
                        params["_meta"] = {"field_meta": metadata}
                return message
        except Exception:
            self.disconnected.set()
            raise
        self.disconnected.set()
        return None

    def _invalid_update(self, params: Any) -> None:
        if isinstance(params, dict) and isinstance(
            session_id := params.get("sessionId"), str
        ):
            self.on_invalid_update(session_id)
