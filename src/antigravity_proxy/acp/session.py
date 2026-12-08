"""A single ACP session and its serialized, cancellable prompt stream."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import (
    AbstractAsyncContextManager,
    AsyncExitStack,
    asynccontextmanager,
    suppress,
)

from acp import RequestError
from acp.client import ClientSideConnection
from acp.schema import (
    AgentMessageChunk,
    AudioContentBlock,
    EmbeddedResourceContentBlock,
    ImageContentBlock,
    PromptResponse,
    ResourceContentBlock,
    SessionNotification,
    TextContentBlock,
    ToolCallProgress,
    ToolCallStart,
    UsageUpdate,
)
from pydantic import ValidationError

from antigravity_proxy.acp.client import PromptNotAdmitted, PromptSenderTimeout
from antigravity_proxy.acp.events import (
    RuntimeEvent,
    TaskCancelled,
    TaskCompleted,
    TaskError,
    TaskStarted,
    TerminalEvent,
    TextDelta,
    ToolProgress,
    ToolResult,
    ToolStarted,
    UsageEvent,
    WaitingForInput,
    final_usage,
)
from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.services.workspaces import ResolvedWorkspace

CANCEL_TIMEOUT = 1.0
TERMINAL_KINDS = {"waiting", "error", "cancelled", "completed"}
TOOL_RESULTS = {"completed", "failed"}
type PromptAdmission = Callable[
    [], AbstractAsyncContextManager[Callable[[], TerminalEvent | None]]
]
type ContentBlock = (
    TextContentBlock
    | ImageContentBlock
    | AudioContentBlock
    | ResourceContentBlock
    | EmbeddedResourceContentBlock
)


class AcpRuntimeError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _Turn:
    def __init__(self, before_send: PromptAdmission | None):
        self.before_send = before_send
        self.events: asyncio.Queue[RuntimeEvent] = asyncio.Queue()
        self.interrupt = asyncio.Event()
        self.terminal = False
        self.cancel_requested = False
        self.dispatched = False
        self.response_seen = False
        self.question: str | None = None
        self.tool_status: dict[str, str] = {}
        self.runner: asyncio.Task[None]

    def finish(self, event: TerminalEvent) -> None:
        if not self.terminal:
            self.terminal = True
            self.events.put_nowait(event)


class AcpSession:
    def __init__(
        self,
        session_id: str,
        workspace: ResolvedWorkspace,
        agent: ClientSideConnection,
        *,
        supports_close: bool = False,
        on_retire: Callable[[bool], Awaitable[None]] | None = None,
    ):
        self.id = session_id
        self.workspace = workspace
        self._agent = agent
        self._supports_close = supports_close
        self._on_retire = on_retire
        self._retiring: asyncio.Task[None] | None = None
        self._turn: _Turn | None = None
        self._failure: str | None = None

    @property
    def usable(self) -> bool:
        return self._failure is None and self._retiring is None

    @property
    def accepting_callbacks(self) -> bool:
        turn = self._turn
        return (
            self.usable
            and turn is not None
            and turn.dispatched
            and not turn.terminal
            and not turn.cancel_requested
            and not turn.response_seen
            and turn.question is None
        )

    async def prompt(
        self,
        content: str | Sequence[ContentBlock],
        *,
        before_send: PromptAdmission | None = None,
    ) -> AsyncIterator[RuntimeEvent]:
        if not self.usable:
            raise AcpRuntimeError(self._failure or "session_retired")
        if self._turn is not None:
            raise AcpRuntimeError("session_busy")
        blocks: list[ContentBlock] = (
            [TextContentBlock(type="text", text=content)]
            if isinstance(content, str)
            else list(content)
        )
        turn = self._turn = _Turn(before_send)
        turn.events.put_nowait(TaskStarted(self.id))
        turn.runner = asyncio.create_task(self._run(turn, blocks))
        try:
            while True:
                event = await turn.events.get()
                yield event
                if event.kind in TERMINAL_KINDS:
                    break
        finally:
            if not turn.runner.done():
                self._request_cancel(turn)
                await wait_for_cleanup(turn.runner)

    async def cancel(self) -> None:
        if (turn := self._turn) is not None:
            self._request_cancel(turn)
            await wait_for_cleanup(turn.runner)

    async def retire(self) -> None:
        """End this owner's session after its final turn."""
        if self._retiring is None:
            self._retiring = asyncio.create_task(self._retire())
        await wait_for_cleanup(self._retiring)

    async def _retire(self) -> None:
        await self.cancel()
        self._failure = self._failure or "session_retired"
        if self._on_retire is not None:
            cleanup, self._on_retire = self._on_retire, None
            await cleanup(self._supports_close)

    @staticmethod
    def _request_cancel(turn: _Turn) -> None:
        if not turn.terminal and turn.question is None:
            turn.cancel_requested = True
            turn.interrupt.set()

    def elicitation(self, question: str) -> bool:
        turn = self._turn
        if turn is None or not self.accepting_callbacks or not question.strip():
            return False
        turn.question = question
        turn.interrupt.set()
        return True

    def disconnect(self, code: str) -> None:
        self._failure = code
        if (turn := self._turn) is not None:
            turn.finish(TaskError(code))
            turn.interrupt.set()

    def invalid_update(self) -> None:
        self.disconnect("invalid_update")

    def prompt_response(self) -> None:
        if (turn := self._turn) is not None:
            turn.response_seen = True

    def update(self, notification: SessionNotification) -> None:
        update = notification.update
        turn = self._turn
        if isinstance(update, (AgentMessageChunk, ToolCallStart, ToolCallProgress)):
            if turn is None or not turn.dispatched or turn.response_seen:
                self.invalid_update()
                return
        if turn is None or turn.terminal or turn.question is not None:
            return
        if isinstance(update, AgentMessageChunk) and isinstance(
            update.content, TextContentBlock
        ):
            turn.events.put_nowait(TextDelta(update.content.text))
        elif isinstance(update, ToolCallStart):
            if not update.tool_call_id or update.tool_call_id in turn.tool_status:
                self.invalid_update()
                return
            turn.tool_status[update.tool_call_id] = update.status or "pending"
            turn.events.put_nowait(ToolStarted(update))
            if update.status in TOOL_RESULTS:
                turn.events.put_nowait(ToolResult(update))
        elif isinstance(update, ToolCallProgress):
            previous = turn.tool_status.get(update.tool_call_id)
            if (
                previous is None
                or previous in TOOL_RESULTS
                or (previous == "in_progress" and update.status == "pending")
            ):
                self.invalid_update()
                return
            turn.tool_status[update.tool_call_id] = update.status or previous
            event = (
                ToolResult(update)
                if update.status in TOOL_RESULTS
                else ToolProgress(update)
            )
            turn.events.put_nowait(event)
        elif (
            isinstance(update, UsageUpdate)
            and turn.dispatched
            and not turn.response_seen
        ):
            turn.events.put_nowait(
                UsageEvent(
                    used=update.used,
                    size=update.size,
                    cost_amount=update.cost.amount if update.cost else None,
                    cost_currency=update.cost.currency if update.cost else None,
                )
            )

    async def _run(self, turn: _Turn, blocks: list[ContentBlock]) -> None:
        request = asyncio.create_task(self._send_prompt(turn, blocks))
        interrupted = asyncio.create_task(turn.interrupt.wait())
        retire = False
        try:
            await asyncio.wait(
                (request, interrupted), return_when=asyncio.FIRST_COMPLETED
            )
            if not request.done():
                if self._failure not in (None, "invalid_update"):
                    return
                async with asyncio.timeout(CANCEL_TIMEOUT):
                    if not turn.dispatched and turn.cancel_requested:
                        request.cancel()
                        await asyncio.gather(request, return_exceptions=True)
                        turn.finish(TaskCancelled())
                        return
                    if turn.dispatched and turn.question is None:
                        await self._agent.cancel(session_id=self.id)
                    await asyncio.shield(request)
            if (response := request.result()) is None:
                turn.finish(TaskCancelled())
            else:
                self._complete(turn, response)
        except TimeoutError:
            # An unacknowledged turn may still be running upstream.
            self._failure = self._failure or "session_unavailable"
            retire = True
            if turn.question is not None:
                turn.finish(WaitingForInput(turn.question))
            elif turn.cancel_requested:
                turn.finish(TaskCancelled())
            else:
                turn.finish(TaskError(self._failure))
        except (ConnectionError, OSError):
            self.disconnect("service_lost")
        except Exception:
            if turn.question is not None:
                turn.finish(WaitingForInput(turn.question))
            else:
                turn.finish(TaskError("prompt_failed"))
        finally:
            interrupted.cancel()
            if not request.done():
                request.cancel()
            with suppress(asyncio.CancelledError):
                await asyncio.gather(request, interrupted, return_exceptions=True)
            try:
                if retire and self._supports_close:
                    with suppress(RequestError, ValidationError, OSError):
                        async with asyncio.timeout(CANCEL_TIMEOUT):
                            await self._agent.close_session(session_id=self.id)
                            self._supports_close = False
            finally:
                self._turn = None

    async def _send_prompt(
        self, turn: _Turn, blocks: list[ContentBlock]
    ) -> PromptResponse | None:
        if turn.cancel_requested or turn.terminal:
            return None
        try:
            return await self._agent.prompt(session_id=self.id, prompt=blocks)
        except PromptSenderTimeout:
            turn.finish(TaskError("prompt_failed"))
            return None
        except PromptNotAdmitted:
            return None

    @asynccontextmanager
    async def hold_prompt(self) -> AsyncIterator[Callable[[], bool]]:
        turn = self._turn
        if turn is None:
            raise PromptNotAdmitted()
        async with AsyncExitStack() as authority:
            decide = None
            if turn.before_send is not None:
                try:
                    decide = await authority.enter_async_context(turn.before_send())
                except ProxyError as exc:
                    turn.finish(TaskError(exc.code))
                    raise PromptNotAdmitted() from None
            yield lambda: self._admit_prompt(turn, decide)

    def _admit_prompt(
        self, turn: _Turn, decide: Callable[[], TerminalEvent | None] | None
    ) -> bool:
        if (
            self._turn is not turn
            or turn.terminal
            or turn.cancel_requested
            or turn.dispatched
            or not self.usable
        ):
            return False
        if decide is not None and (denial := decide()) is not None:
            turn.finish(denial)
            return False
        turn.dispatched = True
        return True

    @staticmethod
    def _complete(turn: _Turn, response: PromptResponse) -> None:
        if turn.terminal:
            return
        if (usage := final_usage(response)) is not None:
            turn.events.put_nowait(usage)
        if turn.question is not None:
            turn.finish(WaitingForInput(turn.question))
        elif response.stop_reason == "cancelled":
            turn.finish(TaskCancelled())
        else:
            turn.finish(TaskCompleted(response.stop_reason))
