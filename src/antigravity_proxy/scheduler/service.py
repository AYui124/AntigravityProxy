"""Single-account scheduling. ACP owns the lifetime of each underlying turn."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Sequence
from contextlib import (
    AbstractAsyncContextManager,
    asynccontextmanager,
    nullcontext,
    suppress,
)
from dataclasses import asdict
from functools import partial
from typing import Protocol, get_args
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

from antigravity_proxy.acp.events import (
    RuntimeEvent,
    TaskCancelled,
    TaskCompleted,
    TaskError,
    TerminalEvent,
    UsageEvent,
    WaitingForInput,
)
from antigravity_proxy.acp.session import AcpRuntimeError, ContentBlock, PromptAdmission
from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.managed_proxy.types import ProxyError, ProxyErrorCode
from antigravity_proxy.scheduler.fair_queue import FairQueue
from antigravity_proxy.scheduler.models import (
    SchedulerError,
    SchedulerSnapshot,
    TaskSpec,
)
from antigravity_proxy.scheduler.repository import TaskRepository, Usage
from antigravity_proxy.services.workspaces import ResolvedWorkspace

DATABASE_FAILURES = (SQLAlchemyError, sqlite3.DatabaseError)


class Session(Protocol):
    def prompt(
        self,
        content: str | Sequence[ContentBlock],
        *,
        before_send: PromptAdmission | None = None,
    ) -> AsyncIterator[RuntimeEvent]: ...
    async def cancel(self) -> None: ...
    async def retire(self) -> None: ...


class SessionManager(Protocol):
    async def create_session(
        self,
        cwd: ResolvedWorkspace,
        model: str | None = None,
        effort: str | None = None,
    ) -> Session: ...


class Clock(Protocol):
    def time(self) -> float: ...
    async def sleep_until(self, deadline: float) -> None: ...


class _LoopClock:
    def time(self) -> float:
        return asyncio.get_running_loop().time()

    async def sleep_until(self, deadline: float) -> None:
        await asyncio.sleep(deadline - self.time())


class TaskHandle:
    def __init__(
        self, scheduler: Scheduler, spec: TaskSpec, deadline: float, generation: int
    ) -> None:
        self.id = str(uuid4())
        self.spec = spec
        self._scheduler = scheduler
        self.generation = generation
        self._deadline = deadline
        self._timer: asyncio.Task[None] | None = None
        self._turn: asyncio.Task[TerminalEvent] | None = None
        self._worker: asyncio.Task[None] | None = None
        self._session: Session | None = None
        self._sent = False
        self._stop: TerminalEvent | None = None
        self._reason: str | None = None
        self._usage: Usage = {}
        self._result: asyncio.Future[TerminalEvent] = (
            asyncio.get_running_loop().create_future()
        )
        self._events: asyncio.Queue[RuntimeEvent] = asyncio.Queue()
        self._stream_opened = False
        self._detached = False

    async def wait(self) -> TerminalEvent:
        return await asyncio.shield(self._result)

    def _publish(self, event: TerminalEvent) -> None:
        self._events.put_nowait(event)
        self._result.set_result(event)

    def _admission_stop(self) -> TaskCancelled | None:
        if self._detached and not self.spec.background:
            self._reason = "client_disconnected"
            return TaskCancelled()
        return None

    async def cancel(self, reason: str) -> None:
        await wait_for_cleanup(
            asyncio.create_task(self._scheduler._cancel(self, reason))
        )

    async def disconnect(self) -> None:
        if self.spec.background:
            self._detached = True
            while not self._events.empty():
                self._events.get_nowait()
            if self._result.done():
                self._events.put_nowait(self._result.result())
        else:
            await self.cancel("client_disconnected")

    async def events(self) -> AsyncGenerator[RuntimeEvent]:
        """Read this handle's event stream once, disconnecting on early close."""
        if self._stream_opened:
            raise RuntimeError("event stream already consumed")
        self._stream_opened = True
        try:
            while True:
                event = await self._events.get()
                yield event
                if isinstance(
                    event, (TaskCompleted, TaskError, TaskCancelled, WaitingForInput)
                ):
                    return
        finally:
            if not self._result.done():
                await self.disconnect()


class Scheduler:
    def __init__(
        self,
        manager: SessionManager,
        repository: TaskRepository,
        *,
        concurrency: int = 3,
        queue_limit: int = 1000,
        queue_timeout_seconds: float = 600,
        clock: Clock | None = None,
        network_admission: Callable[[], tuple[int, str | None]] = lambda: (0, None),
        verify_network_admission: Callable[[], Awaitable[int]] | None = None,
        hold_network_admission: Callable[[int], AbstractAsyncContextManager[None]]
        | None = None,
    ) -> None:
        if concurrency < 1 or queue_limit < 0 or queue_timeout_seconds <= 0:
            raise ValueError("invalid scheduler limits")
        self._manager = manager
        self._repository = repository
        self._concurrency = concurrency
        self._limit = queue_limit
        self._timeout = queue_timeout_seconds
        self._clock = clock or _LoopClock()
        self._queue: FairQueue[TaskHandle] = FairQueue()
        self._running: dict[str, TaskHandle] = {}
        self._retiring_workers: set[asyncio.Task[None]] = set()
        self._lock = asyncio.Lock()
        self._suspensions: dict[str, str] = {}
        self._pending_holds: dict[object, str] = {}
        self._closed = False
        self._network_admission = network_admission
        self._verify_network_admission = verify_network_admission
        self._hold_network_admission = hold_network_admission
        self._outage_generation: int | None = None

    @property
    def _suspended(self) -> str | None:
        if self._closed:
            return "proxy_stopping"
        generation, denial = self._network_admission()
        if denial:
            return denial
        if self._outage_generation is not None and generation > self._outage_generation:
            # The manager publishes admission only after verified restoration.
            self._suspensions.pop("proxy", None)
            self._outage_generation = None
        return (
            self._suspensions.get("proxy")
            or next(iter(self._suspensions.values()), None)
            or next(iter(self._pending_holds.values()), None)
        )

    def snapshot(self) -> SchedulerSnapshot:
        return SchedulerSnapshot(
            tuple(self._running), tuple(h.id for h in self._queue), self._suspended
        )

    async def submit(self, spec: TaskSpec) -> TaskHandle:
        if (denial := self._suspended) is not None:
            raise SchedulerError(denial)
        generation, _ = self._network_admission()
        handle = TaskHandle(self, spec, self._clock.time() + self._timeout, generation)
        admission = asyncio.create_task(self._submit(handle))
        try:
            return await asyncio.shield(admission)
        except asyncio.CancelledError:
            # Signal the in-flight writer immediately; it may still own a commit.
            handle._detached = True
            try:
                with suppress(Exception):
                    await wait_for_cleanup(admission)
            finally:
                if not admission.cancelled() and admission.exception() is None:
                    await handle.disconnect()
            raise

    async def _submit(self, handle: TaskHandle) -> TaskHandle:
        spec = handle.spec
        async with self._lock:
            if (denial := self._suspended) is not None:
                raise SchedulerError(denial)
            await self._verify_generation(handle)
            if (
                len(self._running) >= self._concurrency
                and len(self._queue) >= self._limit
            ):
                raise SchedulerError("queue_full")
            winner = await self._write(
                handle, "queued", partial(self._repository.enqueue, handle.id, spec)
            )
            if winner is not None:
                handle._publish(winner)
                return handle
            try:
                await self._verify_generation(handle)
            except SchedulerError as exc:
                await self._finish(handle, TaskError(exc.code))
                return handle
            if (stop := handle._admission_stop()) is not None:
                await self._finish(handle, stop)
                return handle
            self._queue.add(spec.api_key_id, handle)
            await self._dispatch()
            if handle._turn is None and not handle._result.done():
                handle._timer = asyncio.create_task(self._expire(handle))
            return handle

    async def _verify_generation(self, handle: TaskHandle) -> None:
        try:
            generation = (
                await self._verify_network_admission()
                if self._verify_network_admission is not None
                else self._network_admission()[0]
            )
        except ProxyError as exc:
            raise SchedulerError(exc.code) from None
        if generation != handle.generation:
            raise SchedulerError("proxy_lost")

    async def _expire(self, handle: TaskHandle) -> None:
        await self._clock.sleep_until(handle._deadline)
        async with self._lock:
            if handle._turn is None and not handle._result.done():
                self._queue.remove(handle.spec.api_key_id, handle)
                await self._finish(handle, TaskError("queue_timeout"))

    async def _dispatch(self) -> None:
        while (
            self._queue
            and len(self._running) < self._concurrency
            and self._suspended is None
        ):
            handle = self._queue.pop()
            if handle._timer is not None:
                handle._timer.cancel()
            if self._clock.time() >= handle._deadline:
                await self._finish(handle, TaskError("queue_timeout"))
                continue
            self._running[handle.id] = handle
            try:
                winner = await self._write(
                    handle, "running", partial(self._repository.start, handle.id)
                )
            except SchedulerError as exc:
                await self._finish(handle, TaskError(exc.code))
                del self._running[handle.id]
                continue
            if winner is not None:
                handle._publish(winner)
                del self._running[handle.id]
                continue
            handle._turn = asyncio.create_task(self._prompt(handle))
            handle._worker = asyncio.create_task(self._drive(handle, handle._turn))

    async def _prompt(self, handle: TaskHandle) -> TerminalEvent:
        spec = handle.spec
        if (stop := handle._admission_stop()) is not None:
            return stop
        if (denial := self._suspended) is not None:
            return TaskError(denial)
        try:
            await self._verify_generation(handle)
        except SchedulerError as exc:
            return TaskError(exc.code)
        session = await self._manager.create_session(
            spec.workspace, spec.model, spec.effort
        )
        handle._session = session
        try:
            try:
                await self._verify_generation(handle)
            except SchedulerError as exc:
                return TaskError(exc.code)
            return await self._consume(handle, session)
        finally:
            try:
                await session.retire()
            finally:
                handle._session = None

    async def _consume(self, handle: TaskHandle, session: Session) -> TerminalEvent:
        def decide() -> TerminalEvent | None:
            if handle._stop is not None:
                return handle._stop
            if (denial := self._suspended) is not None:
                return TaskError(denial)
            if self._network_admission()[0] != handle.generation:
                return TaskError("proxy_lost")
            if (stop := handle._admission_stop()) is not None:
                return stop
            handle._sent = True
            return None

        @asynccontextmanager
        async def before_send() -> AsyncIterator[Callable[[], TerminalEvent | None]]:
            hold = self._hold_network_admission
            async with hold(handle.generation) if hold is not None else nullcontext():
                yield decide

        async for event in session.prompt(handle.spec.content, before_send=before_send):
            if isinstance(
                event, (TaskCompleted, TaskError, TaskCancelled, WaitingForInput)
            ):
                if handle._stop is None:
                    handle._stop = self._network_outcome(handle, event)
            elif not handle._result.done():
                if isinstance(event, UsageEvent):
                    handle._usage.update(
                        {
                            k: v
                            for k, v in asdict(event).items()
                            if k != "kind" and v is not None
                        }
                    )
                if not handle._detached:
                    handle._events.put_nowait(event)
        return handle._stop or TaskError("prompt_failed")

    def _network_outcome(
        self, handle: TaskHandle, event: TerminalEvent
    ) -> TerminalEvent:
        # Registry teardown can deliver an ACP disconnect before the participant
        # gets CPU. Observe the same fence as the writer at terminal observation.
        generation, denial = self._network_admission()
        if generation != handle.generation:
            return TaskError("proxy_lost")
        if self._outage_generation == generation:
            denial = self._suspensions["proxy"]
        return TaskError(denial) if denial else event

    async def _drive(
        self, handle: TaskHandle, turn: asyncio.Task[TerminalEvent]
    ) -> None:
        try:
            event = await turn
        except asyncio.CancelledError:
            event = handle._stop or TaskCancelled()
        except AcpRuntimeError as exc:
            event = TaskError(exc.code)
        except Exception:
            event = TaskError("prompt_failed")
        async with self._lock:
            if handle._result.done():
                # Outage handling already settled this allocation and freed its slot.
                return
            await self._finish(
                handle, handle._stop or self._network_outcome(handle, event)
            )
            del self._running[handle.id]
            await self._dispatch()

    async def _finish(self, handle: TaskHandle, event: TerminalEvent) -> None:
        try:
            winner = await self._write(
                handle,
                None,
                partial(
                    self._repository.finish,
                    handle.id,
                    event,
                    handle._reason,
                    handle._usage,
                ),
            )
        except SchedulerError as exc:
            # Startup recovery will interrupt any remaining active row.
            winner = TaskError(exc.code)
        handle._publish(winner or event)

    async def _write(
        self,
        handle: TaskHandle,
        target: str | None,
        write: Callable[[], Awaitable[TerminalEvent | None]],
    ) -> TerminalEvent | None:
        """Retry once only after checking what the failed transaction committed."""
        for _ in range(2):
            try:
                return await write()
            except DATABASE_FAILURES:
                try:
                    state = await self._repository.state(handle.id)
                except DATABASE_FAILURES:
                    break
                if state is not None:
                    status, winner = state
                    if winner is not None or status == target:
                        return winner
        raise SchedulerError("task_persistence_failed")

    async def _stop_task(
        self, handle: TaskHandle, event: TerminalEvent, reason: str
    ) -> Session | None:
        if handle._stop is not None or handle._result.done():
            return None
        handle._stop, handle._reason = event, reason
        if handle._turn is None:
            self._queue.remove(handle.spec.api_key_id, handle)
            if handle._timer is not None:
                handle._timer.cancel()
            await self._finish(handle, event)
        elif handle._session is None:
            handle._turn.cancel()
        else:
            return handle._session
        return None

    async def _cancel(self, handle: TaskHandle, reason: str) -> None:
        async with self._lock:
            session = await self._stop_task(handle, TaskCancelled(), reason)
        if session is not None:
            await session.cancel()
        await handle.wait()

    async def set_suspended(
        self, reason: str | None, *, owner: str = "default"
    ) -> None:
        """Each producer may clear only its own hold on admission."""
        # The wire callback runs without the admission lock. Fence it immediately,
        # even when another task is inside a SQLite commit under that lock.
        pending = object()
        if reason is not None:
            self._pending_holds[pending] = reason
        try:
            await wait_for_cleanup(
                asyncio.create_task(self._suspend(reason, owner, close=False))
            )
        finally:
            self._pending_holds.pop(pending, None)

    async def fail_for_outage(self, code: str, generation: int) -> None:
        if code not in get_args(ProxyErrorCode):
            code = "proxy_lost"
        if generation != self._network_admission()[0]:
            return
        # Fence the SDK writer before waiting for an in-flight admission commit.
        if self._outage_generation != generation:
            self._suspensions["proxy"] = code
            self._outage_generation = generation
        await wait_for_cleanup(
            asyncio.create_task(
                self._suspend(
                    self._suspensions["proxy"],
                    "proxy",
                    close=False,
                    generation=generation,
                )
            )
        )

    async def close(self) -> None:
        await wait_for_cleanup(
            asyncio.create_task(self._suspend("proxy_stopping", "shutdown", close=True))
        )

    async def _suspend(
        self,
        reason: str | None,
        owner: str,
        *,
        close: bool,
        generation: int | None = None,
    ) -> None:
        async with self._lock:
            if generation is not None and (
                self._closed or generation != self._network_admission()[0]
            ):
                return
            if self._closed and not close:
                raise SchedulerError("proxy_stopping")
            self._closed = close
            if reason is None:
                self._suspensions.pop(owner, None)
                return
            self._suspensions[owner] = reason
            stopping = [
                h
                for h in self._running.values()
                if (generation is None or h.generation == generation)
                and (close or generation is not None or not h._sent)
            ]
            sessions = []
            queued = [
                h
                for h in self._queue
                if generation is None or h.generation == generation
            ]
            joining = list(self._retiring_workers) if close else []
            for handle in [*stopping, *queued]:
                if (
                    session := await self._stop_task(handle, TaskError(reason), reason)
                ) is not None:
                    sessions.append(session)
                if handle._worker is not None:
                    if generation is not None and handle._session is None:
                        # An allocating turn can itself be awaiting a guard rotation
                        # under the tunnel lifecycle lock. Commit its outcome now;
                        # its worker still owns the cancelled allocation and retirement.
                        if not handle._result.done():
                            await self._finish(
                                handle, handle._stop or TaskError(reason)
                            )
                        del self._running[handle.id]
                        self._retiring_workers.add(handle._worker)
                        handle._worker.add_done_callback(self._retiring_workers.discard)
                    else:
                        joining.append(handle._worker)
        await asyncio.gather(*(session.cancel() for session in sessions))
        await asyncio.gather(*joining)
