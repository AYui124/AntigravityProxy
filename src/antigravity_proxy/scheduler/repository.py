"""Atomic task transitions and their associated request audit records."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import TypeAdapter
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.acp.events import (
    TaskCancelled,
    TaskCompleted,
    TaskError,
    TerminalEvent,
)
from antigravity_proxy.db.models import Request, Task, TokenUsage
from antigravity_proxy.scheduler.models import TaskSpec

type TerminalStatus = Literal["completed", "cancelled", "failed", "interrupted"]
type Usage = dict[str, int | float | str]
ACTIVE = ("queued", "running")
_TERMINAL_EVENT: TypeAdapter[TerminalEvent] = TypeAdapter(TerminalEvent)


def _terminal_event(task: Task) -> TerminalEvent:
    if task.terminal_event is not None:
        return _TERMINAL_EVENT.validate_python(task.terminal_event)
    if task.status == "completed":
        return TaskCompleted("end_turn")
    if task.status == "cancelled":
        return TaskCancelled()
    return TaskError(task.error or task.status)


class TaskRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def state(self, task_id: str) -> tuple[str, TerminalEvent | None] | None:
        """Read a fresh transaction when a writer's commit outcome is uncertain."""
        async with self._factory() as db:
            task = await db.get(Task, task_id)
            if task is None:
                return None
            return task.status, None if task.status in ACTIVE else _terminal_event(task)

    async def enqueue(self, task_id: str, spec: TaskSpec) -> None:
        async with self._factory.begin() as db:
            db.add(
                Request(
                    id=spec.request_id,
                    api_key_id=spec.api_key_id,
                    workspace_id=spec.workspace.id,
                    protocol=spec.protocol,
                    model=spec.model,
                    status="queued",
                )
            )
            await db.flush()
            db.add(
                Task(
                    id=task_id,
                    request_id=spec.request_id,
                    status="queued",
                    background=spec.background,
                )
            )

    async def start(self, task_id: str) -> TerminalEvent | None:
        async with self._factory.begin() as db:
            request_id = await db.scalar(
                update(Task)
                .where(Task.id == task_id, Task.status == "queued")
                .values(status="running", started_at=datetime.now(UTC))
                .returning(Task.request_id)
            )
            if request_id is None:
                task = (await db.scalars(select(Task).where(Task.id == task_id))).one()
                return _terminal_event(task)
            await db.execute(
                update(Request).where(Request.id == request_id).values(status="running")
            )
            return None

    async def finish(
        self,
        task_id: str,
        event: TerminalEvent,
        reason: str | None = None,
        usage: Usage | None = None,
    ) -> TerminalEvent:
        status: TerminalStatus
        if isinstance(event, TaskError):
            reason = event.code
            status = "interrupted" if reason == "proxy_stopping" else "failed"
        elif isinstance(event, TaskCancelled):
            status = "cancelled"
        else:
            status = "completed"
        fields = dict(status=status, error=reason, completed_at=datetime.now(UTC))
        async with self._factory.begin() as db:
            request_id = await db.scalar(
                update(Task)
                .where(Task.id == task_id, Task.status.in_(ACTIVE))
                .values(**fields, terminal_event=_TERMINAL_EVENT.dump_python(event))
                .returning(Task.request_id)
            )
            if request_id is None:
                task = (await db.scalars(select(Task).where(Task.id == task_id))).one()
                return _terminal_event(task)
            await db.execute(
                update(Request).where(Request.id == request_id).values(**fields)
            )
            if usage:
                db.add(
                    TokenUsage(
                        request_id=request_id,
                        input_tokens=usage.get("input_tokens", 0),
                        output_tokens=usage.get("output_tokens", 0),
                        thinking_tokens=usage.get("thought_tokens"),
                        total_tokens=usage.get("total_tokens"),
                        cache_read_tokens=usage.get("cached_read_tokens"),
                        upstream_usage=usage,
                    )
                )
            return event

    async def interrupt_unfinished(self) -> None:
        fields = dict(
            status="interrupted",
            error="proxy_restarted",
            completed_at=datetime.now(UTC),
        )
        async with self._factory.begin() as db:
            active = Task.status.in_(ACTIVE)
            await db.execute(
                update(Request)
                .where(Request.id.in_(select(Task.request_id).where(active)))
                .values(**fields)
            )
            await db.execute(update(Task).where(active).values(**fields))
