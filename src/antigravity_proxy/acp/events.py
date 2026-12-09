"""Typed events consumed by the scheduler, protocol adapters and audit store."""

from dataclasses import dataclass, field
from typing import Literal

from acp.schema import PromptResponse, ToolCallProgress, ToolCallStart


@dataclass(frozen=True)
class TaskStarted:
    session_id: str
    kind: Literal["started"] = field(init=False, default="started")


@dataclass(frozen=True)
class TextDelta:
    text: str
    kind: Literal["text_delta"] = field(init=False, default="text_delta")


@dataclass(frozen=True)
class ToolStarted:
    update: ToolCallStart
    kind: Literal["tool_started"] = field(init=False, default="tool_started")


@dataclass(frozen=True)
class ToolProgress:
    update: ToolCallProgress
    kind: Literal["tool_progress"] = field(init=False, default="tool_progress")


@dataclass(frozen=True)
class ToolResult:
    update: ToolCallStart | ToolCallProgress
    kind: Literal["tool_result"] = field(init=False, default="tool_result")


@dataclass(frozen=True)
class UsageEvent:
    used: int | None = None
    size: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    thought_tokens: int | None = None
    cached_read_tokens: int | None = None
    cached_write_tokens: int | None = None
    cost_amount: float | None = None
    cost_currency: str | None = None
    kind: Literal["usage"] = field(init=False, default="usage")


@dataclass(frozen=True)
class WaitingForInput:
    question: str
    kind: Literal["waiting"] = field(init=False, default="waiting")


@dataclass(frozen=True)
class TaskError:
    code: str
    kind: Literal["error"] = field(init=False, default="error")


@dataclass(frozen=True)
class TaskCancelled:
    kind: Literal["cancelled"] = field(init=False, default="cancelled")


@dataclass(frozen=True)
class TaskCompleted:
    stop_reason: Literal["end_turn", "max_tokens", "max_turn_requests", "refusal"]
    kind: Literal["completed"] = field(init=False, default="completed")


type TerminalEvent = WaitingForInput | TaskError | TaskCancelled | TaskCompleted
type RuntimeEvent = (
    TaskStarted
    | TextDelta
    | ToolStarted
    | ToolProgress
    | ToolResult
    | UsageEvent
    | TerminalEvent
)


def final_usage(response: PromptResponse) -> UsageEvent | None:
    usage = response.usage
    if usage is None:
        return None
    return UsageEvent(
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        total_tokens=usage.total_tokens,
        thought_tokens=usage.thought_tokens,
        cached_read_tokens=usage.cached_read_tokens,
        cached_write_tokens=usage.cached_write_tokens,
    )
