from dataclasses import dataclass
from typing import Literal

from antigravity_proxy.acp.session import ContentBlock
from antigravity_proxy.services.workspaces import ResolvedWorkspace


@dataclass(frozen=True)
class TaskSpec:
    request_id: str
    api_key_id: str
    workspace: ResolvedWorkspace
    protocol: Literal["responses", "chat", "messages"]
    content: str | tuple[ContentBlock, ...]
    model: str | None = None
    effort: str | None = None
    background: bool = False

    def __post_init__(self) -> None:
        if self.background and self.protocol != "responses":
            raise ValueError("background requires Responses")


@dataclass(frozen=True)
class SchedulerSnapshot:
    running: tuple[str, ...]
    queued: tuple[str, ...]
    suspended_reason: str | None


class SchedulerError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code
