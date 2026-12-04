from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol


@dataclass(frozen=True)
class AgyInstallation:
    executable: Path
    version: str
    entrypoint: Path | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class AgyStatus:
    state: Literal["ready", "missing"]
    installation: AgyInstallation | None


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    # Captured data is for command consumers. Keep it out of diagnostics.
    stdout: str = field(repr=False)


@dataclass(frozen=True)
class AgyModel:
    id: str


class ProcessRunner(Protocol):
    async def __call__(
        self, argv: tuple[str, ...], *, env: dict[str, str], cwd: Path, timeout: float
    ) -> CommandResult: ...


type Downloader = Callable[[str, Path], Awaitable[None]]
type Progress = Callable[[str], None]
