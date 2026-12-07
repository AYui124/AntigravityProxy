from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


@dataclass(frozen=True)
class AgyMutationImage:
    entrypoint: Path
    identity: VerifiedAgy | None


@dataclass(frozen=True)
class AgyProbeProof:
    generation: int
    identity: VerifiedAgy


@dataclass(frozen=True)
class AgyInstallation:
    executable: Path
    version: str
    entrypoint: Path | None = field(default=None, repr=False, compare=False)
    identity: VerifiedAgy | None = field(default=None, repr=False, compare=False)
    proof: AgyProbeProof | None = field(default=None, repr=False, compare=False)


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


class Downloader(Protocol):
    async def __call__(
        self, url: str, destination: Path, *, proxy: str | None
    ) -> None: ...


type Progress = Callable[[str], None]
