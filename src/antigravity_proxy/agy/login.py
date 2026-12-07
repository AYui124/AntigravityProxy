"""Single-account, transient interaction with the vendor CLI's login command."""

import asyncio
import re
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol
from urllib.parse import urlsplit

from antigravity_proxy.agy.commands import MAX_OUTPUT, check_timeout, wait_for_cleanup
from antigravity_proxy.agy.login_process import Terminal, open_terminal
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease

_LINE_LIMIT = 4096
_ANSI = re.compile(rb"\x1b\[[0-9;]*m")
_URL = re.compile(rb"""(?:^|[\s<("'[])(https://[!-~]+?)(?=$|[\s>)"'\]])""", re.I)
_PROMPT = re.compile(
    rb"(?:please\s+)?(?:enter|paste|provide|input)\s+(?:(?:the|your)\s+)?"
    rb"(?:(?:authorization|authentication|verification|one[- ]time|auth)\s+)?code"
    rb"(?:\s+(?:here|below|from (?:your |the )?browser))?\s*[:>]\s*$",
    re.I,
)


class _OutputLimit(Exception):
    pass


@dataclass(frozen=True, slots=True)
class LoginEvent:
    type: Literal["url", "prompt", "status"]
    value: str = field(repr=False)


class _Opener(Protocol):
    def __call__(
        self, argv: tuple[str, ...], *, env: dict[str, str], cwd: Path
    ) -> AbstractAsyncContextManager[Terminal]: ...


class LoginSlot:
    """One slot per running application, including discovery and tree cleanup."""

    def __init__(
        self,
        manager: AgyManager,
        *,
        opener: _Opener = open_terminal,
        timeout: float = 300,
    ):
        check_timeout(timeout)
        self.manager = manager
        self.opener = opener
        self.timeout = timeout
        self.active: AgyLoginSession | None = None
        self.closed = False

    async def shutdown(self) -> None:
        self.closed = True
        if self.active is not None:
            await self.active.cancel()


def _authorization_url(line: bytes) -> str | None:
    for match in _URL.finditer(line):
        candidate = match[1].decode("ascii")
        if "\\" in candidate or "#" in candidate:
            continue
        try:
            url = urlsplit(candidate)
        except ValueError:
            continue
        if (
            url.netloc.lower() in {"accounts.google.com", "accounts.google.com:443"}
            and url.path in {"/o/oauth2/auth", "/o/oauth2/v2/auth"}
            and url.query
        ):
            return candidate
    return None


class AgyLoginSession:
    def __init__(self, slot: LoginSlot):
        self._slot = slot
        # At most one URL, one normalized prompt and one terminal status.
        self._events: asyncio.Queue[LoginEvent] = asyncio.Queue(maxsize=3)
        self._task: asyncio.Task[str] | None = None
        self._terminal: Terminal | None = None
        self._url_sent = self._prompted = self._submitted = False

    async def start(self) -> bool:
        if self._task is not None or self._slot.active is not None or self._slot.closed:
            return False
        self._slot.active = self
        self._task = asyncio.create_task(self._run())
        self._task.add_done_callback(self._finished)
        return True

    def _finished(self, task: asyncio.Task[str]) -> None:
        status = "cancelled" if task.cancelled() else task.result()
        self._events.put_nowait(LoginEvent("status", status))
        self._slot.active = None

    async def events(self) -> AsyncIterator[LoginEvent]:
        while True:
            event = await self._events.get()
            yield event
            if event.type == "status":
                return

    async def submit_code(self, code: str) -> bool:
        terminal = self._terminal
        if (
            terminal is None
            or not self._prompted
            or self._submitted
            or not isinstance(code, str)
            or not re.fullmatch(r"[!-~]{1,1024}", code)
        ):
            return False
        self._submitted = True
        try:
            async with asyncio.timeout(2):
                await terminal.write(code.encode("ascii") + b"\n")
            return True
        except (OSError, RuntimeError, ValueError):
            return False
        finally:
            del code

    async def cancel(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await wait_for_cleanup(asyncio.gather(self._task, return_exceptions=True))

    def _inspect(self, line: bytes, complete: bool) -> None:
        if self._submitted:
            return
        plain = _ANSI.sub(b"", line).strip()
        if not self._url_sent and complete and (url := _authorization_url(plain)):
            self._events.put_nowait(LoginEvent("url", url))
            self._url_sent = True
        if not self._prompted and _PROMPT.fullmatch(plain):
            self._events.put_nowait(LoginEvent("prompt", "authorization_code"))
            self._prompted = True

    async def _read(self, terminal: Terminal) -> None:
        total = 0
        pending = b""
        while chunk := await terminal.read():
            total += len(chunk)
            if total > MAX_OUTPUT:
                raise _OutputLimit
            if self._submitted:
                pending = b""
                del chunk
                continue
            lines = (pending + chunk.replace(b"\r", b"\n")).split(b"\n")
            if any(len(line) > _LINE_LIMIT for line in lines):
                raise _OutputLimit
            pending = lines.pop()
            for line in lines:
                self._inspect(line, True)
            self._inspect(pending, False)
            del chunk, lines
        self._inspect(pending, True)

    async def _interact(self, terminal: Terminal) -> None:
        output = asyncio.create_task(self._read(terminal))
        exit_status = asyncio.create_task(terminal.wait())
        try:
            await asyncio.wait(
                (output, exit_status), return_when=asyncio.FIRST_COMPLETED
            )
            if output.done():
                await output
                await exit_status
            else:
                await exit_status
                # Drain already-written output. A descendant may retain the descriptor.
                with suppress(TimeoutError):
                    async with asyncio.timeout(0.2):
                        await output
        finally:
            self._terminal = None
            output.cancel()
            exit_status.cancel()
            await wait_for_cleanup(
                asyncio.gather(output, exit_status, return_exceptions=True)
            )

    async def _run(self) -> str:
        try:
            async with asyncio.timeout(self._slot.timeout):
                return await self._slot.manager.locator.provider.run(
                    "login", self._login
                )
        except TimeoutError:
            return "timed_out"
        except DomainError as exc:
            return exc.code if exc.code.startswith("proxy_") else "failed"
        except Exception:
            return "failed"

    async def _login(self, lease: AgyExecutionLease) -> str:
        manager = self._slot.manager
        try:
            installation = (await manager._status(lease)).installation
            if installation is None:
                return "unavailable"
            argv = (str(installation.executable), "acp", "--login")
            await manager.locator.provider.guard_launch(
                lease,
                installation.executable,
                installation.identity,
                proof=installation.proof,
                windows=manager.locator.windows,
            )
            async with self._slot.opener(
                argv,
                env=manager.locator.environment() | lease.environment,
                cwd=manager.locator.paths.cli_home,
            ) as terminal:
                self._terminal = terminal
                await self._interact(terminal)
            return "completed" if terminal.returncode == 0 else "failed"
        except _OutputLimit:
            return "output_limit"
