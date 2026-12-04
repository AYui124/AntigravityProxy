"""Own one interactive process tree until its terminal and descendants are gone."""

import asyncio
import os
import signal
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Protocol

import psutil  # type: ignore[import-untyped]

from antigravity_proxy.agy import commands


class Terminal(Protocol):
    @property
    def returncode(self) -> int | None: ...
    async def read(self) -> bytes: ...
    async def write(self, line: bytes) -> None: ...
    async def wait(self) -> None: ...


if sys.platform == "win32":
    import ctypes

    class _WindowsTerminal:
        def __init__(self, process: asyncio.subprocess.Process):
            self.process = process

        @property
        def returncode(self) -> int | None:
            return self.process.returncode

        async def read(self) -> bytes:
            assert self.process.stdout is not None
            return await self.process.stdout.read(2048)

        async def write(self, line: bytes) -> None:
            writer = self.process.stdin
            if writer is None or self.returncode is not None:
                raise BrokenPipeError
            writer.write(line)
            await writer.drain()

        async def wait(self) -> None:
            # A surviving helper may still hold the pipe after its leader exits.
            while self.returncode is None:
                await asyncio.sleep(0.02)

    @asynccontextmanager
    async def open_terminal(
        argv: tuple[str, ...], *, env: dict[str, str], cwd: Path
    ) -> AsyncIterator[Terminal]:
        if not Path(argv[0]).is_absolute():
            raise ValueError("absolute executable required")
        spawning = asyncio.create_task(
            asyncio.create_subprocess_exec(
                *argv,
                cwd=cwd,
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                creationflags=0x00000004,  # CREATE_SUSPENDED
                limit=8192,
            )
        )
        job = None
        try:
            process = await asyncio.shield(spawning)
            job = commands._attach(process.pid)
            yield _WindowsTerminal(process)
        finally:

            async def stop() -> None:
                # Cancellation during spawn still owns the suspended child.
                proc = await spawning
                try:
                    if job is not None:
                        if not commands._terminate(job, 1):
                            raise ctypes.WinError(ctypes.get_last_error())
                    elif proc.returncode is None:
                        proc.kill()
                finally:
                    if job is not None:
                        commands._close(job)
                    if proc.stdin is not None:
                        proc.stdin.close()
                    assert proc.stdout is not None
                    async with asyncio.timeout(commands.CLEANUP_TIMEOUT):
                        while await proc.stdout.read(8192):
                            pass
                        await proc.wait()

            await commands.wait_for_cleanup(asyncio.create_task(stop()))

else:
    import errno
    import pty
    import termios

    class _PosixTerminal:
        def __init__(self, process: subprocess.Popen[bytes], descriptor: int):
            self.process = process
            self.fd = descriptor

        @property
        def returncode(self) -> int | None:
            return self.process.returncode

        async def read(self) -> bytes:
            loop = asyncio.get_running_loop()
            ready = loop.create_future()

            def readable() -> None:
                loop.remove_reader(self.fd)
                if not ready.done():
                    ready.set_result(None)

            loop.add_reader(self.fd, readable)
            try:
                await ready
                try:
                    return os.read(self.fd, 2048)
                except OSError as exc:
                    if exc.errno == errno.EIO:  # slave side of the PTY closed
                        return b""
                    raise
            finally:
                loop.remove_reader(self.fd)

        def exited(self) -> bool:
            # Never reap the group leader before Task 1's group finalizer.
            return (
                os.waitid(
                    os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                is not None
            )

        async def write(self, line: bytes) -> None:
            if self.exited() or os.write(self.fd, line) != len(line):
                raise BrokenPipeError

        async def wait(self) -> None:
            while not self.exited():
                await asyncio.sleep(0.02)

    @asynccontextmanager
    async def open_terminal(
        argv: tuple[str, ...], *, env: dict[str, str], cwd: Path
    ) -> AsyncIterator[Terminal]:
        if not Path(argv[0]).is_absolute():
            raise ValueError("absolute executable required")
        master, slave = pty.openpty()
        try:
            attributes = termios.tcgetattr(slave)
            attributes[3] &= ~(termios.ECHO | termios.ECHONL)
            termios.tcsetattr(slave, termios.TCSANOW, attributes)
            os.set_blocking(master, False)
            process = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                shell=False,
                start_new_session=True,
            )
            os.close(slave)
            slave = -1
            tree = commands.DescendantTracker(psutil.Process(process.pid))
            watcher = asyncio.create_task(tree.watch())
            async with commands._reap_posix_on_exit(
                process,
                tree,
                lambda pgid: os.killpg(pgid, signal.SIGKILL),
                commands._group_has_live_members,
                watcher,
            ):
                yield _PosixTerminal(process, master)
        finally:
            if slave != -1:
                os.close(slave)
            os.close(master)
