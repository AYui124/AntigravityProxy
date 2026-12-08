"""Bounded CLI subprocesses and platform-specific command construction."""

import asyncio
import math
import os
import signal
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import (
    AbstractContextManager,
    AsyncExitStack,
    ExitStack,
    asynccontextmanager,
    nullcontext,
    suppress,
)
from pathlib import Path
from typing import Any

import psutil  # type: ignore[import-untyped]

from antigravity_proxy.agy.types import CommandResult

MAX_TIMEOUT = 300
MAX_OUTPUT = 65536
CLEANUP_TIMEOUT = 5
WINDOWS_INSTALLER = "https://antigravity.google/cli/install.ps1"
POSIX_INSTALLER = "https://antigravity.google/cli/install.sh"


def check_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError("invalid timeout")


def installer_argv(platform: str, script: Path, env: dict[str, str]) -> tuple[str, ...]:
    if platform == "win32":
        shell = (
            Path(env["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        )
        return (
            str(shell),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
        )
    return ("/bin/sh", str(script))


if sys.platform == "win32":
    from antigravity_proxy.managed_proxy.windows_job import WindowsJob

    @asynccontextmanager
    async def open_windows_child(
        argv: tuple[str, ...],
        *,
        cwd: Path | Callable[[], AbstractContextManager[Path | int]],
        cli: bool = True,
        **options: Any,
    ) -> AsyncIterator[asyncio.subprocess.Process]:
        from antigravity_proxy.agy.process_registry import (
            check_cli_launch,
            hold_cli_launch,
            pin_cli_image,
        )

        async def spawn() -> asyncio.subprocess.Process:
            with nullcontext(cwd) if isinstance(cwd, Path) else cwd() as directory:
                assert isinstance(directory, Path)
                if cli:
                    check_cli_launch()
                return await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=directory,
                    creationflags=0x00000004,  # CREATE_SUSPENDED
                    **options,
                )

        with ExitStack() as pins:
            spawning = None
            job = None
            try:
                async with hold_cli_launch() if cli else nullcontext():
                    if cli:
                        pins.enter_context(pin_cli_image(Path(argv[0])))
                    spawning = asyncio.create_task(spawn())
                    child = await wait_for_cleanup(spawning)
                    if cli:
                        check_cli_launch()
                    job = WindowsJob.attach_suspended(child.pid)
                    pins.close()  # The job now owns the resumed process.
                yield child
            finally:
                # A cancelled or failed attachment still owns the suspended child.
                # Retain its pins while creation and the native cleanup settle.
                if spawning is not None:
                    await wait_for_cleanup(
                        asyncio.create_task(stop_windows_child(spawning, job))
                    )

    async def stop_windows_child(
        spawning: asyncio.Task[asyncio.subprocess.Process], job: WindowsJob | None
    ) -> None:
        from antigravity_proxy.agy.process_registry import reap_owned

        process = await spawning

        async def reap() -> None:
            if job is not None:
                await asyncio.to_thread(job.terminate)
            elif process.returncode is None:
                with suppress(ProcessLookupError):
                    process.kill()
            if process.stdin is not None:
                process.stdin.close()
            assert process.stdout is not None
            async with asyncio.timeout(CLEANUP_TIMEOUT):
                while await process.stdout.read(8192):
                    pass
                await process.wait()

        await reap_owned(reap)


class DescendantTracker:
    """Keep psutil process identities even after their parent exits or reparents."""

    def __init__(self, root: psutil.Process):
        self.root = root
        self.group_drained = False
        self.descendants: set[psutil.Process] = set()

    def observe(self) -> None:
        # Check identity before enumerating children. psutil's kill() also
        # checks the original PID/creation time before signalling.
        for process in (self.root, *self.descendants):
            try:
                if process.is_running():
                    self.descendants.update(process.children(recursive=True))
                else:
                    self.descendants.discard(process)
            except psutil.NoSuchProcess:
                self.descendants.discard(process)

    async def watch(self) -> None:
        while True:
            self.observe()
            await asyncio.sleep(0.05)

    def kill_children(self) -> None:
        for child in self.descendants:
            with suppress(psutil.NoSuchProcess):
                child.kill()

    async def wait_children(self) -> None:
        while self.descendants:
            self.observe()
            self.kill_children()
            for child in tuple(self.descendants):
                try:
                    if not child.is_running() or child.status() == psutil.STATUS_ZOMBIE:
                        self.descendants.discard(child)
                except psutil.NoSuchProcess:
                    self.descendants.discard(child)
            if self.descendants:
                await asyncio.sleep(0.01)


async def _read_output(reader: asyncio.StreamReader) -> str:
    output = bytearray()
    while chunk := await reader.read(8192):
        if len(output) + len(chunk) > MAX_OUTPUT:
            raise ValueError("CLI output limit exceeded")
        output.extend(chunk)
    return output.decode("utf-8", errors="replace")


async def _stop_group(
    process: subprocess.Popen[bytes],
    tree: DescendantTracker,
    kill_group: Callable[[int], None],
    has_live_members: Callable[[int], bool],
) -> int:
    # Popen has not been polled or waited. Even an exited leader reserves
    # this PID/PGID until we reap it, so it cannot identify another group.
    pgid = process.pid
    deadline = asyncio.get_running_loop().time() + CLEANUP_TIMEOUT
    if process.returncode is not None:
        # A previous cleanup reaped the leader. Its PGID can now be reused.
        # Verify absence and known process identities without signalling that number.
        async with asyncio.timeout_at(deadline):
            while not tree.group_drained and has_live_members(pgid):
                await asyncio.sleep(0.01)
            await tree.wait_children()
        return process.returncode
    try:
        tree.observe()
    finally:
        try:
            async with asyncio.timeout_at(deadline):
                while True:
                    try:
                        kill_group(pgid)
                    except ProcessLookupError:
                        break
                    if not has_live_members(pgid):
                        break  # remaining zombies cannot execute or fork
                    await asyncio.sleep(0.01)
                tree.group_drained = True
        finally:
            try:
                tree.kill_children()
                async with asyncio.timeout_at(deadline):
                    await tree.wait_children()
            finally:
                # Reap only after the final signal. Never signal a numeric
                # PGID once the kernel can reuse our original leader PID.
                async with asyncio.timeout_at(deadline):
                    while process.poll() is None:
                        await asyncio.sleep(0.01)
    assert process.returncode is not None
    return process.returncode


async def wait_for_cleanup[T](completion: asyncio.Future[T]) -> T:
    """Retain ownership across repeated cancellation until cleanup settles."""
    cancelled: asyncio.CancelledError | None = None
    while not completion.done():
        try:
            await asyncio.shield(completion)
        except asyncio.CancelledError as exc:
            cancelled = exc
        except Exception:
            break
    if cancelled is not None:
        if not completion.cancelled():
            completion.exception()
        raise cancelled
    return completion.result()


@asynccontextmanager
async def _reap_posix_on_exit(
    process: subprocess.Popen[bytes],
    tree: DescendantTracker,
    kill_group: Callable[[int], None],
    has_live_members: Callable[[int], bool],
    watcher: asyncio.Task[None],
) -> AsyncIterator[None]:
    """Keep cancellation or a failing command primary until its group is reaped."""
    primary: BaseException | None = None
    try:
        yield
    except BaseException as exc:
        primary = exc

    watcher.cancel()
    from antigravity_proxy.agy.process_registry import reap_owned

    async def reap() -> None:
        await _stop_group(process, tree, kill_group, has_live_members)

    cleanup = asyncio.create_task(reap_owned(reap))
    try:
        await wait_for_cleanup(asyncio.gather(cleanup, watcher, return_exceptions=True))
    except asyncio.CancelledError as exc:
        if not isinstance(primary, asyncio.CancelledError):
            primary = exc

    if primary is not None:
        if (cleanup_error := cleanup.exception()) is not None:
            raise primary from cleanup_error
        raise primary
    cleanup.result()


if sys.platform != "win32":

    def _group_has_live_members(pgid: int) -> bool:
        for member in psutil.process_iter():
            with suppress(ProcessLookupError, psutil.NoSuchProcess):
                if (
                    os.getpgid(member.pid) == pgid
                    and member.status() != psutil.STATUS_ZOMBIE
                ):
                    return True
        return False

    async def _run_posix(
        argv: tuple[str, ...], env: dict[str, str], cwd: Path, timeout: float
    ) -> CommandResult:
        from antigravity_proxy.agy.process_registry import hold_cli_launch

        # asyncio's child watcher reaps an exited launcher before its helpers
        # necessarily close stdout. Own waitpid so PGID ownership spans cleanup.
        async with AsyncExitStack() as cleanup:
            async with hold_cli_launch():
                process = subprocess.Popen(
                    argv,
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    shell=False,
                )
                assert process.stdout is not None
                tree = DescendantTracker(psutil.Process(process.pid))
                watcher = asyncio.create_task(tree.watch())
                await cleanup.enter_async_context(
                    _reap_posix_on_exit(
                        process,
                        tree,
                        lambda pgid: os.killpg(pgid, signal.SIGKILL),
                        _group_has_live_members,
                        watcher,
                    )
                )
            transport = None
            try:
                async with asyncio.timeout(timeout):
                    reader = asyncio.StreamReader()
                    protocol = asyncio.StreamReaderProtocol(reader)
                    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
                        lambda: protocol, process.stdout
                    )
                    output = await _read_output(reader)
                    # A process can close stdout before it exits. Observe status
                    # without calling poll(), which would release our group identity.
                    while tree.root.status() != psutil.STATUS_ZOMBIE:
                        await asyncio.sleep(0.01)
            finally:
                if transport is not None:
                    transport.close()
                else:
                    process.stdout.close()
        assert process.returncode is not None
        return CommandResult(process.returncode, output)


async def run_process(
    argv: tuple[str, ...], *, env: dict[str, str], cwd: Path, timeout: float
) -> CommandResult:
    check_timeout(timeout)
    if not argv or not Path(argv[0]).is_absolute():
        raise ValueError("absolute executable required")
    if sys.platform != "win32":
        return await _run_posix(argv, env, cwd, timeout)
    else:
        async with open_windows_child(
            argv,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        ) as process:
            assert process.stdout is not None
            async with asyncio.timeout(timeout):
                output = await _read_output(process.stdout)
                return CommandResult(await process.wait(), output)
