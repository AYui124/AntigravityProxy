"""Bounded CLI subprocesses and platform-specific command construction."""

import asyncio
import math
import os
import signal
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from pathlib import Path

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
    import ctypes
    from ctypes import wintypes

    # Start suspended, attach to an unnamed job, then resume. A short-lived
    # parent cannot spawn an untracked descendant between launch and attachment.
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    def _win_function(name, restype, *argtypes):
        fn = getattr(_kernel, name)
        fn.argtypes = argtypes
        fn.restype = restype
        return fn

    _handle = wintypes.HANDLE
    _create_job = _win_function("CreateJobObjectW", _handle, _handle, wintypes.LPCWSTR)
    _open = _win_function(
        "OpenProcess", _handle, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD
    )
    _assign = _win_function("AssignProcessToJobObject", wintypes.BOOL, _handle, _handle)
    _terminate = _win_function(
        "TerminateJobObject", wintypes.BOOL, _handle, wintypes.UINT
    )
    _close = _win_function("CloseHandle", wintypes.BOOL, _handle)

    def _attach(pid: int) -> int:
        job = _create_job(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            process = _open(0x0100 | 0x0001, False, pid)  # SET_QUOTA | TERMINATE
            if not process:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not _assign(job, process):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                _close(process)
            psutil.Process(pid).resume()
            return job
        except BaseException:
            _terminate(job, 1)
            _close(job)
            raise


class DescendantTracker:
    """Keep psutil process identities even after their parent exits or reparents."""

    def __init__(self, root: psutil.Process):
        self.root = root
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
        finally:
            try:
                tree.kill_children()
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
    cleanup = asyncio.create_task(
        _stop_group(process, tree, kill_group, has_live_members)
    )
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
        # asyncio's child watcher reaps an exited launcher before its helpers
        # necessarily close stdout. Own waitpid so PGID ownership spans cleanup.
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
        async with _reap_posix_on_exit(
            process,
            tree,
            lambda pgid: os.killpg(pgid, signal.SIGKILL),
            _group_has_live_members,
            watcher,
        ):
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
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            creationflags=0x00000004,  # CREATE_SUSPENDED
        )
        reader = process.stdout
        assert reader is not None
        job = None
        try:
            job = _attach(process.pid)
            async with asyncio.timeout(timeout):
                output = await _read_output(reader)
                return CommandResult(await process.wait(), output)
        finally:
            if job is not None:
                try:
                    if not _terminate(job, 1):
                        raise ctypes.WinError(ctypes.get_last_error())
                finally:
                    _close(job)
            elif process.returncode is None:
                process.kill()
            # A full pipe can keep asyncio's process transport from completing.
            async with asyncio.timeout(5):
                while await reader.read(8192):
                    pass
                await process.wait()
