"""Bounded CLI subprocesses and platform-specific command construction."""

import asyncio
import math
import os
import signal
import sys
from pathlib import Path

from antigravity_proxy.agy.types import CommandResult

MAX_TIMEOUT = 300
MAX_OUTPUT = 65536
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

    import psutil  # type: ignore[import-untyped]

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


async def run_process(
    argv: tuple[str, ...], *, env: dict[str, str], cwd: Path, timeout: float
) -> CommandResult:
    check_timeout(timeout)
    if not argv or not Path(argv[0]).is_absolute():
        raise ValueError("absolute executable required")
    process = await asyncio.create_subprocess_exec(
        *argv,
        cwd=cwd,
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        start_new_session=sys.platform != "win32",
        creationflags=0x00000004 if sys.platform == "win32" else 0,  # CREATE_SUSPENDED
    )
    reader = process.stdout
    assert reader is not None
    job = None
    try:
        if sys.platform == "win32":
            job = _attach(process.pid)
        async with asyncio.timeout(timeout):
            output = bytearray()
            while chunk := await reader.read(8192):
                if len(output) + len(chunk) > MAX_OUTPUT:
                    raise ValueError("CLI output limit exceeded")
                output.extend(chunk)
            code = await process.wait()
            return CommandResult(code, output.decode("utf-8", errors="replace"))
    finally:
        if sys.platform == "win32":
            if job is not None:
                try:
                    if not _terminate(job, 1):
                        raise ctypes.WinError(ctypes.get_last_error())
                finally:
                    _close(job)
            elif process.returncode is None:
                process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        # A full pipe can keep asyncio's process transport from completing.
        async with asyncio.timeout(5):
            while await reader.read(8192):
                pass
            await process.wait()
