"""Windows process ownership. No DLL is opened before the first native operation."""

import ctypes as c
import os
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from threading import Lock

from antigravity_proxy.managed_proxy.types import ProxyError

U32 = c.c_uint32
U64 = c.c_uint64
HANDLE = c.c_void_p
SIZE = c.c_size_t


def function(library, name, result, *arguments):
    entry = getattr(library, name)
    entry.restype = result
    entry.argtypes = arguments
    return entry


def system_library(name):
    # LOAD_LIBRARY_SEARCH_SYSTEM32, independent of cwd and PATH.
    return getattr(c, "WinDLL")(name, use_last_error=True, winmode=0x800)


def system_directory() -> Path:
    dest = c.create_unicode_buffer(32768)
    size = function(
        system_library("kernel32"), "GetSystemDirectoryW", U32, c.c_wchar_p, U32
    )(dest, len(dest))
    if not 0 < size < len(dest) or not Path(dest.value).is_absolute():
        raise ProxyError("proxy_helper_invalid")
    return Path(dest.value)


class _Limits(c.Structure):
    _fields_ = [
        ("times", U64 * 2),
        ("flags", U32),
        ("minimum", SIZE),
        ("maximum", SIZE),
        ("active", U32),
        ("affinity", SIZE),
        ("priority", U32),
        ("schedule", U32),
    ]


class _ExtendedLimits(c.Structure):
    _fields_ = [("limits", _Limits), ("io", U64 * 6), ("memory", SIZE * 4)]


class _Accounting(c.Structure):
    _fields_ = [
        ("times", U64 * 4),
        ("faults", U32),
        ("total", U32),
        ("active", U32),
        ("terminated", U32),
    ]


class _Startup(c.Structure):
    _fields_ = [
        ("cb", U32),
        ("strings", HANDLE * 3),
        ("placement", U32 * 7),
        ("flags", U32),
        ("show", c.c_uint16),
        ("size", c.c_uint16),
        ("reserved", HANDLE),
        ("stdio", HANDLE * 3),
        ("attributes", HANDLE),
    ]


class _ProcessInfo(c.Structure):
    _fields_ = [("process", HANDLE), ("thread", HANDLE), ("pid", U32), ("tid", U32)]


class WindowsJob:
    def __init__(self, kernel, job, process):
        self._lock = Lock()
        self._kernel = kernel
        self._job = job
        self._process = process
        self._code: int | None = None

    @staticmethod
    def _create_job(kernel, resources: ExitStack):
        close = function(kernel, "CloseHandle", c.c_int, HANDLE)
        job = function(kernel, "CreateJobObjectW", HANDLE, HANDLE, c.c_wchar_p)(
            None, None
        )
        if not job:
            raise ProxyError("proxy_tun_failed")
        resources.callback(close, job)
        limits = _ExtendedLimits()
        limits.limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not function(
            kernel, "SetInformationJobObject", c.c_int, HANDLE, U32, HANDLE, U32
        )(job, 9, c.byref(limits), c.sizeof(limits)):
            raise ProxyError("proxy_tun_failed")
        return job

    @classmethod
    def attach_suspended(cls, pid: int) -> "WindowsJob":
        """Claim the suspended CLI child before its first instruction can execute."""
        import psutil  # type: ignore[import-untyped]

        kernel = system_library("kernel32")
        close = function(kernel, "CloseHandle", c.c_int, HANDLE)
        with ExitStack() as resources:
            job = cls._create_job(kernel, resources)
            # SYNCHRONIZE, QUERY_LIMITED_INFORMATION, SET_QUOTA, TERMINATE.
            process = function(kernel, "OpenProcess", HANDLE, U32, c.c_int, U32)(
                0x101101, False, pid
            )
            if not process:
                raise ProxyError("proxy_tun_failed")
            resources.callback(close, process)
            if not function(
                kernel, "AssignProcessToJobObject", c.c_int, HANDLE, HANDLE
            )(job, process):
                raise ProxyError("proxy_tun_failed")
            psutil.Process(pid).resume()
            owner = cls(kernel, job, process)
            resources.pop_all()
            return owner

    @classmethod
    def launch(cls, executable: Path, arguments: list[str]) -> "WindowsJob":
        if not executable.is_absolute():
            raise ProxyError("proxy_helper_invalid")
        kernel = system_library("kernel32")
        close = function(kernel, "CloseHandle", c.c_int, HANDLE)
        with ExitStack() as resources, ExitStack() as temporary:
            job = cls._create_job(kernel, resources)
            size = SIZE()
            initialize = function(
                kernel,
                "InitializeProcThreadAttributeList",
                c.c_int,
                HANDLE,
                U32,
                U32,
                c.POINTER(SIZE),
            )
            initialize(None, 1, 0, c.byref(size))
            attributes = c.create_string_buffer(size.value)
            if not initialize(attributes, 1, 0, c.byref(size)):
                raise ProxyError("proxy_tun_failed")
            temporary.callback(
                function(kernel, "DeleteProcThreadAttributeList", None, HANDLE),
                attributes,
            )
            # PROC_THREAD_ATTRIBUTE_JOB_LIST associates atomically during creation.
            # Even abrupt supervisor exit between CreateProcess and return kills it.
            handles = (HANDLE * 1)(job)
            if not function(
                kernel,
                "UpdateProcThreadAttribute",
                c.c_int,
                HANDLE,
                U32,
                SIZE,
                HANDLE,
                SIZE,
                HANDLE,
                HANDLE,
            )(attributes, 0, 0x2000D, handles, c.sizeof(handles), None, None):
                raise ProxyError("proxy_tun_failed")
            startup = _Startup()
            startup.cb = c.sizeof(startup)
            startup.flags = 0x100  # STARTF_USESTDHANDLES; no inherited streams
            startup.attributes = c.cast(attributes, HANDLE)
            process = _ProcessInfo()
            command = c.create_unicode_buffer(
                subprocess.list2cmdline([os.fspath(executable), *arguments])
            )
            system = system_directory()
            environment = c.create_unicode_buffer(
                f"PATH={system}\0SystemRoot={system.parent}\0"
            )
            if not function(
                kernel,
                "CreateProcessW",
                c.c_int,
                c.c_wchar_p,
                c.c_wchar_p,
                HANDLE,
                HANDLE,
                c.c_int,
                U32,
                HANDLE,
                c.c_wchar_p,
                c.POINTER(_Startup),
                c.POINTER(_ProcessInfo),
            )(
                str(executable),
                command,
                None,
                None,
                False,
                0x08080400,  # CREATE_NO_WINDOW | EXTENDED_STARTUPINFO | UNICODE_ENV
                environment,
                str(executable.parent),
                c.byref(startup),
                c.byref(process),
            ):
                raise ProxyError("proxy_tun_failed")
            temporary.callback(close, process.thread)
            resources.callback(close, process.process)
            owner = cls(kernel, job, process.process)
            resources.pop_all()
            return owner

    def _exit_code(self) -> int | None:
        wait = function(self._kernel, "WaitForSingleObject", U32, HANDLE, U32)
        result = wait(self._process, 0)
        if result == 258:  # WAIT_TIMEOUT
            return None
        code = U32()
        if result or not function(
            self._kernel, "GetExitCodeProcess", c.c_int, HANDLE, c.POINTER(U32)
        )(self._process, c.byref(code)):
            raise ProxyError("proxy_tun_failed")
        return code.value

    def poll(self) -> int | None:
        with self._lock:
            return self._exit_code() if self._process else self._code

    def terminate(self) -> None:
        with self._lock, ExitStack() as wait_handles:
            if not self._job:
                return
            query = function(
                self._kernel,
                "QueryInformationJobObject",
                c.c_int,
                HANDLE,
                U32,
                HANDLE,
                U32,
                HANDLE,
            )
            close = function(self._kernel, "CloseHandle", c.c_int, HANDLE)
            capacity = 16
            while True:
                pids = c.create_string_buffer(8 + capacity * c.sizeof(SIZE))
                if query(self._job, 3, pids, c.sizeof(pids), None):
                    count = U32.from_buffer(pids, 4).value
                    break
                if getattr(c, "get_last_error")() != 234 or capacity >= 65536:
                    raise ProxyError("proxy_tun_failed")
                capacity *= 2
            open_process = function(
                self._kernel, "OpenProcess", HANDLE, U32, c.c_int, U32
            )
            members = []
            for pid in (SIZE * count).from_buffer(pids, 8):
                member = open_process(0x100000, False, pid)  # SYNCHRONIZE
                if member:
                    wait_handles.callback(close, member)
                    members.append(member)
                elif getattr(c, "get_last_error")() != 87:  # already exited
                    raise ProxyError("proxy_tun_failed")
            if not function(self._kernel, "TerminateJobObject", c.c_int, HANDLE, U32)(
                self._job, 1
            ):
                raise ProxyError("proxy_tun_failed")
            accounting = _Accounting()
            deadline = time.monotonic() + 5
            wait = function(self._kernel, "WaitForSingleObject", U32, HANDLE, U32)
            for member in members:
                if wait(member, max(0, int((deadline - time.monotonic()) * 1000))):
                    raise ProxyError("proxy_tun_failed")
            while True:
                if not query(
                    self._job, 1, c.byref(accounting), c.sizeof(accounting), None
                ):
                    raise ProxyError("proxy_tun_failed")
                if accounting.active == 0:
                    break
                if time.monotonic() >= deadline:
                    raise ProxyError("proxy_tun_failed")
                time.sleep(0.02)
            self._code = self._exit_code()
            if self._code is None:
                raise ProxyError("proxy_tun_failed")
            close(self._process)
            close(self._job)
            self._job = self._process = None
