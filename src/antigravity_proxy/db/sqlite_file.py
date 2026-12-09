"""Check the SQLite main file through its open handle on CPython 3.12."""

import _sqlite3
import ctypes
import os
import sqlite3
import stat
import sys
from collections.abc import Callable
from functools import cache
from threading import Lock, local
from typing import Any


class SQLiteIdentityError(RuntimeError):
    pass


class _ConnectionHead(ctypes.Structure):
    # CPython 3.12 Modules/_sqlite/connection.h. The stdlib connection has
    # no Python API for sqlite3_file_control or for the open file handle.
    _fields_ = [
        ("refcount", ctypes.c_ssize_t),
        ("type", ctypes.c_void_p),
        ("db", ctypes.c_void_p),
    ]


class _WindowsFileId(ctypes.Structure):
    _fields_ = [("volume", ctypes.c_uint64), ("identifier", ctypes.c_ubyte * 16)]


class _SQLiteVFS(ctypes.Structure):
    # Public sqlite3_vfs ABI. Only the Unix VFS syscall accessors are used.
    _fields_ = [
        ("version", ctypes.c_int),
        ("file_size", ctypes.c_int),
        ("max_path", ctypes.c_int),
        ("next", ctypes.c_void_p),
        ("name", ctypes.c_char_p),
        ("app_data", ctypes.c_void_p),
        ("v1_methods", ctypes.c_void_p * 12),
        ("current_time_int64", ctypes.c_void_p),
        ("set_system_call", ctypes.c_void_p),
        ("get_system_call", ctypes.c_void_p),
    ]


class _SQLiteFileMethods(ctypes.Structure):
    # Initial members of the public sqlite3_io_methods ABI.
    _fields_ = [
        ("version", ctypes.c_int),
        ("methods_before_size", ctypes.c_void_p * 5),
        ("file_size", ctypes.c_void_p),
    ]


class _SQLiteFile(ctypes.Structure):
    _fields_ = [("methods", ctypes.POINTER(_SQLiteFileMethods))]


_linux_hook_lock = Lock()
_linux_capture = local()
_FSTAT = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_void_p, use_errno=True)


@cache
def _windows_kernel() -> Any:
    if sys.platform == "win32":
        return ctypes.WinDLL("kernel32", winmode=0x800)
    raise SQLiteIdentityError("SQLite file identity unavailable")


@cache
def _sqlite_library() -> Any:
    if sys.platform == "win32":
        # Inspect the SQLite DLL already loaded by CPython.
        module_handle = _windows_kernel().GetModuleHandleW
        module_handle.argtypes = [ctypes.c_wchar_p]
        module_handle.restype = ctypes.c_void_p
        module = module_handle("sqlite3.dll")
        if not module:
            raise SQLiteIdentityError("SQLite file identity unavailable")
        return ctypes.CDLL("sqlite3.dll", handle=module)
    if sys.platform == "linux":
        # dlsym on the Python extension also searches its SQLite dependency.
        return ctypes.CDLL(_sqlite3.__file__)
    raise SQLiteIdentityError("SQLite file identity unavailable")


@cache
def _file_control() -> Any:
    control = _sqlite_library().sqlite3_file_control
    control.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    control.restype = ctypes.c_int
    return control


def _windows_file_id(control: Any, db: int) -> tuple[int, int]:
    handle = ctypes.c_void_p()
    # SQLITE_FCNTL_WIN32_GET_HANDLE returns SQLite's borrowed Win32 HANDLE.
    if control(db, b"main", 29, ctypes.byref(handle)) != 0 or not handle.value:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    get_id = _windows_kernel().GetFileInformationByHandleEx
    get_id.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    get_id.restype = ctypes.c_int
    identity = _WindowsFileId()
    if not get_id(handle, 18, ctypes.byref(identity), ctypes.sizeof(identity)):
        raise SQLiteIdentityError("SQLite file identity unavailable")
    return identity.volume, int.from_bytes(bytes(identity.identifier), "little")


def _require_supported_python() -> None:
    if (
        sys.implementation.name != "cpython"
        or sys.version_info[:2] != (3, 12)
        or hasattr(sys, "getobjects")
    ):
        raise SQLiteIdentityError("SQLite file identity unavailable")


def _descriptor_id(descriptor: int) -> tuple[int, int] | None:
    info = os.fstat(descriptor)
    if stat.S_ISREG(info.st_mode) and info.st_ino:
        return info.st_dev, info.st_ino
    return None


@cache
def _linux_fstat_hook() -> Any:
    # Observe fstat(2) on the particular sqlite3_file selected by SQLite.
    find = _sqlite_library().sqlite3_vfs_find
    find.argtypes = [ctypes.c_char_p]
    find.restype = ctypes.POINTER(_SQLiteVFS)
    vfs = find(None)
    if not vfs or vfs.contents.version < 3 or vfs.contents.name != b"unix":
        raise SQLiteIdentityError("SQLite file identity unavailable")
    get_address = vfs.contents.get_system_call
    set_address = vfs.contents.set_system_call
    if not get_address or not set_address:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    get_call = ctypes.CFUNCTYPE(
        ctypes.c_void_p, ctypes.POINTER(_SQLiteVFS), ctypes.c_char_p
    )(get_address)
    set_call = ctypes.CFUNCTYPE(
        ctypes.c_int, ctypes.POINTER(_SQLiteVFS), ctypes.c_char_p, ctypes.c_void_p
    )(set_address)
    original_address = get_call(vfs, b"fstat")
    if not original_address:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    original = _FSTAT(original_address)

    @_FSTAT
    def observe(descriptor: int, buffer: int) -> int:
        result = original(descriptor, buffer)
        capture = getattr(_linux_capture, "descriptors", None)
        if result == 0 and capture is not None:
            capture.append(descriptor)
        return result

    if set_call(vfs, b"fstat", ctypes.cast(observe, ctypes.c_void_p)) != 0:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    # The C callback remains installed. The cached reference owns its lifetime.
    return observe


def _verify_descriptors(descriptors: list[int], expected: tuple[int, int]) -> None:
    try:
        if len(descriptors) == 1 and _descriptor_id(descriptors[0]) == expected:
            return
    except OSError:
        pass
    raise SQLiteIdentityError("SQLite file identity could not be verified")


def _verify_linux_file(control: Any, db: int, expected: tuple[int, int]) -> None:
    file = ctypes.POINTER(_SQLiteFile)()
    # SQLITE_FCNTL_FILE_POINTER returns the public sqlite3_file for main.
    if control(db, b"main", 7, ctypes.byref(file)) != 0 or not file:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    methods = file.contents.methods
    if not methods or not methods.contents.file_size:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    file_size = ctypes.CFUNCTYPE(
        ctypes.c_int, ctypes.POINTER(_SQLiteFile), ctypes.POINTER(ctypes.c_int64)
    )(methods.contents.file_size)
    with _linux_hook_lock:
        _linux_fstat_hook()
    descriptors: list[int] = []
    _linux_capture.descriptors = descriptors
    try:
        # Unix xFileSize calls fstat on the fd it actually uses, including
        # an fd reused from SQLite's parked-descriptor list.
        if file_size(file, ctypes.byref(ctypes.c_int64())) != 0:
            raise SQLiteIdentityError("SQLite file identity unavailable")
    finally:
        del _linux_capture.descriptors
    _verify_descriptors(descriptors, expected)


def connect_linux(
    connect: Callable[[], sqlite3.Connection], expected: tuple[int, int]
) -> sqlite3.Connection:
    _require_supported_python()
    if sys.platform != "linux":
        raise SQLiteIdentityError("SQLite file identity unavailable")
    connection = connect()
    try:
        verify_sqlite_file(connection, expected)
    except SQLiteIdentityError:
        connection.close()
        raise
    return connection


def verify_sqlite_file(
    connection: sqlite3.Connection,
    expected: tuple[int, int],
) -> None:
    _require_supported_python()
    if type(connection) is not sqlite3.Connection:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    db = _ConnectionHead.from_address(id(connection)).db
    if not db:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    try:
        if sys.platform == "linux":
            _verify_linux_file(_file_control(), db, expected)
            return
        if (
            sys.platform == "win32"
            and _windows_file_id(_file_control(), db) == expected
        ):
            return
    except (AttributeError, OSError):
        raise SQLiteIdentityError("SQLite file identity unavailable") from None
    raise SQLiteIdentityError("SQLite file identity could not be verified")
