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


_linux_open_lock = Lock()
_linux_capture = local()
_OPEN = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, use_errno=True
)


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
def _linux_open_hook() -> Any:
    # SQLite's public version-3 Unix VFS API can observe the actual open(2)
    # it uses, with no private unixFile layout or pathname identity lookup.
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
    original_address = get_call(vfs, b"open")
    if not original_address:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    original = _OPEN(original_address)

    @_OPEN
    def observe(path: bytes, flags: int, mode: int) -> int:
        descriptor = original(path, flags, mode)
        capture = getattr(_linux_capture, "descriptors", None)
        if descriptor >= 0 and capture is not None:
            saved_errno = ctypes.get_errno()
            try:
                if (identity := _descriptor_id(descriptor)) is not None:
                    capture.append((descriptor, identity))
            except OSError:
                capture.append((descriptor, None))
            finally:
                ctypes.set_errno(saved_errno)
        return descriptor

    if set_call(vfs, b"open", ctypes.cast(observe, ctypes.c_void_p)) != 0:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    # The C callback remains installed. The cached reference owns its lifetime.
    return observe


def connect_linux(
    connect: Callable[[], sqlite3.Connection], expected: tuple[int, int]
) -> sqlite3.Connection:
    _require_supported_python()
    if sys.platform != "linux":
        raise SQLiteIdentityError("SQLite file identity unavailable")
    with _linux_open_lock:
        try:
            _linux_open_hook()
        except (AttributeError, OSError):
            raise SQLiteIdentityError("SQLite file identity unavailable") from None
        descriptors: list[tuple[int, tuple[int, int] | None]] = []
        _linux_capture.descriptors = descriptors
        try:
            connection = connect()
        finally:
            del _linux_capture.descriptors
        try:
            if len(descriptors) == 1:
                ((descriptor, captured),) = descriptors
                if captured == expected:
                    verify_sqlite_file(connection, expected, descriptor=descriptor)
                    return connection
            raise SQLiteIdentityError("SQLite file identity could not be verified")
        except (OSError, SQLiteIdentityError):
            connection.close()
            raise


def verify_sqlite_file(
    connection: sqlite3.Connection,
    expected: tuple[int, int],
    *,
    descriptor: int | None = None,
) -> None:
    _require_supported_python()
    if type(connection) is not sqlite3.Connection:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    if sys.platform == "linux":
        try:
            if descriptor is not None and _descriptor_id(descriptor) == expected:
                return
        except OSError:
            pass
        raise SQLiteIdentityError("SQLite file identity could not be verified")
    if sys.platform != "win32":
        raise SQLiteIdentityError("SQLite file identity unavailable")
    db = _ConnectionHead.from_address(id(connection)).db
    if not db:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    try:
        if _windows_file_id(_file_control(), db) == expected:
            return
    except (AttributeError, OSError):
        raise SQLiteIdentityError("SQLite file identity unavailable") from None
    raise SQLiteIdentityError("SQLite file identity could not be verified")
