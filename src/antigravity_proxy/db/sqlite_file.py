"""Check the SQLite main file through its open handle on CPython 3.12."""

import _sqlite3
import ctypes
import sqlite3
import sys
from functools import cache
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


@cache
def _windows_kernel() -> Any:
    if sys.platform == "win32":
        return ctypes.WinDLL("kernel32", winmode=0x800)
    raise SQLiteIdentityError("SQLite file identity unavailable")


@cache
def _file_control() -> Any:
    if sys.platform == "win32":
        # Inspect the SQLite DLL already loaded by CPython.
        module_handle = _windows_kernel().GetModuleHandleW
        module_handle.argtypes = [ctypes.c_wchar_p]
        module_handle.restype = ctypes.c_void_p
        module = module_handle("sqlite3.dll")
        if not module:
            raise SQLiteIdentityError("SQLite file identity unavailable")
        library = ctypes.CDLL("sqlite3.dll", handle=module)
    elif sys.platform == "linux":
        # dlsym on the Python extension also searches its SQLite dependency.
        library = ctypes.CDLL(_sqlite3.__file__)
    else:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    control = library.sqlite3_file_control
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


def verify_sqlite_file(
    connection: sqlite3.Connection, expected: tuple[int, int]
) -> None:
    if (
        sys.implementation.name != "cpython"
        or sys.version_info[:2] != (3, 12)
        or hasattr(sys, "getobjects")
        or type(connection) is not sqlite3.Connection
    ):
        raise SQLiteIdentityError("SQLite file identity unavailable")
    db = _ConnectionHead.from_address(id(connection)).db
    if not db:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    try:
        control = _file_control()
        if sys.platform == "win32":
            if _windows_file_id(control, db) == expected:
                return
        else:
            # SQLITE_FCNTL_HAS_MOVED asks the unix VFS to check the inode it
            # captured from the actual open descriptor against its filename.
            moved = ctypes.c_int(-1)
            if control(db, b"main", 20, ctypes.byref(moved)) == 0 and moved.value == 0:
                return
    except (AttributeError, OSError):
        raise SQLiteIdentityError("SQLite file identity unavailable") from None
    raise SQLiteIdentityError("SQLite file identity could not be verified")
