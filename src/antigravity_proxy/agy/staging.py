"""Create private, short-lived installer files before accepting downloaded bytes."""

import ctypes
import os
import re
import sys
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from uuid import uuid4

if sys.platform == "win32":
    from ctypes import wintypes

    _handle = wintypes.HANDLE
    _ptr = ctypes.c_void_p
    _out = ctypes.POINTER(_ptr)
    _dword = wintypes.DWORD
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _security = ctypes.WinDLL("advapi32", use_last_error=True)

    def _api(dll, name, result, *arguments):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = result, arguments
        return fn

    _token_info = _api(
        _security,
        "GetTokenInformation",
        wintypes.BOOL,
        _handle,
        _dword,
        _ptr,
        _dword,
        ctypes.POINTER(_dword),
    )
    _sid_text = _api(_security, "ConvertSidToStringSidW", wintypes.BOOL, _ptr, _out)
    _parse_sid = _api(
        _security, "ConvertStringSidToSidW", wintypes.BOOL, wintypes.LPCWSTR, _out
    )
    _parse_sd = _api(
        _security,
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        wintypes.BOOL,
        wintypes.LPCWSTR,
        _dword,
        _out,
        _ptr,
    )
    _read_sd = _api(
        _security,
        "GetSecurityInfo",
        _dword,
        _handle,
        _dword,
        _dword,
        _ptr,
        _ptr,
        _ptr,
        _ptr,
        _out,
    )
    _sd_text = _api(
        _security,
        "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        wintypes.BOOL,
        _ptr,
        _dword,
        _dword,
        _out,
        _ptr,
    )
    _free = _api(_kernel, "LocalFree", _ptr, _ptr)
    _mkdir = _api(_kernel, "CreateDirectoryW", wintypes.BOOL, wintypes.LPCWSTR, _ptr)
    _open = _api(
        _kernel,
        "CreateFileW",
        _handle,
        wintypes.LPCWSTR,
        _dword,
        _dword,
        _ptr,
        _dword,
        _dword,
        _handle,
    )
    _close = _api(_kernel, "CloseHandle", wintypes.BOOL, _handle)

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("length", _dword),
            ("descriptor", _ptr),
            ("inherit", wintypes.BOOL),
        ]

    def _current_sid() -> str:
        # GetCurrentProcessToken pseudo-handle and TOKEN_INFORMATION_CLASS.TokenUser.
        size = _dword()
        _token_info(-4, 1, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        if not _token_info(-4, 1, buffer, size.value, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        text = _ptr()
        if not _sid_text(ctypes.cast(buffer, _out)[0], ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text)
        finally:
            _free(text)

    def _create_directory(path: Path, sid: str) -> None:
        # Install a protected DACL atomically, even on Python patch releases
        # where mkdir(0700) does not set a Windows security descriptor.
        descriptor = _ptr()
        sddl = f"O:{sid}D:P(A;OICI;FA;;;{sid})"
        if not _parse_sd(sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attrs = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), descriptor, False
            )
            if not _mkdir(str(path), ctypes.byref(attrs)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _free(descriptor)

    def _verify_acl(
        handle: int, sid: str, directory: bool, *, current_user_only: bool = False
    ) -> None:
        descriptor, text = _ptr(), _ptr()
        # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
        error = _read_sd(handle, 1, 5, None, None, None, None, ctypes.byref(descriptor))
        if error:
            raise ctypes.WinError(error)
        try:
            if not _sd_text(descriptor, 1, 5, ctypes.byref(text), None):
                raise ctypes.WinError(ctypes.get_last_error())
            sddl = ctypes.wstring_at(text)
        finally:
            _free(text)
            _free(descriptor)
        _validate_sddl(sddl, sid, directory, current_user_only=current_user_only)

    def _numeric_sid(value: str) -> str:
        binary, text = _ptr(), _ptr()
        if not _parse_sid(value, ctypes.byref(binary)):
            raise PermissionError("invalid installer staging SID")
        try:
            if not _sid_text(binary, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            return ctypes.wstring_at(text)
        finally:
            _free(text)
            _free(binary)

    def _validate_sddl(
        sddl: str, sid: str, directory: bool, *, current_user_only: bool = False
    ) -> None:
        owner, _, dacl = sddl.partition("D:")
        authorized = {sid, "S-1-5-18", "S-1-5-32-544"}
        if _numeric_sid(owner.removeprefix("O:")) not in authorized or (
            directory and not dacl.startswith("P")
        ):
            raise PermissionError("installer staging owner or DACL is unsafe")
        aces = re.findall(r"\(([^()]*)\)", dacl)
        if not aces:
            raise PermissionError("installer staging DACL is missing")
        for ace in aces:
            kind, _, rights, _, _, trustee = ace.split(";")
            trustees = {sid} if current_user_only else authorized
            if kind != "A" or rights != "FA" or _numeric_sid(trustee) not in trustees:
                raise PermissionError("installer staging grants unexpected access")

    def _pin(stack: ExitStack, path: Path, sid: str, *, directory: bool) -> int:
        # READ_CONTROL + FILE_READ_DATA/FILE_LIST_DIRECTORY, share read/write only.
        # OPEN_EXISTING with BACKUP_SEMANTICS and OPEN_REPARSE_POINT.
        handle = _open(str(path), 0x20001, 3, None, 3, 0x02200000, None)
        if handle == _ptr(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        stack.callback(_close, handle)
        if path.is_symlink() or path.is_junction():
            raise PermissionError("installer staging cannot be a reparse point")
        _verify_acl(handle, sid, directory)
        return handle


@contextmanager
def installer_staging(parent: Path, suffix: str) -> Iterator[Path]:
    with ExitStack() as stack:
        if sys.platform == "win32":
            sid = _current_sid()
            directory = parent / ("install-" + uuid4().hex)
            _create_directory(directory, sid)
            stack.callback(directory.rmdir)
            _pin(stack, directory, sid, directory=True)
        else:
            directory = Path(
                stack.enter_context(tempfile.TemporaryDirectory(dir=parent))
            )
        fd, name = tempfile.mkstemp(suffix=suffix, dir=directory)
        os.close(fd)
        script = Path(name)
        stack.callback(script.unlink, missing_ok=True)
        if sys.platform == "win32":
            _pin(stack, script, sid, directory=False)
        yield script
