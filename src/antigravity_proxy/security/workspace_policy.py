"""Use-time path policy for the trusted workspace callbacks."""

import ctypes
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePath, PureWindowsPath

from antigravity_proxy.services.resources import ResourceError
from antigravity_proxy.services.workspaces import (
    ResolvedWorkspace,
    descriptor_mount_id,
    revalidate_workspace,
)

MAX_PATH_BYTES = 4096
MAX_PATH_COMPONENTS = 128


def _denied() -> ResourceError:
    return ResourceError("workspace_denied", 403)


def _relative_parts(path: PurePath, root: PurePath) -> tuple[str, ...]:
    # WindowsPath.relative_to folds case even in case-sensitive directories.
    # Only the drive letter is unambiguously case-insensitive.
    if isinstance(path, PureWindowsPath):
        if path.anchor and (
            not path.is_absolute()
            or len(path.drive) != 2
            or path.drive.upper() != root.drive.upper()
        ):
            raise _denied()
        if any(
            part.endswith((" ", "."))
            or any(char in '<>:"|?*' or ord(char) < 32 for char in part)
            or PureWindowsPath(part).is_reserved()
            for part in path.parts[bool(path.anchor) :]
        ):
            raise _denied()

    if path.anchor:
        start = int(isinstance(path, PureWindowsPath))
        if path.parts[start : len(root.parts)] != root.parts[start:]:
            raise _denied()
        parts = path.parts[len(root.parts) :]
    else:
        parts = path.parts
    if ".." in parts or len(parts) > MAX_PATH_COMPONENTS:
        raise _denied()
    return parts


def _ordinary(info: os.stat_result) -> bool:
    return not (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _path_mount_id(path: Path) -> bytes | None:
    if sys.platform == "linux":
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            return descriptor_mount_id(fd)
        finally:
            os.close(fd)
    return None


if sys.platform == "win32":
    import msvcrt
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_file = _kernel.CreateFileW
    _create_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    _create_file.restype = wintypes.HANDLE
    _close_handle = _kernel.CloseHandle
    _close_handle.argtypes = (wintypes.HANDLE,)
    _close_handle.restype = wintypes.BOOL
    _set_file_information = _kernel.SetFileInformationByHandle
    _set_file_information.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    _set_file_information.restype = wintypes.BOOL

    def _open_windows(
        path: Path, *, write: bool, new: bool, directory: bool, pin: bool = False
    ) -> int:
        access = 0x80 if directory else (0x40000000 if write else 0x80000000)
        if new:
            access |= 0x00010000  # DELETE for handle-bound rollback
        flags = 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
        if directory:
            flags |= 0x02000000  # FILE_FLAG_BACKUP_SEMANTICS
        handle = _create_file(
            str(path),
            access,
            # Deny delete/rename and, during launch, writes to directory metadata.
            0x01 if pin else 0x03,  # FILE_SHARE_READ or READ | WRITE
            None,
            1 if new else 3,  # CREATE_NEW or OPEN_EXISTING (neither truncates)
            flags,
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(
                handle, (os.O_WRONLY if write else os.O_RDONLY) | os.O_BINARY
            )
        except BaseException:
            _close_handle(handle)
            raise

    def _discard_created_windows(fd: int) -> None:
        delete_file = ctypes.c_ubyte(1)  # FILE_DISPOSITION_INFO.DeleteFile
        if not _set_file_information(
            msvcrt.get_osfhandle(fd),
            4,
            ctypes.byref(delete_file),
            ctypes.sizeof(delete_file),
        ):
            raise ctypes.WinError(ctypes.get_last_error())


if sys.platform == "linux":

    class _OpenHow(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint64),
            ("mode", ctypes.c_uint64),
            ("resolve", ctypes.c_uint64),
        ]

    _syscall = ctypes.CDLL(None, use_errno=True).syscall
    _syscall.restype = ctypes.c_long

    def _create_beneath(root: int, path: Path) -> int:
        # These Linux ABIs use the common openat2 syscall number. Unknown
        # ABIs and kernels without openat2 fail closed.
        machine = os.uname().machine
        if machine not in {
            "x86_64",
            "aarch64",
            "armv7l",
            "i686",
            "ppc64le",
            "riscv64",
            "s390x",
        } or (machine == "x86_64" and ctypes.sizeof(ctypes.c_void_p) != 8):
            raise _denied()
        # RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV
        how = _OpenHow(
            os.O_WRONLY | os.O_CLOEXEC | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            0x08 | 0x04 | 0x01,
        )
        fd = _syscall(
            ctypes.c_long(437),
            ctypes.c_int(root),
            ctypes.c_char_p(os.fsencode(path)),
            ctypes.byref(how),
            ctypes.c_size_t(ctypes.sizeof(how)),
        )
        if fd < 0:
            raise OSError(ctypes.get_errno(), "Could not create workspace file")
        return int(fd)


def _open_directory(path: Path, parent: int | None, *, pin: bool) -> int:
    if sys.platform == "win32":
        return _open_windows(path, write=False, new=False, directory=True, pin=pin)
    return os.open(
        path if parent is None else path.name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        dir_fd=parent,
    )


def _open_regular(path: Path, parent: int, *, write: bool, new: bool) -> int:
    if sys.platform == "win32":
        return _open_windows(path, write=write, new=new, directory=False)
    if new:
        raise _denied()
    flags = (os.O_WRONLY if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
    return os.open(path.name, flags, dir_fd=parent)


@dataclass(frozen=True, repr=False)
class _Location:
    path: Path
    info: os.stat_result | None
    parents: tuple[tuple[Path, os.stat_result], ...]
    mount: bytes | None


@contextmanager
def _hold_directories(
    directories: tuple[tuple[Path, os.stat_result], ...],
    mount: bytes | None,
    *,
    pin: bool = False,
) -> Iterator[int]:
    with ExitStack() as handles:
        parent = None
        for directory, expected in directories:
            child = _open_directory(directory, parent, pin=pin)
            handles.callback(os.close, child)
            actual = os.fstat(child)
            if (
                not _ordinary(actual)
                or not stat.S_ISDIR(actual.st_mode)
                or not os.path.samestat(expected, actual)
                or descriptor_mount_id(child) != mount
            ):
                raise _denied()
            parent = child
        assert parent is not None
        yield parent


def _absolute_directories(
    root: Path, directories: tuple[tuple[Path, os.stat_result], ...]
) -> tuple[tuple[Path, os.stat_result], ...]:
    ancestors = tuple((parent, parent.lstat()) for parent in reversed(root.parents))
    return (*ancestors, *directories)


class WorkspacePolicy:
    def __init__(self, workspace: ResolvedWorkspace):
        self._workspace = workspace

    def _inspect(self, path: str | Path) -> _Location:
        try:
            value = str(path)
            if (
                not value
                or "\0" in value
                or len(value) > MAX_PATH_BYTES
                or len(value.encode()) > MAX_PATH_BYTES
            ):
                raise _denied()
            selected = revalidate_workspace(self._workspace)
            root = self._workspace.root
            candidate = Path(value)
            parts = _relative_parts(candidate, root)
            if not candidate.is_absolute():
                parts = selected.parts[len(root.parts) :] + parts
            current = root
            info = root_info = root.lstat()
            if not _ordinary(root_info) or not stat.S_ISDIR(root_info.st_mode):
                raise _denied()
            mount = _path_mount_id(root)
            if (
                root_info.st_dev,
                root_info.st_ino,
                mount,
            ) != self._workspace.root_identity:
                raise _denied()
            if selected.lstat().st_dev != root_info.st_dev or (
                selected != root and _path_mount_id(selected) != mount
            ):
                raise _denied()
            parents = []
            for index, piece in enumerate(parts):
                if not stat.S_ISDIR(info.st_mode):
                    raise _denied()
                parents.append((current, info))
                current /= piece
                try:
                    info = current.lstat()
                except FileNotFoundError:
                    if index != len(parts) - 1:
                        raise _denied() from None
                    return _Location(current, None, tuple(parents), mount)
                if (
                    not _ordinary(info)
                    or info.st_dev != root_info.st_dev
                    or current.resolve(strict=True).parts != current.parts
                    or _path_mount_id(current) != mount
                    or (os.name != "nt" and current.is_mount())
                ):
                    raise _denied()
            return _Location(current, info, tuple(parents), mount)
        except (OSError, ValueError, RuntimeError):
            raise _denied() from None

    def resolve(self, path: str | Path) -> Path:
        """Resolve an existing path, or a new leaf in an existing directory."""
        return self._inspect(path).path

    def allows(self, path: str | Path, operation: str) -> bool:
        try:
            location = self._inspect(path)
        except ResourceError:
            return False
        mode = location.info.st_mode if location.info is not None else 0
        if operation == "terminal":
            return stat.S_ISDIR(mode)
        if operation == "search":
            return stat.S_ISDIR(mode) or stat.S_ISREG(mode)
        if operation == "read":
            return stat.S_ISREG(mode)
        return operation == "write" and (
            stat.S_ISREG(mode) or (mode == 0 and sys.platform in {"win32", "linux"})
        )

    def directory(self, path: str | Path | None) -> Path:
        location = self._inspect(self._workspace.path if path is None else path)
        if location.info is None or not stat.S_ISDIR(location.info.st_mode):
            raise _denied()
        return location.path

    @contextmanager
    def launch_directory(self, path: str | None) -> Iterator[Path | int]:
        target = self._workspace.path if path is None else path
        try:
            location = self._inspect(target)
            info = location.info
            if info is None or not stat.S_ISDIR(info.st_mode):
                raise _denied()
            directories = (*location.parents, (location.path, info))
            if sys.platform == "win32":
                # Pin the entire absolute lookup while CreateProcess uses it.
                directories = _absolute_directories(self._workspace.root, directories)
            with _hold_directories(directories, location.mount, pin=True) as fd:
                current = self._inspect(target)
                if not _same_parents(location, current) or not _same_entry(
                    info, current.info
                ):
                    raise _denied()
                yield location.path if sys.platform == "win32" else fd
        except (OSError, ValueError, RuntimeError):
            raise _denied() from None

    @contextmanager
    def open_file(self, path: str, *, write: bool = False) -> Iterator[int]:
        """Open a regular file without following a replaced final symlink."""
        try:
            location = self._inspect(path)
            existing = location.info
            if (
                not location.parents
                or (existing is None and not write)
                or (existing is not None and not stat.S_ISREG(existing.st_mode))
            ):
                raise _denied()

            if existing is None and sys.platform == "linux":
                # Rooted kernel lookup is the authorization-and-create operation.
                # No post-create pathname probe or pathname rollback is needed.
                with _hold_directories(location.parents[:1], location.mount) as root:
                    identity = os.fstat(root)
                    if (
                        identity.st_dev,
                        identity.st_ino,
                        descriptor_mount_id(root),
                    ) != self._workspace.root_identity:
                        raise _denied()
                    fd = _create_beneath(
                        root, location.path.relative_to(self._workspace.root)
                    )
                    try:
                        yield fd
                    finally:
                        os.close(fd)
                return

            creating_on_windows = existing is None and sys.platform == "win32"
            if existing is None and not creating_on_windows:
                raise _denied()
            parents = location.parents
            if creating_on_windows:
                parents = _absolute_directories(self._workspace.root, parents)
            with _hold_directories(
                parents, location.mount, pin=creating_on_windows
            ) as parent:
                current = self._inspect(path)
                if not _same_parents(location, current) or not _same_entry(
                    existing, current.info
                ):
                    raise _denied()
                fd = _open_regular(
                    location.path, parent, write=write, new=existing is None
                )
                try:
                    try:
                        opened = os.fstat(fd)
                        current = self._inspect(path)
                        if (
                            not _ordinary(opened)
                            or not stat.S_ISREG(opened.st_mode)
                            or not _same_parents(location, current)
                            or not _same_entry(opened, current.info)
                            or (
                                existing is not None
                                and not os.path.samestat(opened, existing)
                            )
                            or descriptor_mount_id(fd) != location.mount
                        ):
                            raise _denied()
                    except BaseException:
                        if sys.platform == "win32" and creating_on_windows:
                            _discard_created_windows(fd)
                        raise
                    yield fd
                finally:
                    os.close(fd)
        except (OSError, ValueError, RuntimeError):
            raise _denied() from None


def _same_entry(before: os.stat_result | None, after: os.stat_result | None) -> bool:
    if before is None or after is None:
        return before is after
    return os.path.samestat(before, after)


def _same_parents(before: _Location, after: _Location) -> bool:
    return (
        before.path.parts == after.path.parts
        and before.mount == after.mount
        and len(before.parents) == len(after.parents)
        and all(
            os.path.samestat(old, new)
            for (_, old), (_, new) in zip(before.parents, after.parents, strict=True)
        )
    )
