"""Use-time path policy for the trusted workspace callbacks."""

import os
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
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
    import ctypes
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

    def _open_windows(
        path: Path, *, write: bool, new: bool, directory: bool, pin: bool = False
    ) -> int:
        access = 0x80 if directory else (0x40000000 if write else 0x80000000)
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
    flags = (os.O_WRONLY if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
    if new:
        flags |= os.O_CREAT | os.O_EXCL
    return os.open(path.name, flags, 0o600, dir_fd=parent)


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


def _rollback_creation(path: Path, parent: int, opened: os.stat_result) -> None:
    with suppress(FileNotFoundError):
        if sys.platform == "win32":
            # Directory handles keep the absolute path stable on Windows.
            if os.path.samestat(path.lstat(), opened):
                path.unlink()
        else:
            entry = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if os.path.samestat(entry, opened):
                os.unlink(path.name, dir_fd=parent)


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
        return operation == "write" and (mode == 0 or stat.S_ISREG(mode))

    def directory(self, path: str | Path | None) -> Path:
        location = self._inspect(self._workspace.path if path is None else path)
        if location.info is None or not stat.S_ISDIR(location.info.st_mode):
            raise _denied()
        return location.path

    @contextmanager
    def launch_directory(self, path: str | None) -> Iterator[Path]:
        target = self._workspace.path if path is None else path
        try:
            location = self._inspect(target)
            info = location.info
            if info is None or not stat.S_ISDIR(info.st_mode):
                raise _denied()
            directories = (*location.parents, (location.path, info))
            if sys.platform == "win32":
                # Pin the entire absolute lookup while CreateProcess uses it.
                ancestors = tuple(
                    (parent, parent.lstat())
                    for parent in reversed(self._workspace.root.parents)
                )
                directories = (*ancestors, *directories)
            with _hold_directories(directories, location.mount, pin=True) as fd:
                current = self._inspect(target)
                if not _same_parents(location, current) or not _same_entry(
                    info, current.info
                ):
                    raise _denied()
                if sys.platform == "win32":
                    yield location.path
                else:
                    # Popen changes cwd in the child before closing descriptors.
                    descriptor_dir = (
                        "/proc/self/fd" if sys.platform == "linux" else "/dev/fd"
                    )
                    pinned = Path(descriptor_dir) / str(fd)
                    if not os.path.samestat(pinned.stat(), info):
                        raise _denied()
                    yield pinned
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

            with _hold_directories(location.parents, location.mount) as parent:
                current = self._inspect(path)
                if not _same_parents(location, current) or not _same_entry(
                    existing, current.info
                ):
                    raise _denied()
                fd = _open_regular(
                    location.path, parent, write=write, new=existing is None
                )
                with ExitStack() as file:
                    file.callback(os.close, fd)
                    opened = os.fstat(fd)
                    try:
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
                        if existing is None:
                            if sys.platform == "win32":
                                file.close()
                            _rollback_creation(location.path, parent, opened)
                        raise
                    yield fd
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
