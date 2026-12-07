import os
import stat
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager
from pathlib import Path

from antigravity_proxy.managed_proxy.sing_box import SecretDocument
from antigravity_proxy.managed_proxy.types import ProxyError


class PrivateRuntimeFiles:
    def __init__(self, directory: Path):
        self.directory = directory
        self._pending = directory / "config.pending"
        self._published = directory / "config.json"

    @contextmanager
    def _lease(self) -> Iterator[None]:
        # A process crash releases the OS lock. Keep the lock file across launches
        # so a waiting process can never acquire a different inode at the same path.
        with ExitStack() as stack:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    from antigravity_proxy.agy import staging

                    sid = staging._current_sid()
                    try:
                        staging._create_directory(self.directory, sid)
                    except FileExistsError:
                        pass
                    handle = staging._pin(stack, self.directory, sid, directory=True)
                    staging._verify_acl(handle, sid, True, current_user_only=True)
                else:
                    self.directory.mkdir(mode=0o700, exist_ok=True)
                    info = self.directory.lstat()
                    if not (
                        stat.S_ISDIR(info.st_mode)
                        and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o700
                    ):
                        raise PermissionError
                flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                lock_path = self.directory / "config.lock"
                if sys.platform == "win32" and os.path.lexists(lock_path):
                    if (
                        lock_path.lstat().st_file_attributes
                        & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    ):
                        raise PermissionError
                fd = os.open(lock_path, flags, 0o600)
                stack.callback(os.close, fd)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PermissionError
                if sys.platform == "win32":
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (OSError, ValueError):
                raise ProxyError("proxy_helper_invalid") from None
            yield

    def _clear(self) -> None:
        self._pending.unlink(missing_ok=True)
        self._published.unlink(missing_ok=True)

    def cleanup_stale(self) -> None:
        with self._lease():
            self._clear()

    @asynccontextmanager
    async def write_config(self, document: SecretDocument) -> AsyncIterator[Path]:
        with self._lease():
            self._clear()
            try:
                flags = (
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
                )
                with os.fdopen(os.open(self._pending, flags, 0o600), "wb") as output:
                    if sys.platform == "win32":
                        import msvcrt

                        from antigravity_proxy.agy import staging

                        staging._verify_acl(
                            msvcrt.get_osfhandle(output.fileno()),
                            staging._current_sid(),
                            False,
                            current_user_only=True,
                        )
                    output.write(document.to_bytes())
                os.replace(self._pending, self._published)
                # The launcher's async-with body ends as soon as the helper is ready.
                yield self._published
            finally:
                self._clear()
