from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from antigravity_proxy.settings import Settings


def frozen_root() -> Path | None:
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return None


def ensure_private_data_dir(data_dir: Path) -> None:
    directory = data_dir.expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sys.platform != "win32":
        # Pin the configured leaf while tightening older installations. Never
        # chmod ancestors or follow a replacement symlink to an unrelated dir.
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid():
                raise PermissionError("The configured data directory has another owner")
            if stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
                if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
                    raise PermissionError("Cannot secure the configured data directory")
        finally:
            os.close(fd)


@dataclass(frozen=True)
class AppPaths:
    data_dir: Path
    database: Path

    @property
    def managed_proxy_assets(self) -> Path:
        return self.data_dir / "managed-proxy-assets"

    @property
    def managed_proxy_runtime(self) -> Path:
        return self.data_dir / "managed-proxy-runtime"

    @property
    def managed_proxy_state(self) -> Path:
        return self.data_dir / "managed-proxy-state"

    @property
    def cli_home(self) -> Path:
        return self.data_dir / "cli-home"

    def managed_install_dir(self, platform: str) -> Path:
        if platform == "win32":
            return self.cli_home / "AppData" / "Local" / "agy" / "bin"
        return self.cli_home / ".local" / "bin"

    @classmethod
    def from_data_dir(cls, data_dir: Path) -> AppPaths:
        root = data_dir.expanduser().resolve()
        return cls(data_dir=root, database=root / "antigravity_proxy.sqlite3")

    @classmethod
    def from_settings(cls, settings: Settings) -> AppPaths:
        return cls.from_data_dir(settings.data_dir)
