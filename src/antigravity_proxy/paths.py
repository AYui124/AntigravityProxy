from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from antigravity_proxy.settings import Settings


@dataclass(frozen=True)
class AppPaths:
    data_dir: Path
    database: Path

    @classmethod
    def from_data_dir(cls, data_dir: Path) -> AppPaths:
        root = data_dir.expanduser().resolve()
        return cls(data_dir=root, database=root / "antigravity_proxy.sqlite3")

    @classmethod
    def from_settings(cls, settings: Settings) -> AppPaths:
        return cls.from_data_dir(settings.data_dir)
