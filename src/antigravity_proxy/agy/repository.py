from pathlib import Path

from sqlalchemy import func, literal_column, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.db.models import CliInstallation


class InstallationRepository:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]):
        self.sessions = sessions

    async def persisted_paths(self) -> list[tuple[Path, Path]]:
        # SQLite's creation timestamp only has second resolution, including on
        # older rows. The insertion order breaks ties.
        query = select(
            CliInstallation.executable_path, CliInstallation.entrypoint_path
        ).order_by(CliInstallation.created_at.desc(), literal_column("rowid").desc())
        async with self.sessions() as session:
            result = await session.execute(query)
            candidates = []
            for target, selected in result:
                if not target:
                    continue
                executable = Path(target)
                entrypoint = executable if selected is None else Path(selected)
                if executable.is_absolute() and entrypoint.is_absolute():
                    candidates.append((entrypoint, executable))
            return candidates

    async def save(self, installation: AgyInstallation | None) -> None:
        values = {
            "executable_path": str(installation.executable) if installation else None,
            "entrypoint_path": str(installation.entrypoint or installation.executable)
            if installation
            else None,
            "version": installation.version if installation else None,
            "status": "ready" if installation else "missing",
        }
        # One current snapshot, without deleting historical rows referenced by
        # health snapshots. Update the timestamp when superseding older rows.
        statement = insert(CliInstallation).values(id="agy", **values)
        async with self.sessions.begin() as session:
            await session.execute(
                statement.on_conflict_do_update(
                    index_elements=[CliInstallation.id],
                    set_={**values, "created_at": func.current_timestamp()},
                )
            )
