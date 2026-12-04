from pathlib import Path

from sqlalchemy import func, literal_column, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.db.models import CliInstallation


class InstallationRepository:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]):
        self.sessions = sessions

    async def persisted_paths(self) -> list[Path]:
        # SQLite's creation timestamp only has second resolution, including on
        # older rows. The insertion order breaks ties.
        query = select(CliInstallation.executable_path).order_by(
            CliInstallation.created_at.desc(), literal_column("rowid").desc()
        )
        async with self.sessions() as session:
            values = await session.scalars(query)
            return [
                path
                for value in values
                if value and (path := Path(value)).is_absolute()
            ]

    async def save(self, installation: AgyInstallation | None) -> None:
        values = {
            "executable_path": str(installation.executable) if installation else None,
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
