from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Engine, event, make_url
from sqlalchemy import create_engine as create_sync_engine
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from antigravity_proxy.settings import Settings


def _configure_sqlite(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def on_connect(connection: Any, record: Any) -> None:
        cursor = connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()


def _prepare_url(database_url: str) -> URL:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite" or not url.database:
        raise ValueError("Expected a SQLite URL with a database path")
    Path(url.database).parent.mkdir(parents=True, exist_ok=True)
    return url


def create_engine(settings: Settings) -> AsyncEngine:
    engine = create_async_engine(_prepare_url(settings.database_url))
    _configure_sqlite(engine.sync_engine)
    return engine


def migration_engine(database_url: str) -> Engine:
    url = _prepare_url(database_url).set(drivername="sqlite+pysqlite")
    engine = create_sync_engine(url)
    _configure_sqlite(engine)
    return engine


def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def run_migrations(database_url: str) -> None:
    config = Config(str(Path(__file__).resolve().parents[3] / "alembic.ini"))
    config.attributes["database_url"] = database_url
    command.upgrade(config, "head")
