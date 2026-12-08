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

from antigravity_proxy.paths import ensure_private_data_dir, frozen_root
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


def _prepare_url(database_url: str, data_dir: Path | None) -> URL:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite" or not url.database:
        raise ValueError("Expected a SQLite URL with a database path")
    if data_dir is not None:
        # Settings builds the database URL from the resolved data directory.
        # Secure that actual directory even when the configured name is an alias.
        ensure_private_data_dir(Path(url.database).parent)
    else:
        # A URL override can point into a shared directory. Only set mode when
        # creating its parent, never change permissions on an existing parent.
        Path(url.database).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return url


def create_engine(settings: Settings) -> AsyncEngine:
    engine = create_async_engine(_prepare_url(settings.database_url, settings.data_dir))
    _configure_sqlite(engine.sync_engine)
    return engine


def migration_engine(database_url: str, *, data_dir: Path | None = None) -> Engine:
    url = _prepare_url(database_url, data_dir).set(drivername="sqlite+pysqlite")
    engine = create_sync_engine(url)
    _configure_sqlite(engine)
    return engine


def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def run_migrations(database_url: str) -> None:
    root = frozen_root() or Path(__file__).resolve().parents[3]
    config = Config(str(root / "alembic.ini"))
    # Alembic interpolates %(here)s through ConfigParser, even for literal paths.
    config.file_config["DEFAULT"]["here"] = root.as_posix().replace("%", "%%")
    config.attributes["database_url"] = database_url
    command.upgrade(config, "head")
