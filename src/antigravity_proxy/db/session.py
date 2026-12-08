import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiosqlite
from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Connection, Engine, event, make_url
from sqlalchemy import create_engine as create_sync_engine
from sqlalchemy.engine.interfaces import AdaptedConnection
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from antigravity_proxy.db.sqlite_file import SQLiteIdentityError as SQLiteIdentityError
from antigravity_proxy.db.sqlite_file import connect_linux, verify_sqlite_file
from antigravity_proxy.paths import ensure_private_data_dir, frozen_root
from antigravity_proxy.settings import Settings

_SQLITE_IDENTITY = "antigravity_proxy.sqlite_identity"


def _file_id(path: Path) -> tuple[int, int]:
    stat = path.stat()
    if not stat.st_ino:
        raise SQLiteIdentityError("SQLite file identity unavailable")
    return stat.st_dev, stat.st_ino


@dataclass(frozen=True)
class SQLiteDatabaseIdentity:
    path: Path
    configured_path: Path
    file_id: tuple[int, int]
    directory_id: tuple[int, int]

    @classmethod
    def capture(cls, database: str, configured_path: Path) -> "SQLiteDatabaseIdentity":
        try:
            path = Path(database).resolve(strict=True)
            return cls(path, configured_path, _file_id(path), _file_id(path.parent))
        except (OSError, RuntimeError, ValueError):
            pass
        raise SQLiteIdentityError("SQLite file identity unavailable")

    def verify(self) -> None:
        try:
            if (
                str(self.configured_path.resolve(strict=True)) == str(self.path)
                and _file_id(self.path) == self.file_id
                and _file_id(self.path.parent) == self.directory_id
            ):
                return
        except (OSError, RuntimeError, ValueError):
            pass
        raise SQLiteIdentityError("SQLite file identity changed")


def sqlite_database_identity(
    connection: Connection | AsyncConnection,
) -> SQLiteDatabaseIdentity:
    identity = connection.info.get(_SQLITE_IDENTITY)
    if not isinstance(identity, SQLiteDatabaseIdentity):
        raise SQLiteIdentityError("SQLite file identity unavailable")
    identity.verify()
    return identity


def _verify_open_file(
    connection: sqlite3.Connection | AdaptedConnection, identity: SQLiteDatabaseIdentity
) -> None:
    if isinstance(connection, AdaptedConnection):

        async def verify(driver: aiosqlite.Connection) -> None:
            await driver._execute(verify_sqlite_file, driver._conn, identity.file_id)

        connection.run_async(verify)
    else:
        verify_sqlite_file(connection, identity.file_id)


def _configure_sqlite(engine: Engine, configured_path: Path) -> None:
    @event.listens_for(engine, "do_connect")
    def before_open(
        dialect: Any, record: Any, args: list[Any], options: dict[str, Any]
    ) -> Any:
        database = args[0]
        if database == ":memory:":
            return
        if options.get("uri"):
            raise SQLiteIdentityError("SQLite file identity unavailable")
        try:
            path = Path(database)
            # Reserve a physical file before the first DBAPI open too. Do not
            # touch an existing file or follow an alias to a different target.
            if str(path.resolve(strict=False)) != str(
                configured_path.resolve(strict=False)
            ):
                raise SQLiteIdentityError("SQLite file identity changed")
            try:
                path.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        except SQLiteIdentityError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise SQLiteIdentityError("SQLite file identity unavailable") from None
        identity = SQLiteDatabaseIdentity.capture(database, configured_path)
        identity.verify()
        record.info[_SQLITE_IDENTITY] = identity
        if sys.platform == "linux":
            checked = False

            def open_file(*params: Any, **kwargs: Any) -> sqlite3.Connection:
                nonlocal checked
                connection = connect_linux(
                    lambda: sqlite3.Connection(*params, **kwargs), identity.file_id
                )
                checked = True
                return connection

            # DBAPI calls its factory synchronously on the opening thread.
            # With aiosqlite this is the connection's worker, too.
            connection = dialect.connect(*args, **(options | {"factory": open_file}))
            if not checked:
                connection.close()
                raise SQLiteIdentityError("SQLite file identity unavailable")
            return connection
        return None

    @event.listens_for(engine, "connect")
    def on_connect(connection: Any, record: Any) -> None:
        cursor = connection.cursor()
        try:
            cursor.execute("PRAGMA database_list")
            database = next(row[2] for row in cursor.fetchall() if row[1] == "main")
            expected = record.info.get(_SQLITE_IDENTITY)
            if database:
                actual = SQLiteDatabaseIdentity.capture(database, configured_path)
                if actual != expected:
                    raise SQLiteIdentityError(
                        "SQLite file identity changed during open"
                    )
                if sys.platform != "linux":
                    _verify_open_file(connection, actual)
                actual.verify()
            elif expected is not None:
                raise SQLiteIdentityError("SQLite file identity unavailable")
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
    url = _prepare_url(settings.database_url, settings.data_dir)
    assert url.database
    engine = create_async_engine(url)
    configured_path = (
        settings.data_dir.expanduser().absolute() / Path(url.database).name
    )
    _configure_sqlite(engine.sync_engine, configured_path)
    return engine


def migration_engine(database_url: str, *, data_dir: Path | None = None) -> Engine:
    url = _prepare_url(database_url, data_dir).set(drivername="sqlite+pysqlite")
    engine = create_sync_engine(url)
    assert url.database
    file = Path(url.database)
    configured_path = file if data_dir is None else data_dir.expanduser() / file.name
    _configure_sqlite(engine, configured_path.absolute())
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
