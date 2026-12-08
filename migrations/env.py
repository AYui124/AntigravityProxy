from pathlib import Path

from alembic import context

from antigravity_proxy.db import models  # noqa: F401 -- register the ORM tables
from antigravity_proxy.db.base import Base
from antigravity_proxy.db.session import migration_engine, sqlite_database_identity
from antigravity_proxy.settings import load_settings


def migration_target() -> tuple[str, Path | None]:
    configured = context.config.attributes.get("database_url")
    if isinstance(configured, str):
        return configured, None
    configured = context.config.get_main_option("sqlalchemy.url")
    if configured:
        return configured, None
    settings = load_settings()
    return settings.database_url, settings.data_dir


url, data_dir = migration_target()
if context.is_offline_mode():
    context.configure(
        url=url,
        target_metadata=Base.metadata,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = migration_engine(url, data_dir=data_dir)
    try:
        with engine.begin() as connection:
            identity = None
            if connection.engine.url.database != ":memory:":
                identity = sqlite_database_identity(connection)
            # sqlite3 defaults to legacy transaction control, including for DDL.
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            context.configure(connection=connection, target_metadata=Base.metadata)
            with context.begin_transaction():
                context.run_migrations()
            if identity is not None:
                identity.verify()
    finally:
        engine.dispose()
