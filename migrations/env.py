from alembic import context

from antigravity_proxy.db import models  # noqa: F401 -- register the ORM tables
from antigravity_proxy.db.base import Base
from antigravity_proxy.db.session import migration_engine
from antigravity_proxy.settings import load_settings


def database_url() -> str:
    configured = context.config.attributes.get("database_url")
    if isinstance(configured, str):
        return configured
    return (
        context.config.get_main_option("sqlalchemy.url") or load_settings().database_url
    )


if context.is_offline_mode():
    context.configure(
        url=database_url(),
        target_metadata=Base.metadata,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = migration_engine(database_url())
    try:
        with engine.begin() as connection:
            # sqlite3 defaults to legacy transaction control, including for DDL.
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            context.configure(connection=connection, target_metadata=Base.metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
