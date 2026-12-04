import argparse
import asyncio
import sys
from pathlib import Path

from alembic.util import CommandError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from antigravity_proxy.db.models import Administrator
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.services.admin_auth import AdminAuthService
from antigravity_proxy.settings import Settings, load_settings


async def _reset(settings: Settings) -> None:
    paths = AppPaths.from_settings(settings)
    if not paths.database.is_file():
        raise FileNotFoundError
    engine = create_engine(settings)
    try:
        # Only migrate an existing proxy installation. The CLI may be invoked
        # after an update, before the upgraded application has started.
        async with engine.connect() as connection:
            await connection.execute(select(Administrator.id).limit(0))
        run_migrations(settings.database_url)
        await AdminAuthService(session_factory(engine), paths.data_dir).reset()
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(prog="antigravity-proxy")
    commands = parser.add_subparsers(dest="command", required=True)
    reset = commands.add_parser("admin-reset", help="Revoke sessions and restart setup")
    reset.add_argument("--data-dir", type=Path, help="Existing proxy data directory")
    args = parser.parse_args()
    settings = Settings(data_dir=args.data_dir) if args.data_dir else load_settings()
    try:
        asyncio.run(_reset(settings))
    except (OSError, SQLAlchemyError, CommandError):
        print("Cannot reset the administrator in this data directory.", file=sys.stderr)
        return 1
    return 0
