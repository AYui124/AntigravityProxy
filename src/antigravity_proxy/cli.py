import argparse
import asyncio
import os
import sys
from pathlib import Path

from alembic.util import CommandError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from antigravity_proxy.db.models import Administrator
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths, frozen_root
from antigravity_proxy.services.admin_auth import AdminAuthService
from antigravity_proxy.settings import Settings, load_settings


def _inside_bundle(directory: Path, bundle: Path) -> bool:
    # File identity also recognizes Windows device paths and alternative drive names.
    bundle_stat = bundle.stat()
    for ancestor in (directory, *directory.parents):
        try:
            if os.path.samestat(ancestor.stat(), bundle_stat):
                return True
        except FileNotFoundError:
            continue
    return False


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
    serve = commands.add_parser("serve", help="Initialize and serve the proxy")
    serve.add_argument("--data-dir", type=Path, help="Proxy data directory")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=8000, type=int)
    reset = commands.add_parser("admin-reset", help="Revoke sessions and restart setup")
    reset.add_argument("--data-dir", type=Path, help="Existing proxy data directory")
    args = parser.parse_args()
    if bundle := frozen_root():
        directory = args.data_dir or os.environ.get("ANTIGRAVITY_PROXY_DATA_DIR")
        if not directory or not Path(directory).is_absolute():
            parser.error("Set an absolute --data-dir or ANTIGRAVITY_PROXY_DATA_DIR")
        try:
            args.data_dir = Path(directory).resolve()
            if _inside_bundle(args.data_dir, bundle):
                parser.error("Choose a data directory outside the extracted bundle")
        except (OSError, RuntimeError, ValueError):
            parser.error("Cannot resolve the selected data directory")
    settings = Settings(data_dir=args.data_dir) if args.data_dir else load_settings()
    if args.command == "serve":
        import uvicorn

        from antigravity_proxy.main import create_app

        uvicorn.run(
            create_app(settings),
            host=args.host,
            port=args.port,
            proxy_headers=False,
            access_log=False,
        )
        return 0
    try:
        asyncio.run(_reset(settings))
    except (OSError, SQLAlchemyError, CommandError):
        print("Cannot reset the administrator in this data directory.", file=sys.stderr)
        return 1
    return 0
