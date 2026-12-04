import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from sqlalchemy import text

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings


def test_upgrade_empty_database_and_repeat(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "literal%20 and space")
    database = AppPaths.from_settings(settings).database
    run_migrations(settings.database_url)
    assert database.is_file()
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        tables = {
            name
            for (name,) in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {
            "administrators",
            "totp_enrollments",
            "recovery_codes",
            "admin_sessions",
            "api_keys",
            "workspaces",
            "key_workspace_bindings",
            "model_aliases",
            "tasks",
            "requests",
            "responses",
            "content_items",
            "tool_events",
            "attachments",
            "token_usage",
            "usage_rollups",
            "cli_installations",
            "cli_health_snapshots",
            "cli_quota_snapshots",
            "system_settings",
        } <= tables
        assert db.execute("SELECT version_num FROM alembic_version").fetchone() == (
            "0001_initial",
        )
        assert any(
            row[2:5] == ("responses", "parent_id", "id")
            for row in db.execute("PRAGMA foreign_key_list(responses)")
        )
    run_migrations(settings.database_url)


@pytest.mark.asyncio
async def test_runtime_engine_enables_wal_before_migration(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "runtime")
    engine = create_engine(settings)
    try:
        assert not AppPaths.from_settings(settings).database.exists()
        async with engine.connect() as conn:
            assert await conn.scalar(text("PRAGMA journal_mode")) == "wal"
            assert await conn.scalar(text("PRAGMA foreign_keys")) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_committed_setting_survives_reopen(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "literal%20 and space")
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    try:
        async with session_factory(engine).begin() as session:
            session.add(SystemSetting(key="example", value={"enabled": True}))
    finally:
        await engine.dispose()

    reopened = create_engine(settings)
    try:
        async with session_factory(reopened)() as session:
            setting = await session.get(SystemSetting, "example")
            assert setting is not None
            assert setting.value == {"enabled": True}
    finally:
        await reopened.dispose()
