import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from antigravity_proxy.db.models import (
    ApiKey,
    KeyWorkspaceBinding,
    ModelAlias,
    Request,
    Response,
    SystemSetting,
    TokenUsage,
    UsageRollup,
    Workspace,
)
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
            "auth_audit_events",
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
            "0002_auth_audit",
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


@pytest.fixture
def migrated_settings(tmp_path: Path) -> Settings:
    settings = Settings(data_dir=tmp_path)
    run_migrations(settings.database_url)
    return settings


@asynccontextmanager
async def transaction(settings: Settings) -> AsyncIterator[AsyncSession]:
    engine = create_engine(settings)
    try:
        async with session_factory(engine).begin() as session:
            yield session
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_workspace_and_effort_defaults_survive_reopen(
    migrated_settings: Settings,
) -> None:
    async with transaction(migrated_settings) as session:
        session.add(ApiKey(id="key", name="CLI", prefix="demo", key_hash="digest"))
        session.add(ApiKey(id="other", name="Other", prefix="other", key_hash="second"))
        session.add(Workspace(id="one", name="First", path="/first"))
        session.add(Workspace(id="two", name="Second", path="/second"))
        session.add(Workspace(id="three", name="Third", path="/third"))
        await session.flush()
        session.add(KeyWorkspaceBinding(api_key_id="key", workspace_id="one"))
        session.add(KeyWorkspaceBinding(api_key_id="key", workspace_id="three"))
        session.add(
            KeyWorkspaceBinding(api_key_id="other", workspace_id="one", is_default=True)
        )
        session.add(
            KeyWorkspaceBinding(api_key_id="key", workspace_id="two", is_default=True)
        )
        session.add(
            ModelAlias(id="alias", alias="fast", target_model="m", default_effort="low")
        )

    async with transaction(migrated_settings) as session:
        defaults = await session.execute(
            select(
                KeyWorkspaceBinding.api_key_id, KeyWorkspaceBinding.workspace_id
            ).where(KeyWorkspaceBinding.is_default)
        )
        assert {key: workspace for key, workspace in defaults} == {
            "key": "two",
            "other": "one",
        }
        alias = await session.get(ModelAlias, "alias")
        assert alias is not None and alias.default_effort == "low"

    with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
        async with transaction(migrated_settings) as session:
            first = await session.get(KeyWorkspaceBinding, ("key", "one"))
            assert first is not None
            first.is_default = True


@pytest.mark.asyncio
async def test_failed_request_retains_input_without_response(
    migrated_settings: Settings,
) -> None:
    payload = {"messages": [{"role": "user", "content": "hello"}], "temperature": 0.5}
    async with transaction(migrated_settings) as session:
        session.add(Request(id="r", protocol="chat", status="failed", payload=payload))
    async with transaction(migrated_settings) as session:
        request = await session.get(Request, "r")
        assert request is not None and request.payload == payload
        assert await session.scalar(select(func.count()).select_from(Response)) == 0


@pytest.mark.asyncio
async def test_usage_rollup_survives_detail_expiry(migrated_settings: Settings) -> None:
    upstream = {"usage": {"total_tokens": 55}, "upstream_only": [2, 3]}
    async with transaction(migrated_settings) as session:
        session.add(ApiKey(id="key", name="CLI", prefix="demo", key_hash="digest"))
        session.add(Request(id="r", protocol="chat", status="ok"))
        await session.flush()
        session.add(
            TokenUsage(
                request_id="r",
                input_tokens=30,
                output_tokens=15,
                thinking_tokens=10,
                cache_read_tokens=7,
                total_tokens=55,
                latency_ms=125,
                upstream_usage=upstream,
            )
        )
        session.add(
            UsageRollup(
                id="bucket",
                period="hour",
                bucket_start=datetime(2026, 12, 4),
                api_key_id="key",
                protocol="chat",
                model="m",
                status="ok",
                request_count=2,
                input_tokens=60,
                output_tokens=30,
                thinking_tokens=20,
                cache_read_tokens=14,
                total_tokens=110,
                total_latency_ms=250,
                latency_sample_count=2,
            )
        )

    async with transaction(migrated_settings) as session:
        detail = await session.get(TokenUsage, "r")
        assert detail is not None
        assert (
            detail.thinking_tokens,
            detail.cache_read_tokens,
            detail.total_tokens,
        ) == (10, 7, 55)
        assert detail.latency_ms == 125
        assert detail.upstream_usage == upstream
        await session.delete(detail)
        await session.flush()
        request = await session.get(Request, "r")
        assert request is not None
        await session.delete(request)

    async with transaction(migrated_settings) as session:
        assert await session.get(TokenUsage, "r") is None
        rollup = await session.get(UsageRollup, "bucket")
        assert rollup is not None
        assert (
            rollup.thinking_tokens,
            rollup.cache_read_tokens,
            rollup.total_tokens,
        ) == (20, 14, 110)
        assert (rollup.total_latency_ms, rollup.latency_sample_count) == (250, 2)
