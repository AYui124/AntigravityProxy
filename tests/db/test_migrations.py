import json
import os
import sqlite3
import stat
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from uuid import UUID

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from antigravity_proxy.db import sqlite_file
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
from antigravity_proxy.db.session import (
    SQLiteIdentityError,
    create_engine,
    migration_engine,
    run_migrations,
    session_factory,
    sqlite_database_identity,
)
from antigravity_proxy.main import create_app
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
            "proxy_audit_events",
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
            "0007_proxy_installation",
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


def test_cli_migration_requests_private_mode_on_first_mkdir(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(data_dir))
    requested = []
    mkdir = os.mkdir

    def record_mkdir(path, mode=0o777, **kwargs):
        if Path(path) == data_dir:
            requested.append(mode)
        return mkdir(path, mode, **kwargs)

    monkeypatch.setattr(os, "mkdir", record_mkdir)
    command.upgrade(Config("alembic.ini"), "head")
    assert requested[0] == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permissions")
def test_posix_migration_first_and_startup_tighten_only_data_dir(tmp_path, monkeypatch):
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o755)
    data_dir = parent / "data"
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(data_dir))
    previous = os.umask(0o022)
    try:
        command.upgrade(Config("alembic.ini"), "head")
        assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
        data_dir.chmod(0o755)
        command.upgrade(Config("alembic.ini"), "head")
        assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
        data_dir.chmod(0o755)
        with TestClient(create_app(output_sink=lambda _: None)):
            assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    finally:
        os.umask(previous)


def test_upgrade_populated_previous_head_preserves_keys_and_links(
    tmp_path, monkeypatch
):
    settings = Settings(data_dir=tmp_path / "upgrade")
    database = AppPaths.from_settings(settings).database
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(database.parent))
    config = Config("alembic.ini")
    command.upgrade(config, "0002_auth_audit")
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        # Prefixes were indexed but not unique at the previous revision.
        db.executemany(
            "INSERT INTO api_keys(id, name, prefix, key_hash, enabled) "
            "VALUES (?, 'legacy', 'common', ?, 1)",
            [("first", "one"), ("other", "two")],
        )
        db.execute(
            "INSERT INTO requests(id, api_key_id, protocol, status) "
            "VALUES ('req', 'first', 'responses', 'done')"
        )
        db.execute(
            "INSERT INTO responses(id, request_id, status, model) "
            "VALUES ('resp', 'req', 'done', 'm')"
        )
        db.execute(
            "INSERT INTO usage_rollups(id, period, bucket_start, api_key_id, protocol, "
            "model, status, request_count, input_tokens, output_tokens) "
            "VALUES ('bucket', 'hour', '2026-01-01', 'first', 'responses', "
            "'m', 'done', 1, 2, 3)"
        )
        db.commit()
    command.upgrade(config, "head")
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version_num FROM alembic_version").fetchone() == (
            "0007_proxy_installation",
        )
        assert db.execute(
            "SELECT id, prefix, key_hash, enabled, deleted_at FROM api_keys ORDER BY id"
        ).fetchall() == [
            ("first", "common", "one", 1, None),
            ("other", "common", "two", 1, None),
        ]
        assert db.execute(
            "SELECT api_key_id FROM requests JOIN responses ON requests.id=request_id"
        ).fetchone() == ("first",)
        assert db.execute("SELECT api_key_id FROM usage_rollups").fetchone() == (
            "first",
        )
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_crash_during_write_keeps_only_committed_setting_and_revision(tmp_path):
    settings = Settings(data_dir=tmp_path / "crash")
    run_migrations(settings.database_url)
    database = AppPaths.from_settings(settings).database
    with closing(sqlite3.connect(database)) as db:
        revision = db.execute("SELECT version_num FROM alembic_version").fetchone()
        db.execute("INSERT INTO system_settings VALUES ('committed', '1')")
        db.commit()
    child = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA cache_size=1")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE system_settings SET value='2' WHERE key='committed'")
db.execute("INSERT INTO system_settings VALUES ('incomplete', zeroblob(65536))")
db.execute("UPDATE alembic_version SET version_num='unfinished'")
os._exit(73)
"""
    result = subprocess.run([sys.executable, "-c", child, str(database)], timeout=15)
    assert result.returncode == 73
    with closing(sqlite3.connect(database)) as db:
        assert db.execute(
            "SELECT key, value FROM system_settings "
            "WHERE key IN ('committed', 'incomplete')"
        ).fetchall() == [("committed", 1)]
        assert (
            db.execute("SELECT version_num FROM alembic_version").fetchone() == revision
        )
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


@pytest.mark.parametrize("populated", [False, True])
def test_cli_entrypoint_upgrade_and_schema_parity(tmp_path, populated):
    config = Config("alembic.ini")
    settings = Settings(data_dir=tmp_path)
    config.attributes["database_url"] = settings.database_url
    database = AppPaths.from_settings(settings).database
    command.upgrade(config, "0003_key_tombstones")
    with closing(sqlite3.connect(database)) as db:
        if populated:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute(
                "INSERT INTO cli_installations(id, executable_path, version, status) "
                "VALUES ('legacy', '/opt/agy', '1.0.0', 'ready')"
            )
            db.execute(
                "INSERT INTO cli_health_snapshots "
                "(id, installation_id, status, details) "
                "VALUES ('h','legacy','ready','{}')"
            )
            db.execute(
                "INSERT INTO cli_quota_snapshots(id, installation_id, details) "
                "VALUES ('q','legacy','{}')"
            )
            db.commit()
    command.upgrade(config, "head")
    with closing(sqlite3.connect(database)) as db:
        columns = {
            row[1]: row for row in db.execute("PRAGMA table_info(cli_installations)")
        }
        assert "entrypoint_path" in columns and not columns["entrypoint_path"][3]
        if populated:
            assert db.execute(
                "SELECT executable_path, entrypoint_path, version, status FROM "
                "cli_installations WHERE id='legacy'"
            ).fetchone() == ("/opt/agy", None, "1.0.0", "ready")
            for table in ("cli_health_snapshots", "cli_quota_snapshots"):
                assert db.execute(
                    f"SELECT installation_id FROM {table}"
                ).fetchone() == ("legacy",)
                assert any(
                    row[2:5] == ("cli_installations", "installation_id", "id")
                    for row in db.execute(f"PRAGMA foreign_key_list({table})")
                )
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    command.check(config)


def test_proxy_audit_upgrade_downgrade_preserves_settings(tmp_path):
    config = Config("alembic.ini")
    settings = Settings(data_dir=tmp_path)
    config.attributes["database_url"] = settings.database_url
    database = AppPaths.from_settings(settings).database
    command.upgrade(config, "0004_cli_entrypoint")
    with closing(sqlite3.connect(database)) as db:
        db.execute("INSERT INTO system_settings VALUES ('existing', 'true')")
        db.commit()
    command.upgrade(config, "head")
    with closing(sqlite3.connect(database)) as db:
        assert {r[1] for r in db.execute("PRAGMA table_info(proxy_audit_events)")} == {
            "id",
            "action",
            "outcome",
            "changed_fields",
            "error_code",
            "created_at",
        }
        for action, outcome, code in [
            ("private values", "success", None),
            ("retry", "details", None),
            ("retry", "failure", "backend traceback"),
        ]:
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO proxy_audit_events "
                    "(action,outcome,error_code,changed_fields) VALUES (?,?,?,'[]')",
                    (action, outcome, code),
                )
        for fields in ['"exception detail"', '["alice:secret@proxy"]', '{"port": 1}']:
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO proxy_audit_events "
                    "(action,outcome,changed_fields) "
                    "VALUES ('config_update','success',?)",
                    (fields,),
                )
    command.downgrade(config, "0004_cli_entrypoint")
    with closing(sqlite3.connect(database)) as db:
        assert not list(db.execute("PRAGMA table_info(proxy_audit_events)"))
        assert db.execute(
            "SELECT * FROM system_settings WHERE key != 'managed_proxy.installation'"
        ).fetchall() == [("existing", "true")]


def test_restart_interrupts_legacy_active_tasks_once_without_replay(tmp_path):
    settings = Settings(data_dir=tmp_path)
    config = Config("alembic.ini")
    config.attributes["database_url"] = settings.database_url
    command.upgrade(config, "0005_managed_proxy_audit")
    database = AppPaths.from_settings(settings).database
    with closing(sqlite3.connect(database)) as db:
        for state in ("queued", "running", "completed"):
            db.execute(
                "INSERT INTO requests(id, protocol, status) VALUES (?, 'responses', ?)",
                (state, state),
            )
            db.execute(
                "INSERT INTO tasks(id, request_id, status) VALUES (?, ?, ?)",
                (state, state, state),
            )
        db.execute("CREATE TABLE finishes (id TEXT)")
        db.execute(
            "CREATE TRIGGER audit AFTER UPDATE OF completed_at ON requests BEGIN "
            "INSERT INTO finishes VALUES (NEW.id); END"
        )
        db.commit()
    for _ in range(2):
        with TestClient(create_app(settings, output_sink=lambda _: None)):
            pass
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT id,status FROM tasks ORDER BY id").fetchall() == [
            ("completed", "completed"),
            ("queued", "interrupted"),
            ("running", "interrupted"),
        ]
        assert db.execute("SELECT id FROM finishes ORDER BY id").fetchall() == [
            ("queued",),
            ("running",),
        ]
        assert db.execute(
            "SELECT count(*) FROM tasks t JOIN requests r ON r.id=t.request_id "
            "WHERE t.background=0 AND t.error=r.error AND t.error='proxy_restarted' "
            "AND t.completed_at=r.completed_at AND r.status='interrupted'"
        ).fetchone() == (2,)


def test_credential_binding_survives_0006_round_trip(tmp_path):
    settings = Settings(data_dir=tmp_path / "Private Data%20")
    config = Config("alembic.ini")
    config.attributes["database_url"] = settings.database_url
    database = AppPaths.from_settings(settings).database
    command.upgrade(config, "0006_task_lifecycle")

    def stored():
        with closing(sqlite3.connect(database)) as db:
            return db.execute(
                "SELECT value FROM system_settings "
                "WHERE key='managed_proxy.installation'"
            ).fetchone()

    command.upgrade(config, "head")
    original = stored()
    binding = json.loads(original[0])
    command.downgrade(config, "0006_task_lifecycle")
    assert stored() == original
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        db.execute("INSERT INTO system_settings VALUES ('other_setting', 'true')")
        db.commit()
    command.upgrade(config, "head")
    assert stored() == original
    assert set(binding) == {"installation_id", "data_dir_fingerprint"}
    assert UUID(binding["installation_id"]).version == 4
    expected = sha256(os.fsencode(database.parent.resolve(strict=True))).hexdigest()
    assert binding["data_dir_fingerprint"] == expected


def test_open_capture_rejects_replaced_sqlite_path(tmp_path, windows_junction_chain):
    source, replacement = tmp_path / "source", tmp_path / "replacement"
    for directory, owner in ((source, "opened"), (replacement, "replacement")):
        settings = Settings(data_dir=directory)
        run_migrations(settings.database_url)
        with closing(sqlite3.connect(AppPaths.from_settings(settings).database)) as db:
            db.execute("CREATE TABLE open_owner (name TEXT NOT NULL)")
            db.execute("INSERT INTO open_owner VALUES (?)", (owner,))
            db.commit()

    if os.name == "nt":
        import _winapi

        selected, junction = windows_junction_chain(source)

        def replace_path():
            junction.rmdir()
            _winapi.CreateJunction(str(replacement), str(junction))

    else:
        selected = source
        parked = tmp_path / "parked"

        def replace_path():
            source.rename(parked)
            replacement.rename(source)

    file = selected / AppPaths.from_data_dir(source).database.name
    engine = migration_engine(f"sqlite+pysqlite:///{file.as_posix()}")
    opened = []

    @event.listens_for(engine, "connect", insert=True)
    def after_dbapi_connect(connection, _):
        assert connection.execute("SELECT name FROM open_owner").fetchone() == (
            "opened",
        )
        replace_path()
        with closing(sqlite3.connect(file)) as current:
            assert current.execute("SELECT name FROM open_owner").fetchone() == (
                "replacement",
            )
        opened.append(True)

    try:
        with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
            with engine.connect() as db:
                sqlite_database_identity(db)
        assert opened == [True]
    finally:
        engine.dispose()


@pytest.mark.parametrize("lookup_sees_transient", [False, True])
def test_open_rejects_aba_path_swap_during_dbapi_open(
    tmp_path, windows_junction_chain, monkeypatch, lookup_sees_transient
):
    if lookup_sees_transient and sys.platform != "linux":
        pytest.skip("The second swap targets SQLite's Unix VFS identity lookup")
    source, transient = tmp_path / "source", tmp_path / "transient"
    for directory, owner in ((source, "expected"), (transient, "transient")):
        settings = Settings(data_dir=directory)
        run_migrations(settings.database_url)
        with closing(sqlite3.connect(AppPaths.from_settings(settings).database)) as db:
            db.execute("CREATE TABLE open_owner (name TEXT NOT NULL)")
            db.execute("INSERT INTO open_owner VALUES (?)", (owner,))
            db.commit()

    if os.name == "nt":
        import _winapi

        selected, junction = windows_junction_chain(source)

        def swap():
            junction.rmdir()
            _winapi.CreateJunction(str(transient), str(junction))

        def restore():
            junction.rmdir()
            _winapi.CreateJunction(str(source), str(junction))

    else:
        selected = source
        parked = tmp_path / "parked"

        def swap():
            source.rename(parked)
            transient.rename(source)

        def restore():
            source.rename(transient)
            parked.rename(source)

    file = selected / AppPaths.from_data_dir(source).database.name
    engine = migration_engine(f"sqlite+pysqlite:///{file.as_posix()}")
    before = file.stat()
    connect = engine.dialect.connect
    opened = []

    if lookup_sees_transient:
        # A separate VFS pathname stat can see B even when both surrounding
        # pathname checks see A. Only the descriptor can settle its identity.
        original = sqlite_file._file_control()

        def control(db, name, operation, output):
            assert operation == 20
            swap()
            try:
                return original(db, name, operation, output)
            finally:
                restore()

        monkeypatch.setattr(sqlite_file, "_file_control", lambda: control)

    def open_transient(*args, **kwargs):
        swap()
        assert file.stat().st_ino != before.st_ino
        opened.append(True)
        try:
            connection = connect(*args, **kwargs)
            assert connection.execute("SELECT name FROM open_owner").fetchone() == (
                "transient",
            )
        finally:
            restore()
            after = file.stat()
            assert (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
        return connection

    monkeypatch.setattr(engine.dialect, "connect", open_transient)
    try:
        with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
            with engine.connect() as db:
                sqlite_database_identity(db)
        assert opened == [True]
    finally:
        engine.dispose()


@pytest.mark.parametrize("component", ["device", "inode"])
def test_linux_identity_requires_actual_device_and_inode(tmp_path, component):
    file = tmp_path / "main.db"
    file.touch()
    with file.open("rb") as descriptor:
        stat_result = file.stat()
        expected = (
            stat_result.st_dev + (component == "device"),
            stat_result.st_ino + (component == "inode"),
        )

        sqlite_file._verify_descriptors(
            [descriptor.fileno()], (stat_result.st_dev, stat_result.st_ino)
        )
        with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
            sqlite_file._verify_descriptors([descriptor.fileno()], expected)


@pytest.mark.skipif(
    sys.platform != "linux", reason="requires the actual SQLite Unix VFS"
)
@pytest.mark.parametrize("component", ["device", "inode"])
def test_linux_dbapi_open_compares_actual_descriptor(tmp_path, component):
    file = tmp_path / "main.db"
    file.touch()
    identity = file.stat()
    actual = (identity.st_dev, identity.st_ino)
    with closing(sqlite_file.connect_linux(lambda: sqlite3.connect(file), actual)):
        pass
    expected = (actual[0] + (component == "device"), actual[1] + (component == "inode"))
    with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
        sqlite_file.connect_linux(lambda: sqlite3.connect(file), expected)


@pytest.mark.skipif(
    sys.platform != "linux", reason="requires the actual SQLite Unix VFS"
)
def test_linux_dbapi_open_verifies_parked_descriptor(tmp_path):
    file = tmp_path / "main.db"
    with closing(sqlite3.connect(file)) as seed:
        seed.execute("CREATE TABLE data(value INTEGER)")
        seed.execute("INSERT INTO data VALUES (17)")
        seed.commit()
    info = file.stat()
    expected = info.st_dev, info.st_ino

    def connect(identity=expected):
        return sqlite_file.connect_linux(lambda: sqlite3.connect(file), identity)

    with closing(connect()) as holding:
        holding.execute("BEGIN IMMEDIATE")
        with closing(connect()) as parked:
            assert parked.execute("SELECT value FROM data").fetchone() == (17,)
        # The held POSIX lock causes Unix VFS xClose to park the second fd.
        # xOpen can take that fd out of the inode's unused list without open(2).
        with closing(connect()) as reused:
            assert reused.execute("SELECT value FROM data").fetchone() == (17,)
        with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
            connect((expected[0], expected[1] + 1))


@pytest.mark.parametrize(
    "evidence", ["selected", "wrong", "closed", "ambiguous", "absent"]
)
def test_unix_selected_handle_requires_single_matching_descriptor(tmp_path, evidence):
    original = tmp_path / "expected.db"
    other = tmp_path / "other.db"
    original.touch()
    other.touch()
    info = original.stat()
    expected = info.st_dev, info.st_ino
    with original.open("rb") as good, other.open("rb") as wrong:
        with original.open("rb") as closing_file:
            closed = closing_file.fileno()
        observed = {
            "selected": [good.fileno()],
            "wrong": [wrong.fileno()],
            "closed": [closed],
            "ambiguous": [good.fileno(), wrong.fileno()],
            "absent": [],
        }[evidence]
        if evidence == "selected":
            sqlite_file._verify_descriptors(observed, expected)
        else:
            with pytest.raises(SQLiteIdentityError, match="SQLite file identity"):
                sqlite_file._verify_descriptors(observed, expected)
