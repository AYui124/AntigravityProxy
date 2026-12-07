import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from antigravity_proxy import cli
from antigravity_proxy.db import session
from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def frozen(monkeypatch, tmp_path):
    install = tmp_path / "应用 Program Files"
    install.mkdir()
    exe = install / "AntigravityProxy.exe"
    exe.touch()
    bundle = tmp_path / "_MEI 解包 %20"
    assets = bundle / "web/dist/assets"
    assets.mkdir(parents=True)
    (assets / "app.js").write_text("export {}")
    (assets.parent / "index.html").write_text("packaged admin")
    shutil.copy(ROOT / "alembic.ini", bundle)
    shutil.copytree(
        ROOT / "migrations",
        bundle / "migrations",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.setattr(
        session, "__file__", str(bundle / "antigravity_proxy/db/session.py")
    )
    monkeypatch.chdir(install)
    install.chmod(0o555)
    try:
        yield install
    finally:
        install.chmod(0o755)


def test_frozen_migrations_and_application_state_use_separate_roots(frozen, tmp_path):
    data = tmp_path / "数据 and %20"
    settings = Settings(data_dir=data)
    app = create_app(settings, output_sink=lambda _: None)
    with TestClient(app) as client:
        assert client.get("/health/live").json() == {"status": "ok"}
        assert app.state.agy_manager.locator.environment()["HOME"] == str(
            data / "cli-home"
        )
    with closing(sqlite3.connect(data / "antigravity_proxy.sqlite3")) as db:
        assert db.execute("SELECT version_num FROM alembic_version").fetchone() == (
            "0006_task_lifecycle",
        )
    assert (data / "cli-home").is_dir()
    assert [p.name for p in frozen.iterdir()] == ["AntigravityProxy.exe"]


def test_frozen_spa_keeps_api_and_asset_boundaries(frozen, tmp_path):
    client = TestClient(create_app(Settings(data_dir=tmp_path / "data")))
    for path in ("/admin", "/admin/settings", "/admin/api-status"):
        assert client.get(path).text == "packaged admin"
    assert client.get("/assets/app.js").text == "export {}"
    assert client.get("/assets/%2e%2e/%2e%2e/alembic.ini").status_code == 404
    assert client.get("/admin/api/unknown").status_code == 404
    assert client.get("/admin/api/auth/login").status_code == 405
    redirect = client.get("/admin/api/auth/session/", follow_redirects=False)
    assert redirect.status_code == 307
    assert redirect.headers["location"].endswith("/admin/api/auth/session")


@pytest.mark.parametrize("options", [[], ["--data-dir", "relative"]])
def test_frozen_cli_requires_an_explicit_absolute_data_directory(
    frozen, monkeypatch, options, capsys
):
    monkeypatch.delenv("ANTIGRAVITY_PROXY_DATA_DIR", raising=False)
    monkeypatch.setattr(sys, "argv", [sys.executable, "admin-reset", *options])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert "absolute" in capsys.readouterr().err
