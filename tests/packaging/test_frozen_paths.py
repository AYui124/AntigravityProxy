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
            "0007_proxy_installation",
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


@pytest.mark.parametrize(
    "command,descendant", [("serve", False), ("admin-reset", True)]
)
def test_frozen_cli_rejects_bundle_as_data_before_startup(
    frozen, monkeypatch, capsys, command, descendant
):
    bundle = Path(sys._MEIPASS)
    target = bundle.parent / "unused" / ".." / bundle.name
    if sys.platform == "win32":
        target = target.with_name(target.name.swapcase())
    if descendant:
        target /= "new/data"
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(target))
    monkeypatch.setattr(sys, "argv", [sys.executable, command])
    # Fail immediately if serve reaches the server instead of rejecting the path.
    monkeypatch.setattr("uvicorn.run", lambda *a, **kw: pytest.fail("server started"))
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert "outside" in capsys.readouterr().err
    assert not (bundle / "new").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junction and device paths")
def test_frozen_cli_rejects_nonexistent_child_through_junction(
    frozen, windows_junction_chain, monkeypatch
):
    bundle = Path(sys._MEIPASS)
    alias, _ = windows_junction_chain(bundle)
    target = "\\\\?\\" + str(alias / "missing")
    monkeypatch.setattr(
        sys, "argv", [sys.executable, "admin-reset", "--data-dir", target]
    )
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert not (bundle / "missing").exists()
