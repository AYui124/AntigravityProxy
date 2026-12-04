from contextlib import redirect_stdout
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.engine import make_url

from antigravity_proxy.main import create_app
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings


def test_create_app_exposes_liveness(client):
    assert client.get("/health/live").json() == {"status": "ok"}


def test_paths_stay_under_configured_data_dir(tmp_path):
    paths = AppPaths.from_data_dir(tmp_path)
    assert paths.database.parent == tmp_path.resolve()


def test_database_url_preserves_literal_percent_escape(tmp_path: Path):
    data_dir = tmp_path / "data%20dir"
    settings = Settings(data_dir=data_dir)

    database = make_url(settings.database_url).database

    assert database is not None
    assert Path(database).parent == data_dir.resolve()


def test_redirected_setup_output_is_visible_during_lifespan(tmp_path):
    output = tmp_path / "stdout"
    app = create_app(Settings(data_dir=tmp_path / "data"))
    with (
        output.open("w", buffering=8192) as sink,
        redirect_stdout(sink),
        TestClient(app) as client,
    ):
        # Use a second file handle before lifespan exit or a manual flush.
        # Keep the credential and enrollment payload out of assertion diagnostics.
        visible = client.post(
            "/admin/api/setup/totp", json={"token": output.read_text().strip()}
        ).is_success
        assert visible, "setup credential was not usable from redirected stdout"
