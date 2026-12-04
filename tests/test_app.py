from pathlib import Path

from sqlalchemy.engine import make_url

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
