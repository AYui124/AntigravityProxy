from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


@pytest.fixture(autouse=True)
def isolate_default_agy_discovery(monkeypatch):
    # Application startup now probes automatically. An offline test may use its
    # own managed binary or a selected fixture, never the operator's installation.
    build = AgyManager.from_settings

    def create(config, sessions, *, provider=None):
        manager = build(config, sessions, provider=provider)
        locator = manager.locator
        monkeypatch.setattr(
            locator, "_system_candidates", lambda: iter((locator.managed_executable,))
        )
        return manager

    monkeypatch.setattr(AgyManager, "from_settings", create)


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(Settings(data_dir=tmp_path))) as test_client:
        yield test_client


@pytest.fixture
def windows_junction_chain(tmp_path):
    def create(target):
        import _winapi

        intermediate = tmp_path / "via"
        selected = tmp_path / "current"
        intermediate.mkdir()
        try:
            # Store the intermediate name even if the native helper canonicalizes it.
            _winapi.CreateJunction(str(intermediate), str(selected))
            intermediate.rmdir()
            _winapi.CreateJunction(str(target), str(intermediate))
        except OSError as exc:
            if exc.winerror in {1, 5, 50, 1314}:
                pytest.skip(f"native fixture junction creation unavailable ({exc})")
            raise
        return selected, intermediate

    return create
