from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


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
