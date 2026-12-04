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
