import pytest_asyncio

from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.settings import Settings


@pytest_asyncio.fixture
async def database(tmp_path):
    settings = Settings(data_dir=tmp_path / "db")
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    try:
        yield session_factory(engine)
    finally:
        await engine.dispose()
