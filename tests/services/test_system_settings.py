import pytest
from sqlalchemy import select

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.db.session import create_engine, session_factory
from antigravity_proxy.settings import Settings

pytestmark = pytest.mark.asyncio


async def test_defaults_patch_validation_and_restart(database, tmp_path):
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.system_settings import SystemSettingsService

    service = SystemSettingsService(database)
    defaults = {
        "global_concurrency": 3,
        "queue_timeout_seconds": 600,
        "probe_interval_seconds": 900,
        "retention_days": 30,
        "trusted_proxies": [],
        "log_level": "INFO",
    }
    async with database.begin() as db:
        db.add(SystemSetting(key="admin.setup.token", value="private"))
        db.add(SystemSetting(key="admin.setup.enrollment", value="private"))
    assert (await service.get()).model_dump() == defaults
    async with database() as db:
        saved = await db.scalars(
            select(SystemSetting).where(SystemSetting.key.in_(tuple(defaults)))
        )
        assert {row.key: row.value for row in saved} == defaults
    for patch in (
        {"retention_days": 0},
        {"global_concurrency": True},
        {"queue_timeout_seconds": -1},
        {"probe_interval_seconds": 0},
        {"trusted_proxies": ["*"]},
        {"log_level": "SECRET"},
        {"admin.setup.token": "overwrite"},
        {"admin.setup.enrollment": None},
    ):
        with pytest.raises(ResourceError, match="invalid_settings"):
            await service.update({"global_concurrency": 4, **patch})
    assert (await service.get()).model_dump() == defaults
    patch = {"trusted_proxies": ["10.1.0.0/16", "::1"], "log_level": "DEBUG"}
    await service.update(patch)
    reopened = create_engine(Settings(data_dir=tmp_path / "db"))
    try:
        snapshot = await SystemSettingsService(session_factory(reopened)).get()
        assert snapshot.model_dump() == defaults | patch
    finally:
        await reopened.dispose()
    async with database() as db:
        assert (await db.get(SystemSetting, "admin.setup.token")).value == "private"
