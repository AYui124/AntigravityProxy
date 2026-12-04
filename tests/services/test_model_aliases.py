import pytest

pytestmark = pytest.mark.asyncio


async def test_mapping_override_and_stale_catalog(database):
    from antigravity_proxy.services.model_aliases import ModelAliasService
    from antigravity_proxy.services.resources import ResourceError

    catalog = {"upstream"}
    service = ModelAliasService(database, available_models=catalog)
    alias = await service.create("external", "upstream", "low")
    resolved = await service.resolve("external")
    assert (resolved.target_model, resolved.effort) == ("upstream", "low")
    assert (await service.resolve("external", "high")).effort == "high"
    with pytest.raises(ResourceError, match="invalid_effort"):
        await service.resolve("external", "arbitrary")
    with pytest.raises(ResourceError, match="resource_conflict"):
        await service.create("external", "upstream", "medium")
    await service.update(alias.id, default_effort=None)
    assert (await service.resolve("external")).effort is None
    unpopulated = ModelAliasService(database)
    with pytest.raises(ResourceError, match="model_unavailable"):
        await unpopulated.resolve("external")
    catalog.clear()
    with pytest.raises(ResourceError, match="model_unavailable"):
        await service.resolve("external")
    catalog.add("upstream")
    await service.update(alias.id, enabled=False)
    with pytest.raises(ResourceError, match="model_unavailable"):
        await service.resolve("external")
