from datetime import datetime

import pytest
from sqlalchemy import select

from antigravity_proxy.db.models import (
    ApiKey,
    KeyWorkspaceBinding,
    Request,
    Response,
    UsageRollup,
)

pytestmark = pytest.mark.asyncio


async def test_issued_key_is_one_time_and_revocable(database):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError

    service = ApiKeyService(database)
    issued = await service.create("automation")
    assert issued.raw_key.startswith(issued.prefix)
    assert len(issued.raw_key) - len(issued.prefix) >= 32
    assert (await service.authenticate(issued.raw_key)).id == issued.id
    async with database() as db:
        key = (await db.scalars(select(ApiKey))).one()
        assert key.key_hash != issued.raw_key
        assert issued.raw_key not in vars(key).values()
        assert key.last_used_at is not None
    public = (await service.list())[0].model_dump()
    assert public["prefix"] == issued.prefix
    assert {"raw_key", "key_hash"}.isdisjoint(public)
    # A correct display prefix cannot authenticate without the matching secret.
    with pytest.raises(ResourceError, match="invalid_api_key"):
        await service.authenticate(issued.prefix + ".wrong")
    await service.set_enabled(issued.id, False)
    for raw in (issued.raw_key, issued.prefix + "bogus", "invalid"):
        with pytest.raises(ResourceError, match="invalid_api_key"):
            await service.authenticate(raw)


async def test_response_owner_is_scoped_to_live_key(database):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError

    service = ApiKeyService(database)
    owner = await service.authenticate((await service.create("owner")).raw_key)
    other = await service.authenticate((await service.create("other")).raw_key)
    async with database.begin() as db:
        req = Request(api_key_id=owner.id, protocol="responses", status="done")
        db.add(req)
        await db.flush()
        response = Response(request_id=req.id, status="done", model="test")
        db.add(response)
        await db.flush()
    assert (await service.owned_response(owner, response.id)).id == response.id
    for response_id in (response.id, "missing"):
        with pytest.raises(ResourceError, match="resource_not_found"):
            await service.owned_response(other, response_id)
    async with database.begin() as db:
        key = await db.get(ApiKey, owner.id)
        key.expires_at = datetime(2000, 1, 1)
    with pytest.raises(ResourceError):
        await service.owned_response(owner, response.id)
    await service.set_enabled(owner.id, False)
    with pytest.raises(ResourceError):
        await service.owned_response(owner, response.id)


async def test_delete_key_with_history_revokes_access_and_reserves_prefix(
    database, tmp_path, monkeypatch
):
    from antigravity_proxy.services import api_keys
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = api_keys.ApiKeyService(database)
    workspaces = WorkspaceService(database)
    issued = await keys.create("owner")
    owner = await keys.authenticate(issued.raw_key)
    workspace = await workspaces.create(tmp_path, "workspace")
    await workspaces.bind(owner.id, workspace.id, True)
    async with database.begin() as db:
        req = Request(api_key_id=owner.id, protocol="responses", status="done")
        db.add(req)
        await db.flush()
        response = Response(request_id=req.id, status="done", model="m")
        bucket = UsageRollup(
            api_key_id=owner.id,
            period="hour",
            bucket_start=datetime(2026, 1, 1),
            model="m",
            protocol="responses",
            status="done",
            request_count=1,
            input_tokens=12,
            output_tokens=3,
        )
        db.add_all([response, bucket])
        original_hash = (await db.get(ApiKey, owner.id)).key_hash
    await keys.delete(owner.id)
    assert await keys.list() == []
    with pytest.raises(ResourceError, match="invalid_api_key"):
        await keys.authenticate(issued.raw_key)
    with pytest.raises(ResourceError, match="resource_not_found"):
        await keys.owned_response(owner, response.id)
    for operation in (
        lambda: keys.get(owner.id),
        lambda: keys.set_enabled(owner.id, True),
        lambda: keys.delete(owner.id),
        lambda: workspaces.bindings(owner.id),
        lambda: workspaces.bind(owner.id, workspace.id, True),
    ):
        with pytest.raises(ResourceError, match="resource_not_found"):
            await operation()
    with pytest.raises(ResourceError, match="workspace_denied"):
        await workspaces.resolve(owner)
    async with database() as db:
        tombstone = await db.get(ApiKey, owner.id)
        assert tombstone.prefix == issued.prefix
        assert not tombstone.enabled
        assert tombstone.key_hash != original_hash
        assert await db.get(KeyWorkspaceBinding, (owner.id, workspace.id)) is None
        assert (await db.get(Response, response.id)).request_id == req.id
        assert (await db.get(Request, req.id)).api_key_id == owner.id
        assert (await db.get(UsageRollup, bucket.id)).api_key_id == owner.id
    real_hex = api_keys.secrets.token_hex
    monkeypatch.setattr(
        api_keys.secrets,
        "token_hex",
        lambda size: (
            issued.prefix.removeprefix("agp_") if size == 8 else real_hex(size)
        ),
    )
    with pytest.raises(ResourceError, match="resource_conflict"):
        await keys.create("colliding prefix")
