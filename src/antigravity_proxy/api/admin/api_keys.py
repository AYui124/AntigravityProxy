from typing import Annotated

from fastapi import Depends, Request

from antigravity_proxy.api.admin.resources import ResourceInput, resource_router
from antigravity_proxy.services.api_keys import ApiKeyInfo, ApiKeyService, IssuedApiKey

router = resource_router()


class KeyCreate(ResourceInput):
    name: str


class KeyUpdate(ResourceInput):
    name: str | None = None
    enabled: bool | None = None


def api_keys(request: Request) -> ApiKeyService:
    return ApiKeyService(request.app.state.session_factory)


Service = Annotated[ApiKeyService, Depends(api_keys)]


@router.post("/api-keys", status_code=201)
async def create_key(payload: KeyCreate, service: Service) -> IssuedApiKey:
    return await service.create(payload.name)


@router.get("/api-keys")
async def list_keys(service: Service) -> list[ApiKeyInfo]:
    return await service.list()


@router.get("/api-keys/{key_id}")
async def get_key(key_id: str, service: Service) -> ApiKeyInfo:
    return await service.get(key_id)


@router.patch("/api-keys/{key_id}")
async def update_key(key_id: str, payload: KeyUpdate, service: Service) -> ApiKeyInfo:
    return await service.update(key_id, name=payload.name, enabled=payload.enabled)


@router.delete("/api-keys/{key_id}", status_code=204)
async def delete_key(key_id: str, service: Service) -> None:
    await service.delete(key_id)
