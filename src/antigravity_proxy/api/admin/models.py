from typing import Annotated, Literal, Self

from fastapi import Depends, Request
from pydantic import BaseModel

from antigravity_proxy.api.admin.resources import ResourceInput, resource_router
from antigravity_proxy.db.models import ModelAlias
from antigravity_proxy.services.model_aliases import ModelAliasService

router = resource_router()


class ModelCreate(ResourceInput):
    nullable = frozenset({"default_effort"})
    alias: str
    target_model: str
    default_effort: str | None = None
    enabled: bool = True


class ModelUpdate(ResourceInput):
    nullable = frozenset({"default_effort"})
    alias: str | None = None
    target_model: str | None = None
    default_effort: str | None = None
    enabled: bool | None = None


class ModelInfo(BaseModel):
    id: str
    alias: str
    target_model: str
    default_effort: str | None
    enabled: bool
    status: Literal["unknown", "available", "abnormal"]

    @classmethod
    def from_alias(cls, row: ModelAlias, service: ModelAliasService) -> Self:
        return cls(
            id=row.id,
            alias=row.alias,
            target_model=row.target_model,
            default_effort=row.default_effort,
            enabled=row.enabled,
            status=service.target_status(row.target_model),
        )


def models(request: Request) -> ModelAliasService:
    return ModelAliasService(
        request.app.state.session_factory,
        available_models=request.app.state.model_catalog,
    )


Service = Annotated[ModelAliasService, Depends(models)]


@router.post("/models", status_code=201, response_model=ModelInfo)
async def create_model(payload: ModelCreate, service: Service) -> ModelInfo:
    return ModelInfo.from_alias(await service.create(**payload.model_dump()), service)


@router.get("/models", response_model=list[ModelInfo])
async def list_models(service: Service) -> list[ModelInfo]:
    return [ModelInfo.from_alias(row, service) for row in await service.list()]


@router.get("/models/{alias_id}", response_model=ModelInfo)
async def get_model(alias_id: str, service: Service) -> ModelInfo:
    return ModelInfo.from_alias(await service.get(alias_id), service)


@router.patch("/models/{alias_id}", response_model=ModelInfo)
async def update_model(
    alias_id: str, payload: ModelUpdate, service: Service
) -> ModelInfo:
    return ModelInfo.from_alias(
        await service.update(alias_id, **payload.model_dump(exclude_unset=True)),
        service,
    )


@router.delete("/models/{alias_id}", status_code=204)
async def delete_model(alias_id: str, service: Service) -> None:
    await service.delete(alias_id)
