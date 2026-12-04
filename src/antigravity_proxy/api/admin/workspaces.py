from typing import Annotated

from fastapi import Depends, Request
from pydantic import BaseModel

from antigravity_proxy.api.admin.resources import ResourceInput, resource_router
from antigravity_proxy.db.models import KeyWorkspaceBinding, Workspace
from antigravity_proxy.services.workspaces import WorkspaceService

router = resource_router()


class WorkspaceCreate(ResourceInput):
    name: str
    path: str


class WorkspaceUpdate(ResourceInput):
    name: str | None = None
    path: str | None = None
    enabled: bool | None = None


class WorkspaceInfo(BaseModel):
    id: str
    name: str
    path: str
    enabled: bool


class Bind(ResourceInput):
    default: bool = False


class BindingInfo(BaseModel):
    workspace_id: str
    is_default: bool


def workspaces(request: Request) -> WorkspaceService:
    return WorkspaceService(request.app.state.session_factory)


Service = Annotated[WorkspaceService, Depends(workspaces)]


@router.post("/workspaces", status_code=201, response_model=WorkspaceInfo)
async def create_workspace(payload: WorkspaceCreate, service: Service) -> Workspace:
    return await service.create(payload.path, payload.name)


@router.get("/workspaces", response_model=list[WorkspaceInfo])
async def list_workspaces(service: Service) -> list[Workspace]:
    return await service.list_workspaces()


@router.get("/workspaces/{workspace_id}", response_model=WorkspaceInfo)
async def get_workspace(workspace_id: str, service: Service) -> Workspace:
    return await service.get(workspace_id)


@router.patch("/workspaces/{workspace_id}", response_model=WorkspaceInfo)
async def update_workspace(
    workspace_id: str, payload: WorkspaceUpdate, service: Service
) -> Workspace:
    return await service.update(workspace_id, **payload.model_dump(exclude_unset=True))


@router.delete("/workspaces/{workspace_id}", status_code=204)
async def delete_workspace(workspace_id: str, service: Service) -> None:
    await service.delete(workspace_id)


@router.get("/api-keys/{key_id}/workspaces", response_model=list[BindingInfo])
async def bindings(key_id: str, service: Service) -> list[KeyWorkspaceBinding]:
    return await service.bindings(key_id)


@router.put("/api-keys/{key_id}/workspaces/{workspace_id}", status_code=204)
async def bind(key_id: str, workspace_id: str, payload: Bind, service: Service) -> None:
    await service.bind(key_id, workspace_id, payload.default)


@router.delete("/api-keys/{key_id}/workspaces/{workspace_id}", status_code=204)
async def unbind(key_id: str, workspace_id: str, service: Service) -> None:
    await service.unbind(key_id, workspace_id)
