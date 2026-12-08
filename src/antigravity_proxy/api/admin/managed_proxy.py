"""Authenticated administration of the application-owned tunnel."""

import asyncio
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from antigravity_proxy.api.admin.auth import require_admin
from antigravity_proxy.api.admin.resources import ResourceInput
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import (
    ManagedProxySnapshot,
    ManagedTunnelManager,
)
from antigravity_proxy.managed_proxy.probes import ProbeSummary
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    ManagedProxyConfig,
    ProxyError,
)


class _PrivateRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handle = super().get_route_handler()

        async def private(request: Request) -> Response:
            try:
                return await handle(request)
            except RequestValidationError:
                # FastAPI includes the rejected input in this exception's repr.
                error = DomainError("invalid_parameter", 422)
            except ProxyError as exc:
                error = DomainError(
                    exc.code, 422 if exc.code == "proxy_configuration_error" else 503
                )
            raise error

        return private


router = APIRouter(
    prefix="/admin/api/managed-proxy",
    dependencies=[Depends(require_admin)],
    route_class=_PrivateRoute,
)


class ConfigPatch(ResourceInput):
    model_config = ConfigDict(hide_input_in_errors=True)
    nullable = frozenset({"username", "upstream_host", "upstream_port"})
    upstream_host: str | None = None
    upstream_port: int | None = None
    username: str | None = Field(default=None, repr=False)
    remote_dns_url: str | None = None
    probe_url: str | None = None
    probe_interval_seconds: int | None = None
    connect_timeout_seconds: int | None = None
    probe_timeout_seconds: int | None = None


class PasswordInput(ResourceInput):
    model_config = ConfigDict(hide_input_in_errors=True)
    password: SecretStr = Field(min_length=1, repr=False)


class EnableInput(ResourceInput):
    confirm_global_route: bool = False


class CopiedRouteRecoveryInput(ResourceInput):
    confirm_copied_database: bool


class ManagedProxyPublicConfig(BaseModel):
    enabled: bool
    upstream_host: str | None
    upstream_port: int | None
    username_configured: bool
    password_configured: bool
    remote_dns_url: str
    probe_url: str
    probe_interval_seconds: int
    connect_timeout_seconds: int
    probe_timeout_seconds: int


class ManagedProxyView(BaseModel):
    config: ManagedProxyPublicConfig
    snapshot: ManagedProxySnapshot
    platform: Literal["linux", "win32"]


class UpstreamTestView(ManagedProxyView):
    test: ProbeSummary


def manager(request: Request) -> ManagedTunnelManager:
    return request.app.state.managed_proxy


Manager = Annotated[ManagedTunnelManager, Depends(manager)]


async def mutation(
    request: Request, service: Manager
) -> AsyncIterator[ManagedTunnelManager]:
    lock: asyncio.Lock = request.app.state.managed_proxy_mutation
    if lock.locked():
        raise DomainError("resource_conflict", 409)
    async with lock:
        if (await service.status()).phase in {
            "starting",
            "verifying",
            "degraded",
            "stopping",
        }:
            raise DomainError("resource_conflict", 409)
        yield service


Mutation = Annotated[ManagedTunnelManager, Depends(mutation)]


def _validate(
    current: ManagedProxyConfig, patch: dict[str, object]
) -> ManagedProxyConfig:
    try:
        return ManagedProxyConfig.model_validate(
            current.model_dump(include=set(CONFIG_FIELDS)) | patch
        )
    except ValidationError:
        pass
    raise DomainError("proxy_configuration_error", 422)


async def _view(manager: ManagedTunnelManager) -> ManagedProxyView:
    config = await manager.settings.get_nonsecret()
    public = ManagedProxyPublicConfig.model_validate(
        config.model_dump(exclude={"username"})
        | {
            "username_configured": config.username is not None,
            "password_configured": config.password_configured
            and await manager.settings.password_is_configured(),
        }
    )
    return ManagedProxyView(
        config=public, snapshot=await manager.status(), platform=manager.platform.name
    )


async def _result(
    manager: ManagedTunnelManager, snapshot: ManagedProxySnapshot
) -> ManagedProxyView:
    if snapshot.error_code:
        raise ProxyError(snapshot.error_code)
    return await _view(manager)


@router.get("")
async def status(service: Manager) -> ManagedProxyView:
    return await _view(service)


@router.patch("/config")
async def update_config(payload: ConfigPatch, service: Mutation) -> ManagedProxyView:
    patch = payload.model_dump(exclude_unset=True)
    if (await service.status()).phase == "disabled":
        await service.edit_disabled(patch=patch)
        return await _view(service)
    current = await service.desired_config()
    candidate = _validate(current, patch)
    return await _result(service, await service.apply(candidate, None, current.enabled))


@router.put("/password")
async def set_password(payload: PasswordInput, service: Mutation) -> ManagedProxyView:
    if (await service.status()).phase == "disabled":
        await service.edit_disabled(password=payload.password.get_secret_value())
        return await _view(service)
    current = await service.desired_config()
    candidate = _validate(current, {})
    result = await service.apply(
        candidate, payload.password.get_secret_value(), current.enabled
    )
    return await _result(service, result)


@router.delete("/password")
async def clear_password(
    service: Mutation, payload: ResourceInput = ResourceInput()
) -> ManagedProxyView:
    if (await service.status()).phase == "disabled":
        await service.edit_disabled()
        return await _view(service)
    return await _result(service, await service.clear_password())


@router.post("/test")
async def test_upstream(
    service: Manager, payload: ConfigPatch = ConfigPatch()
) -> UpstreamTestView:
    result = await service.test_upstream(payload.model_dump(exclude_unset=True))
    if result.error_code:
        raise ProxyError(result.error_code)
    view = await _view(service)
    return UpstreamTestView(**view.model_dump(), test=result)


@router.post("/enable")
async def enable(
    service: Mutation, payload: EnableInput = EnableInput()
) -> ManagedProxyView:
    if (await service.status()).phase != "disabled":
        raise DomainError("resource_conflict", 409)
    candidate = _validate(await service.settings.get_nonsecret(), {"enabled": True})
    return await _result(
        service, await service.apply(candidate, None, payload.confirm_global_route)
    )


@router.post("/disable")
async def disable(
    service: Mutation, payload: ResourceInput = ResourceInput()
) -> ManagedProxyView:
    if (await service.status()).phase == "disabled":
        raise DomainError("resource_conflict", 409)
    return await _result(service, await service.disable())


@router.post("/retry")
async def retry(
    service: Mutation, payload: ResourceInput = ResourceInput()
) -> ManagedProxyView:
    if (await service.status()).phase not in {"suspended", "error"}:
        raise DomainError("resource_conflict", 409)
    return await _result(service, await service.retry())


@router.post("/recover-copied-routes")
async def recover_copied_routes(
    service: Mutation, payload: CopiedRouteRecoveryInput
) -> ManagedProxyView:
    await service.recover_copied_routes(confirmed=payload.confirm_copied_database)
    return await _view(service)
