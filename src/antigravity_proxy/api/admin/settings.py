from typing import Annotated

from fastapi import Depends, Request

from antigravity_proxy.api.admin.resources import resource_router
from antigravity_proxy.services.system_settings import (
    PublicSettings,
    SystemSettingsService,
)

router = resource_router()


def settings(request: Request) -> SystemSettingsService:
    return SystemSettingsService(
        request.app.state.session_factory, request.app.state.settings.trusted_proxies
    )


Service = Annotated[SystemSettingsService, Depends(settings)]


@router.get("/settings")
async def get_settings(service: Service) -> PublicSettings:
    return await service.get()


@router.patch("/settings")
async def update_settings(patch: dict[str, object], service: Service) -> PublicSettings:
    return await service.update(patch)
