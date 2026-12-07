import re

from fastapi import Request
from pydantic import Field, field_validator

from antigravity_proxy.agy.monitor import AgyMonitor, HealthSnapshot, RuntimeReadiness
from antigravity_proxy.agy.parsers import ModelsSnapshot, UsageSnapshot
from antigravity_proxy.api.admin.resources import resource_router

router = resource_router()


class AdminModels(ModelsSnapshot):
    # Text that syntactically resembles a model ID can be native diagnostic
    # output. Internal alias resolution uses the private monitor catalog.
    ids: tuple[str, ...] = Field(default=(), exclude=True, repr=False)
    raw: object = Field(default=None, exclude=True, repr=False)


class AdminUsage(UsageSnapshot):
    raw: object = Field(default=None, exclude=True, repr=False)


class AdminHealth(HealthSnapshot):
    catalog: tuple[str, ...] | None = Field(default=None, exclude=True, repr=False)
    models: AdminModels = AdminModels()
    usage: AdminUsage = AdminUsage()
    readiness: RuntimeReadiness

    @field_validator("version")
    @classmethod
    def release_version(cls, value: str | None) -> str | None:
        # Prerelease/build identifiers are arbitrary CLI-provided strings.
        if value and (release := re.fullmatch(r"(\d+\.\d+\.\d+)(?:[-+].*)?", value)):
            return release[1]
        return None


@router.get("/agy/readiness")
async def readiness(request: Request) -> RuntimeReadiness:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return await monitor.runtime_readiness()


@router.get("/agy/health")
async def health(request: Request) -> AdminHealth:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return AdminHealth(
        **monitor.snapshot.model_dump(), readiness=await monitor.runtime_readiness()
    )


@router.post("/agy/refresh")
async def refresh(request: Request) -> AdminHealth:
    monitor: AgyMonitor = request.app.state.agy_monitor
    await monitor.probe()
    return await health(request)
