from fastapi import Request

from antigravity_proxy.agy.monitor import AgyMonitor, HealthSnapshot, RuntimeReadiness
from antigravity_proxy.api.admin.resources import resource_router

router = resource_router()


class AdminHealth(HealthSnapshot):
    readiness: RuntimeReadiness


# Vendor extension keys may themselves contain private text or addresses.
# The internal snapshots retain structured evidence for schema diagnostics.
_HEALTH_EXCLUDE = {"models": {"raw"}, "usage": {"raw"}}


@router.get("/agy/readiness")
async def readiness(request: Request) -> RuntimeReadiness:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return await monitor.runtime_readiness()


@router.get("/agy/health", response_model_exclude=_HEALTH_EXCLUDE)
async def health(request: Request) -> AdminHealth:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return AdminHealth(
        **monitor.snapshot.model_dump(), readiness=await monitor.runtime_readiness()
    )


@router.post("/agy/refresh", response_model_exclude=_HEALTH_EXCLUDE)
async def refresh(request: Request) -> AdminHealth:
    monitor: AgyMonitor = request.app.state.agy_monitor
    await monitor.probe()
    return await health(request)
