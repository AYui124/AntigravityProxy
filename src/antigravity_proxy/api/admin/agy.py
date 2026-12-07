from fastapi import Request

from antigravity_proxy.agy.monitor import AgyMonitor, HealthSnapshot
from antigravity_proxy.api.admin.resources import resource_router

router = resource_router()


@router.get("/agy/health")
async def health(request: Request) -> HealthSnapshot:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return monitor.snapshot


@router.post("/agy/refresh")
async def refresh(request: Request) -> HealthSnapshot:
    monitor: AgyMonitor = request.app.state.agy_monitor
    return await monitor.probe()
