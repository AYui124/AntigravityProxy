from fastapi import FastAPI

from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings, load_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is None:
        settings = load_settings()

    app = FastAPI(title="AntigravityProxy")
    app.state.settings = settings
    app.state.paths = AppPaths.from_settings(settings)

    @app.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    return app
