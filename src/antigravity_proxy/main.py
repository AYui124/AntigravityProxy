from collections.abc import AsyncIterator, Callable, Collection
from contextlib import asynccontextmanager

from fastapi import FastAPI

from antigravity_proxy.agy.login import LoginSlot
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.api.admin import agy_login, api_keys, models, workspaces
from antigravity_proxy.api.admin import settings as admin_settings
from antigravity_proxy.api.admin.auth import router as auth_router
from antigravity_proxy.api.errors import register_error_handlers
from antigravity_proxy.api.middleware import RequestMiddleware, proxy_networks
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.logging import configure_logging
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.security.secrets import new_token
from antigravity_proxy.services.admin_auth import AdminAuthService, print_setup_token
from antigravity_proxy.services.system_settings import SystemSettingsService
from antigravity_proxy.settings import Settings, load_settings


def create_app(
    settings: Settings | None = None,
    *,
    token_generator: Callable[[], str] = new_token,
    output_sink: Callable[[str], None] = print_setup_token,
    model_catalog: Callable[[], Collection[str]] = tuple,
) -> FastAPI:
    config = settings if settings is not None else load_settings()
    configure_logging(config)
    paths = AppPaths.from_settings(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(config)
        try:
            run_migrations(config.database_url)
            factory = session_factory(engine)
            app.state.session_factory = factory
            public = await SystemSettingsService(factory, config.trusted_proxies).get()
            app.state.proxy_networks = proxy_networks(public.trusted_proxies)
            configure_logging(public)
            service = AdminAuthService(
                factory, paths.data_dir, token_generator=token_generator
            )
            await service.initialize(output_sink=output_sink)
            app.state.admin_auth = service
            manager = AgyManager.from_settings(config, factory)
            app.state.agy_manager = manager
            app.state.agy_login = LoginSlot(manager)
            try:
                yield
            finally:
                await app.state.agy_login.shutdown()
        finally:
            await engine.dispose()

    app = FastAPI(title="AntigravityProxy", lifespan=lifespan)
    register_error_handlers(app)
    app.add_middleware(RequestMiddleware, max_body_bytes=config.max_request_body_bytes)
    app.state.proxy_networks = proxy_networks(config.trusted_proxies)
    app.state.settings = config
    app.state.paths = paths
    app.state.model_catalog = model_catalog
    app.include_router(auth_router)
    app.include_router(agy_login.router)
    app.include_router(api_keys.router)
    app.include_router(workspaces.router)
    app.include_router(models.router)
    app.include_router(admin_settings.router)

    @app.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    return app
