import asyncio
import os
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Collection
from contextlib import AsyncExitStack, asynccontextmanager
from functools import partial
from pathlib import Path
from typing import Protocol, cast

from fastapi import FastAPI

from antigravity_proxy.acp.process import AcpProcessManager
from antigravity_proxy.acp.session import AcpRuntimeError, AcpSession
from antigravity_proxy.acp.workspace_client import WorkspaceAcpClient
from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.environment import AgyEnvironmentProvider
from antigravity_proxy.agy.login import LoginSlot
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.monitor import AgyMonitor
from antigravity_proxy.agy.process_registry import AgyProcessRegistry
from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.api.admin import (
    agy,
    agy_lifecycle,
    agy_login,
    api_keys,
    managed_proxy_router,
    models,
    workspaces,
)
from antigravity_proxy.api.admin import settings as admin_settings
from antigravity_proxy.api.admin.auth import router as auth_router
from antigravity_proxy.api.errors import DomainError, register_error_handlers
from antigravity_proxy.api.middleware import RequestMiddleware, proxy_networks
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.frontend import mount_admin_frontend
from antigravity_proxy.logging import configure_logging
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.manager import ManagedTunnelManager
from antigravity_proxy.managed_proxy.platforms.base import (
    AgyProcessGuard,
    TunnelPlatform,
)
from antigravity_proxy.managed_proxy.probes import TunnelProbes
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.types import ProxyError, ProxyErrorCode
from antigravity_proxy.paths import AppPaths, frozen_root
from antigravity_proxy.scheduler.repository import TaskRepository
from antigravity_proxy.scheduler.service import Scheduler
from antigravity_proxy.security.secrets import new_token
from antigravity_proxy.services.admin_auth import AdminAuthService, print_setup_token
from antigravity_proxy.services.system_settings import SystemSettingsService
from antigravity_proxy.services.workspaces import ResolvedWorkspace
from antigravity_proxy.settings import Settings, load_settings


class _GuardedPlatform(Protocol):
    @property
    def guard(self) -> AgyProcessGuard: ...


class _AgySessions:
    """Own one lazily started ACP service for this CLI installation."""

    def __init__(
        self, agy: AgyManager, build: Callable[[AgyInstallation], AcpProcessManager]
    ):
        self.agy = agy
        self.build = build
        self.process: AcpProcessManager | None = None
        self.lock = asyncio.Lock()

    async def create_session(
        self,
        cwd: ResolvedWorkspace,
        model: str | None = None,
        effort: str | None = None,
    ) -> AcpSession:
        async with self.lock:
            if self.process is None or not self.process.supervising:
                try:
                    installation = (await self.agy.status()).installation
                except DomainError as exc:
                    raise AcpRuntimeError(exc.code) from None
                if installation is None:
                    raise AcpRuntimeError("cli_missing")
                self.process = self.build(installation)
            process = self.process
            await process.start()
        # session/new allocates upstream before we receive its ID. Retain
        # ownership of the bounded RPCs until we can hand off or retire it.
        allocation = asyncio.create_task(process.create_session(cwd, model, effort))
        try:
            return await wait_for_cleanup(allocation)
        except asyncio.CancelledError:
            if not allocation.cancelled() and allocation.exception() is None:
                await allocation.result().retire()
            raise

    async def stop(self) -> None:
        if self.process is not None:
            await self.process.stop()


async def _close_tunnel(manager: ManagedTunnelManager) -> ProxyErrorCode | None:
    # close() joins native cleanup even on cancellation. An error snapshot
    # retains the same ownership for another pass while SQLite is still open.
    cancelled = None
    for _ in range(2):
        try:
            await manager.close()
        except asyncio.CancelledError as exc:
            cancelled = exc
        result = await manager.status()
        if result.phase == "disabled":
            if cancelled is not None:
                raise cancelled
            return None
    return result.error_code or "proxy_lost"


def _packaged_assets() -> Path:
    """Read-only source of Windows archives or the installed Linux helper."""
    if sys.platform == "win32":
        return (
            Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
            / "managed-proxy-assets"
        )
    return Path("/opt/antigravity-proxy/managed-proxy-assets")


def _tunnel_platform(
    paths: AppPaths, registry: AgyProcessRegistry, assets: Path
) -> TunnelPlatform:
    if sys.platform == "win32":
        from antigravity_proxy.managed_proxy.platforms.windows import (
            WindowsTunnelPlatform,
        )

        return WindowsTunnelPlatform(
            paths.managed_proxy_assets,
            paths.managed_proxy_state,
            verified_executable=registry.guard_identity,
            descendants_reaped=registry.descendants_reaped,
            archives=assets,
        )
    from antigravity_proxy.managed_proxy.platforms.linux import (
        LinuxEgressGuard,
        LinuxTunnelPlatform,
    )

    return LinuxTunnelPlatform(
        assets / "sing-box",
        paths.managed_proxy_state,
        docker_profile=os.environ.get("ANTIGRAVITY_DOCKER_MANAGED_TUN") == "1",
        egress=LinuxEgressGuard(assets / "managed-egress", paths.managed_proxy_state),
    )


def create_app(
    settings: Settings | None = None,
    *,
    token_generator: Callable[[], str] = new_token,
    output_sink: Callable[[str], None] = print_setup_token,
    model_catalog: Callable[[], Collection[str] | None] | None = None,
    platform_factory: Callable[
        [AppPaths, AgyProcessRegistry, Path], TunnelPlatform
    ] = _tunnel_platform,
    store_factory: Callable[[], CredentialStore] = CredentialStore,
    probe_factory: Callable[[], TunnelProbes] = TunnelProbes,
    disabled_startup_check: Callable[[], Awaitable[None]] | None = None,
    asset_factory: Callable[[], Path] = _packaged_assets,
) -> FastAPI:
    config = settings if settings is not None else load_settings()
    configure_logging(config)
    paths = AppPaths.from_settings(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(config)
        shutdown_error: ProxyErrorCode | None = None
        try:
            run_migrations(config.database_url)
            factory = session_factory(engine)
            tasks = TaskRepository(factory)
            await tasks.interrupt_unfinished()
            app.state.session_factory = factory
            public = await SystemSettingsService(factory, config.trusted_proxies).get()
            app.state.proxy_networks = proxy_networks(public.trusted_proxies)
            configure_logging(public)
            service = AdminAuthService(
                factory, paths.data_dir, token_generator=token_generator
            )
            await service.initialize(output_sink=output_sink)
            app.state.admin_auth = service
            registry = AgyProcessRegistry()
            platform = platform_factory(paths, registry, asset_factory())
            tunnel = ManagedTunnelManager(
                ManagedProxySettingsService(factory, store_factory()),
                platform,
                PrivateRuntimeFiles(paths.managed_proxy_runtime),
                probes=probe_factory(),
            )
            tunnel.register(registry)
            provider = AgyEnvironmentProvider(
                tunnel,
                registry=registry,
                guard=(lambda: cast(_GuardedPlatform, platform).guard)
                if platform.name == "win32"
                else None,
            )
            manager = AgyManager.from_settings(config, factory, provider=provider)
            app.state.managed_proxy = tunnel
            app.state.managed_proxy_mutation = asyncio.Lock()
            app.state.agy_manager = manager
            app.state.agy_mutation = asyncio.Lock()
            app.state.agy_login = LoginSlot(manager)
            app.state.create_acp_manager = partial(
                AcpProcessManager,
                locator=manager.locator,
                client_factory=WorkspaceAcpClient,
            )
            sessions = _AgySessions(manager, app.state.create_acp_manager)
            scheduler = Scheduler(
                sessions,
                tasks,
                concurrency=public.global_concurrency,
                queue_timeout_seconds=public.queue_timeout_seconds,
                network_admission=tunnel.network_admission,
                verify_network_admission=tunnel.verify_admission,
                hold_network_admission=tunnel.hold_admission,
            )
            monitor = AgyMonitor(
                manager,
                scheduler,
                factory,
                tunnel=tunnel,
                interval=public.probe_interval_seconds,
            )
            tunnel.register(monitor)
            app.state.agy_monitor = monitor
            app.state.scheduler = scheduler
            app.state.model_catalog = model_catalog or (
                lambda: monitor.snapshot.catalog
            )
            try:
                await tunnel.start(disabled_check=disabled_startup_check)
                async with AsyncExitStack() as runtime:
                    runtime.push_async_callback(sessions.stop)
                    runtime.push_async_callback(scheduler.close)
                    runtime.push_async_callback(monitor.stop)
                    await monitor.start()
                    yield
            finally:
                try:
                    shutdown_error = await _close_tunnel(tunnel)
                finally:
                    await app.state.agy_login.shutdown()
        finally:
            try:
                await engine.dispose()
            finally:
                # Report retained native ownership even if later cleanup was cancelled.
                if shutdown_error is not None:
                    raise ProxyError(shutdown_error) from None

    app = FastAPI(title="AntigravityProxy", lifespan=lifespan)
    register_error_handlers(app)
    app.add_middleware(RequestMiddleware, max_body_bytes=config.max_request_body_bytes)
    app.state.proxy_networks = proxy_networks(config.trusted_proxies)
    app.state.settings = config
    app.state.paths = paths
    app.include_router(auth_router)
    app.include_router(agy_lifecycle.router)
    app.include_router(agy_login.router)
    app.include_router(agy.router)
    app.include_router(api_keys.router)
    app.include_router(workspaces.router)
    app.include_router(models.router)
    app.include_router(admin_settings.router)
    app.include_router(managed_proxy_router)

    @app.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    if bundle := frozen_root():
        mount_admin_frontend(app, bundle / "web/dist")
    return app
