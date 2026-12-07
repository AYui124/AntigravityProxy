"""Serve the built admin frontend from the Docker runtime."""

import asyncio
import os
from pathlib import Path

import dns.asyncresolver
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.convertors import PathConvertor, register_url_convertor

from antigravity_proxy.main import create_app as create_proxy_app
from antigravity_proxy.managed_proxy.platforms.linux import (
    LinuxKernel,
    routable_nameservers,
)
from antigravity_proxy.managed_proxy.types import ProxyError

DIST = Path(__file__).resolve().parents[2] / "web/dist"


class AdminPageConvertor(PathConvertor):
    # Leave API paths to the router's redirect and method handling.
    regex = r"(?!api(?:/|$)).*"


register_url_convertor("docker_admin_page", AdminPageConvertor())


async def check_provisioning_dns() -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 5
    try:
        async with asyncio.timeout_at(deadline):
            servers = await asyncio.to_thread(routable_nameservers, LinuxKernel())
            for address in servers:
                resolver = dns.asyncresolver.Resolver(configure=False)
                resolver.nameservers = [str(address)]
                remaining = deadline - loop.time()
                if remaining <= 0 or not await resolver.resolve(
                    "www.google.com.", "A", lifetime=remaining, search=False
                ):
                    raise ProxyError("proxy_dns_failed")
    except Exception:
        raise ProxyError("proxy_dns_failed") from None


def create_app() -> FastAPI:
    app = create_proxy_app(
        disabled_startup_check=check_provisioning_dns
        if os.environ.get("ANTIGRAVITY_DOCKER_MANAGED_TUN") == "1"
        else None,
    )
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="admin-assets")

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/{page:docker_admin_page}", include_in_schema=False)
    async def admin_page() -> FileResponse:
        return FileResponse(DIST / "index.html")

    return app
