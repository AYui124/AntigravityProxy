"""Serve the built admin frontend from the Docker runtime."""

import asyncio
import os
from pathlib import Path

import dns.asyncresolver
from fastapi import FastAPI

from antigravity_proxy.frontend import mount_admin_frontend
from antigravity_proxy.main import create_app as create_proxy_app
from antigravity_proxy.managed_proxy.platforms.linux import (
    LinuxKernel,
    routable_nameservers,
)
from antigravity_proxy.managed_proxy.types import ProxyError

DIST = Path(__file__).resolve().parents[2] / "web/dist"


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
    mount_admin_frontend(app, DIST)
    return app
