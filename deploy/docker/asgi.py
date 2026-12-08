"""Serve the built admin frontend from the Docker runtime."""

from pathlib import Path

from fastapi import FastAPI

from antigravity_proxy.frontend import mount_admin_frontend
from antigravity_proxy.main import create_app as create_proxy_app

DIST = Path(__file__).resolve().parents[2] / "web/dist"


def create_app() -> FastAPI:
    app = create_proxy_app()
    mount_admin_frontend(app, DIST)
    return app
