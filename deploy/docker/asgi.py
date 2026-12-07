"""Serve the built admin frontend from the Docker runtime."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.convertors import PathConvertor, register_url_convertor

from antigravity_proxy.main import create_app as create_proxy_app

DIST = Path(__file__).resolve().parents[2] / "web/dist"


class AdminPageConvertor(PathConvertor):
    # Leave API paths to the router's redirect and method handling.
    regex = r"(?!api(?:/|$)).*"


register_url_convertor("docker_admin_page", AdminPageConvertor())


def create_app() -> FastAPI:
    app = create_proxy_app()
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="admin-assets")

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/{page:docker_admin_page}", include_in_schema=False)
    async def admin_page() -> FileResponse:
        return FileResponse(DIST / "index.html")

    return app
