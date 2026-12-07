"""Serve the built admin frontend from the Docker runtime."""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from antigravity_proxy.main import create_app as create_proxy_app

DIST = Path(__file__).resolve().parents[2] / "web/dist"


def create_app() -> FastAPI:
    app = create_proxy_app()
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="admin-assets")

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/{page:path}", include_in_schema=False)
    async def admin_page(page: str = "") -> FileResponse:
        if page == "api" or page.startswith("api/"):
            raise HTTPException(status_code=404)
        return FileResponse(DIST / "index.html")

    return app
