from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.convertors import PathConvertor, register_url_convertor


class AdminPageConvertor(PathConvertor):
    # The router owns API redirects, method handling and missing endpoints.
    regex = r"(?!api(?:/|$)).*"


register_url_convertor("admin_page", AdminPageConvertor())


def mount_admin_frontend(app: FastAPI, dist: Path) -> None:
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="admin-assets")

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/{page:admin_page}", include_in_schema=False)
    async def admin_page() -> FileResponse:
        return FileResponse(dist / "index.html")
