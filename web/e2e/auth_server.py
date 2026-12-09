"""Loopback-only Playwright fixture serving the production build and real API."""

import socket
import sys
import threading
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import uvicorn
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


def serve():
    # Parent supplies the test-only bootstrap secret via an anonymous pipe.
    token = sys.stdin.readline().strip()
    if not token:
        raise ValueError("Missing test bootstrap input")
    dist = Path(__file__).resolve().parents[1] / "dist"
    with (
        TemporaryDirectory(prefix="admin-browser-") as directory,
        socket.socket() as sock,
        patch.object(AgyLocator, "_system_candidates", lambda self: iter(())),
    ):
        factories = {}
        if "--proxy-fixture" in sys.argv:
            from proxy_fixture import proxy_factories

            factories = proxy_factories()
        app = create_app(
            Settings(data_dir=Path(directory)),
            token_generator=lambda: token,
            output_sink=lambda _: None,
            **factories,
        )
        ssl_options = {}
        if "--agy-fixture" in sys.argv:
            from agy_fixture import configure, https_config

            configure(app, token)
            ssl_options = https_config(Path(directory))
        app.mount("/assets", StaticFiles(directory=dist / "assets"))

        @app.get("/admin")
        @app.get("/admin/{page}")
        async def index():
            return FileResponse(dist / "index.html")

        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                access_log=False,
                log_level="error",
                # Windows asyncio can retain an idle TLS transport after every
                # HTTP/WS handler exits. Still run the application lifespan teardown.
                timeout_graceful_shutdown=5,
                **ssl_options,
            )
        )

        def supervise():
            # Uvicorn listens only after application initialization.
            while not server.started and not server.should_exit:
                time.sleep(0.02)
            print(sock.getsockname()[1], flush=True)
            sys.stdin.read()
            server.should_exit = True

        threading.Thread(target=supervise, daemon=True).start()
        server.run(sockets=[sock])


if __name__ == "__main__":
    serve()
