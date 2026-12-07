"""Confirmed AgyManager installations and updates bound to an admin session."""

import asyncio

from fastapi import APIRouter, WebSocket

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.api.admin.socket import (
    SocketClose,
    authenticate,
    receive_frame,
    serve_admin_socket,
)

router = APIRouter(prefix="/admin/api")
_PHASES = {"downloading", "installing", "updating", "verifying"}


async def _lifecycle(ws: WebSocket, token: str) -> None:
    async with asyncio.timeout(5):
        frame = await receive_frame(ws)
    operation = frame.get("type")
    if operation not in ("install", "update") or frame != {
        "type": operation,
        "confirm": "true",
    }:
        raise SocketClose(4400, "invalid operation")
    await authenticate(ws, token)
    lock: asyncio.Lock = ws.app.state.agy_mutation
    if lock.locked():
        async with asyncio.timeout(5):
            await ws.send_json({"type": "status", "value": "busy"})
        return
    async with lock:
        manager: AgyManager = ws.app.state.agy_manager
        queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=8)

        def progress(phase: str) -> None:
            if phase in _PHASES:
                queue.put_nowait(("progress", phase))

        async def mutate() -> None:
            try:
                async with asyncio.timeout(420):
                    await (
                        manager.install(progress)
                        if operation == "install"
                        else manager.update(progress)
                    )
            except Exception:
                outcome = "failed"
            else:
                outcome = "completed"
            await queue.put(("status", outcome))

        async def output() -> None:
            while True:
                kind, value = await queue.get()
                await authenticate(ws, token)
                async with asyncio.timeout(5):
                    await ws.send_json({"type": kind, "value": value})
                if kind == "status":
                    return

        mutation = asyncio.create_task(mutate())
        outbound = asyncio.create_task(output())
        inbound = asyncio.create_task(receive_frame(ws))
        try:
            done, _ = await asyncio.wait(
                (inbound, outbound), return_when=asyncio.FIRST_COMPLETED
            )
            if inbound in done:
                if await inbound != {"type": "cancel"}:
                    raise SocketClose(4400, "invalid message")
            else:
                await outbound
                return
        finally:
            for task in (mutation, inbound, outbound):
                task.cancel()
            await wait_for_cleanup(
                asyncio.gather(mutation, inbound, outbound, return_exceptions=True)
            )
        await authenticate(ws, token)
        async with asyncio.timeout(5):
            await ws.send_json({"type": "status", "value": "cancelled"})


@router.websocket("/agy/lifecycle")
async def lifecycle(ws: WebSocket) -> None:
    await serve_admin_socket(ws, _lifecycle)
