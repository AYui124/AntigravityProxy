"""Authenticated interactive login via the singleton login slot."""

import asyncio

from fastapi import APIRouter, WebSocket

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.login import AgyLoginSession
from antigravity_proxy.api.admin.socket import (
    SocketClose,
    authenticate,
    receive_frame,
    serve_admin_socket,
)

router = APIRouter(prefix="/admin/api")


async def _input(ws: WebSocket, session: AgyLoginSession, token: str) -> None:
    while True:
        frame = await receive_frame(ws)
        if frame == {"type": "cancel"}:
            return
        if set(frame) == {"type", "code"} and frame["type"] == "code":
            await authenticate(ws, token)
            if await session.submit_code(frame.pop("code")):
                continue
        raise SocketClose(4400, "invalid message")


async def _output(ws: WebSocket, session: AgyLoginSession, token: str) -> None:
    async for event in session.events():
        await authenticate(ws, token)
        async with asyncio.timeout(5):
            await ws.send_json({"type": event.type, "value": event.value})


async def _relay(ws: WebSocket, session: AgyLoginSession, token: str) -> None:
    inbound = asyncio.create_task(_input(ws, session, token))
    outbound = asyncio.create_task(_output(ws, session, token))
    try:
        done, _ = await asyncio.wait(
            (inbound, outbound), return_when=asyncio.FIRST_COMPLETED
        )
        if inbound in done:
            await inbound
            # An explicit cancel receives the final settled process status.
            await session.cancel()
        await outbound
    finally:
        inbound.cancel()
        outbound.cancel()
        await wait_for_cleanup(
            asyncio.gather(inbound, outbound, return_exceptions=True)
        )


async def _login(ws: WebSocket, token: str) -> None:
    session = AgyLoginSession(ws.app.state.agy_login)
    try:
        if not await session.start():
            async with asyncio.timeout(5):
                await ws.send_json({"type": "status", "value": "busy"})
            return
        await _relay(ws, session, token)
    finally:
        await session.cancel()


@router.websocket("/agy/login")
async def agy_login(ws: WebSocket) -> None:
    await serve_admin_socket(ws, _login)
