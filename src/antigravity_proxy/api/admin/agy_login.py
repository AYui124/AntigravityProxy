"""Authenticated, origin-bound WebSocket for the official interactive login."""

import asyncio
import json
from contextlib import suppress
from urllib.parse import urlsplit

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.agy.login import AgyLoginSession
from antigravity_proxy.api.admin.auth import COOKIE
from antigravity_proxy.api.middleware import client_identity
from antigravity_proxy.security.secrets import valid_csrf
from antigravity_proxy.services.admin_auth import AuthError

router = APIRouter(prefix="/admin/api")
_FRAME_LIMIT = 8192


class _Close(Exception):
    def __init__(self, code: int, reason: str):
        self.code = code
        self.reason = reason


def _same_origin(ws: WebSocket) -> bool:
    origins = ws.headers.getlist("origin")
    _, scheme = client_identity(ws.scope, ws.headers, ws.app.state.proxy_networks)
    if scheme not in {"wss", "https"} or len(origins) != 1 or ws.scope["query_string"]:
        return False
    try:
        if any(ord(c) < 33 or c in "?#\\" for c in origins[0]):
            return False
        origin = urlsplit(origins[0])
        target = ws.url
        return (
            origin.scheme == "https"
            and origin.hostname is not None
            and origin.username is None
            and origin.password is None
            and not (origin.path or origin.query or origin.fragment)
            and origin.hostname == target.hostname
            and (443 if origin.port is None else origin.port)
            == (443 if target.port is None else target.port)
        )
    except ValueError:
        return False


async def _authenticate(ws: WebSocket, token: str) -> None:
    if not token or len(token) > 256 or not token.isascii():
        raise _Close(4401, "authentication required")
    try:
        await ws.app.state.admin_auth.authenticate(token)
    except AuthError:
        raise _Close(4401, "authentication required") from None


async def _frame(ws: WebSocket) -> dict[str, str]:
    frame = await ws.receive()
    if frame["type"] == "websocket.disconnect":
        raise WebSocketDisconnect
    raw = frame.get("text")
    if not isinstance(raw, str) or len(raw) > _FRAME_LIMIT:
        raise _Close(4400, "invalid message")
    try:
        if len(raw.encode()) > _FRAME_LIMIT:
            raise ValueError
        data = json.loads(raw)
        if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
            return data
    except (ValueError, RecursionError):
        pass
    raise _Close(4400, "invalid message")


async def _prove(ws: WebSocket, token: str) -> None:
    try:
        async with asyncio.timeout(5):
            frame = await _frame(ws)
        if (
            set(frame) == {"type", "token"}
            and frame["type"] == "csrf"
            and frame["token"].isascii()
            and valid_csrf(token, frame["token"])
        ):
            return
    except (TimeoutError, _Close):
        pass
    raise _Close(4403, "invalid proof")


async def _input(ws: WebSocket, session: AgyLoginSession, token: str) -> None:
    while True:
        frame = await _frame(ws)
        if frame == {"type": "cancel"}:
            return
        if set(frame) == {"type", "code"} and frame["type"] == "code":
            await _authenticate(ws, token)
            if await session.submit_code(frame.pop("code")):
                continue
        raise _Close(4400, "invalid message")


async def _output(ws: WebSocket, session: AgyLoginSession, token: str) -> None:
    async for event in session.events():
        await _authenticate(ws, token)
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


@router.websocket("/agy/login")
async def agy_login(ws: WebSocket) -> None:
    session: AgyLoginSession | None = None
    code, reason = 1000, "finished"
    try:
        token = ws.cookies.get(COOKIE, "")
        await _authenticate(ws, token)
        if not _same_origin(ws):
            raise _Close(4403, "forbidden")
        await ws.accept()
        await _prove(ws, token)
        await _authenticate(ws, token)
        session = AgyLoginSession(ws.app.state.agy_login)
        if not await session.start():
            async with asyncio.timeout(5):
                await ws.send_json({"type": "status", "value": "busy"})
            return
        await _relay(ws, session, token)
    except _Close as exc:
        code, reason = exc.code, exc.reason
    except (WebSocketDisconnect, OSError):
        return
    except TimeoutError:
        code, reason = 1011, "send timeout"
    finally:
        if session is not None:
            await session.cancel()
        with suppress(WebSocketDisconnect, OSError, RuntimeError, TimeoutError):
            async with asyncio.timeout(5):
                await ws.close(code, reason)
