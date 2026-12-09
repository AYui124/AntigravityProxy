"""Session, origin and CSRF boundary for administrative WebSockets."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from contextlib import suppress
from urllib.parse import urlsplit

from fastapi import WebSocket, WebSocketDisconnect

from antigravity_proxy.agy.commands import wait_for_cleanup
from antigravity_proxy.api.admin.auth import COOKIE
from antigravity_proxy.api.middleware import client_identity
from antigravity_proxy.security.secrets import valid_csrf
from antigravity_proxy.services.admin_auth import AuthError

_FRAME_LIMIT = 8192
_SESSION_CHECK_SECONDS = 2


class SocketClose(Exception):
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


async def authenticate(ws: WebSocket, token: str) -> None:
    if not token or len(token) > 256 or not token.isascii():
        raise SocketClose(4401, "authentication required")
    try:
        await ws.app.state.admin_auth.authenticate(token)
    except AuthError:
        raise SocketClose(4401, "authentication required") from None


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


async def receive_frame(ws: WebSocket) -> dict[str, str]:
    frame = await ws.receive()
    if frame["type"] == "websocket.disconnect":
        raise WebSocketDisconnect
    raw = frame.get("text")
    if not isinstance(raw, str) or len(raw) > _FRAME_LIMIT:
        raise SocketClose(4400, "invalid message")
    try:
        if len(raw.encode()) > _FRAME_LIMIT:
            raise ValueError
        data = json.loads(raw, object_pairs_hook=_unique_fields)
        if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
            return data
    except (ValueError, RecursionError):
        pass
    raise SocketClose(4400, "invalid message")


async def _prove(ws: WebSocket, token: str) -> None:
    try:
        async with asyncio.timeout(5):
            frame = await receive_frame(ws)
        if (
            set(frame) == {"type", "token"}
            and frame["type"] == "csrf"
            and frame["token"].isascii()
            and valid_csrf(token, frame["token"])
        ):
            return
    except (TimeoutError, SocketClose):
        pass
    raise SocketClose(4403, "invalid proof")


async def _run_while_authenticated(
    ws: WebSocket, token: str, handler: Callable[[WebSocket, str], Awaitable[None]]
) -> None:
    operation = asyncio.ensure_future(handler(ws, token))
    try:
        while True:
            done, _ = await asyncio.wait((operation,), timeout=_SESSION_CHECK_SECONDS)
            if done:
                await operation
                return
            # This read also catches natural expiry while the CLI is silent.
            # A stalled session store must not leave the child unsupervised.
            async with asyncio.timeout(5):
                await authenticate(ws, token)
    finally:
        operation.cancel()
        await wait_for_cleanup(asyncio.gather(operation, return_exceptions=True))


async def serve_admin_socket(
    ws: WebSocket, handler: Callable[[WebSocket, str], Awaitable[None]]
) -> None:
    code, reason = 1000, "finished"
    try:
        token = ws.cookies.get(COOKIE, "")
        await authenticate(ws, token)
        if not _same_origin(ws):
            raise SocketClose(4403, "forbidden")
        await ws.accept()
        await _prove(ws, token)
        await authenticate(ws, token)
        await _run_while_authenticated(ws, token, handler)
    except SocketClose as exc:
        code, reason = exc.code, exc.reason
    except (WebSocketDisconnect, OSError):
        return
    except TimeoutError:
        code, reason = 1011, "timeout"
    finally:
        with suppress(WebSocketDisconnect, OSError, RuntimeError, TimeoutError):
            async with asyncio.timeout(5):
                await ws.close(code, reason)
