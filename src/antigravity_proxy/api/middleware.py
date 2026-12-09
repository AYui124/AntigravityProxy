"""HTTP safety policy at the ASGI boundary, before any endpoint consumes input."""

import logging
import re
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from secrets import token_hex

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from antigravity_proxy.api.errors import DomainError, domain_response
from antigravity_proxy.logging import current_request_id

type Address = IPv4Address | IPv6Address
type Networks = tuple[IPv4Network | IPv6Network, ...]
_TOKEN_CHAR = r"[a-zA-Z0-9!#$%&'*+.^_\x60|~-]"
_REQUEST_ID = re.compile(_TOKEN_CHAR + r"{1,128}")
# ApiKeyService encodes 8 prefix bytes as hex and 32 secret bytes as base64url.
# In the final base64 character the two unused bits are zero.
_ISSUED_API_KEY = re.compile(r"agp_[0-9a-f]{16}\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
_logger = logging.getLogger("antigravity_proxy.request")


def proxy_networks(entries: list[str]) -> Networks:
    return tuple(ip_network(entry) for entry in entries)


# RFC 7239 values are HTTP tokens or quoted strings. A quoted extension may
# contain commas and semicolons, so splitting the raw field on either is unsafe.
_TOKEN = _TOKEN_CHAR + "+"
_QUOTED = r'"(?:[^\x00-\x08\x0a-\x1f\x7f"\\]|\\[\t\x20-\x7e\x80-\xff])*"'
_PAIR = re.compile(rf"[ \t]*({_TOKEN})=({_TOKEN}|{_QUOTED})[ \t]*([,;]|\Z)")
_NODE = re.compile(r"(?:\[([a-fA-F0-9:.]+)\]|([0-9.]+))(?::([0-9]{1,5}))?")


def _forwarded_hops(fields: list[str]) -> list[tuple[Address, str | None]]:
    text = ",".join(fields)
    position = 0
    hops: list[tuple[Address, str | None]] = []
    params: dict[str, str] = {}
    while True:
        pair = _PAIR.match(text, position)
        if not pair:
            raise ValueError
        name, value, delimiter = pair.groups()
        name = name.lower()
        if name in params:
            raise ValueError
        if value.startswith('"'):
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        params[name] = value
        position = pair.end()
        if delimiter == ";":
            continue
        node = _NODE.fullmatch(params.get("for", ""))
        if not node:
            raise ValueError
        ipv6, ipv4, port = node.groups()
        if port is not None and not (0 < int(port) <= 65535):
            raise ValueError
        address = IPv6Address(ipv6) if ipv6 else IPv4Address(ipv4)
        proto = params.get("proto")
        if proto is not None:
            proto = proto.lower()
            if proto not in {"http", "https"}:
                raise ValueError
        hops.append((address, proto))
        if not delimiter:
            return hops
        params.clear()


def client_identity(
    scope: Scope, headers: Headers, networks: Networks
) -> tuple[str | None, str]:
    peer = scope.get("client")
    scheme = scope.get("scheme", "http")
    if not peer:
        return None, scheme
    try:
        current = ip_address(peer[0])
    except ValueError:
        return None, scheme
    if not any(current in network for network in networks):
        return str(current), scheme

    forwarded = headers.getlist("forwarded")
    if forwarded:
        try:
            hops = _forwarded_hops(forwarded)
        except ValueError:
            return str(current), scheme
        effective_scheme = scheme
        for address, proto in reversed(hops):
            if not any(current in network for network in networks):
                break
            current, effective_scheme = address, proto or scheme
        return str(current), effective_scheme

    # Each trusted hop vouches only for the address immediately to its left.
    for field in reversed(headers.getlist("x-forwarded-for")):
        for item in reversed(field.split(",")):
            if not any(current in network for network in networks):
                break
            try:
                if "%" in item:  # Zone IDs are interface-local and cannot be forwarded.
                    raise ValueError
                current = ip_address(item.strip())
            except ValueError:
                return peer[0], scheme
    protocols = headers.getlist("x-forwarded-proto")
    if len(protocols) == 1 and protocols[0] in {"http", "https"}:
        scheme = protocols[0]
    return str(current), scheme


def _check_length(headers: Headers, limit: int) -> None:
    lengths = headers.getlist("content-length")
    if not lengths:
        return
    if len(lengths) != 1 or not re.fullmatch("[0-9]+", lengths[0]):
        raise DomainError("bad_request", 400)
    # Compare decimal text without converting arbitrary-length header values to int.
    size = lengths[0].lstrip("0")
    ceiling = str(limit)
    if (len(size), size) > (len(ceiling), ceiling):
        raise DomainError("payload_too_large", 413)


async def _read_body(receive: Receive, limit: int) -> bytes | None:
    buffer = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None
        chunk = message.get("body", b"")
        if len(buffer) + len(chunk) > limit:
            raise DomainError("payload_too_large", 413)
        if not buffer and not message.get("more_body"):
            return chunk
        buffer.extend(chunk)
        if not message.get("more_body"):
            return bytes(buffer)


class RequestMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        supplied = headers.getlist("x-request-id")
        request_id = (
            supplied[0]
            if len(supplied) == 1
            and _REQUEST_ID.fullmatch(supplied[0])
            and not _ISSUED_API_KEY.search(supplied[0])
            else token_hex(16)
        )
        client_ip, scheme = client_identity(
            scope, headers, scope["app"].state.proxy_networks
        )
        scope.setdefault("state", {}).update(
            request_id=request_id, client_ip=client_ip, scheme=scheme
        )
        token = current_request_id.set(request_id)

        status: int | None = None
        failed = False

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                outgoing = MutableHeaders(scope=message)
                outgoing["X-Request-ID"] = request_id
                route = scope.get("route")
                if getattr(route, "path", "").startswith("/admin/api/"):
                    outgoing["Cache-Control"] = "no-store"
            await send(message)
            if message["type"] == "http.response.start":
                status = message["status"]

        try:
            try:
                _check_length(headers, self.max_body_bytes)
                body = await _read_body(receive, self.max_body_bytes)
            except DomainError as exc:
                await domain_response(exc, request_id)(scope, receive, send_with_id)
                return
            if body is None:  # The client disconnected before completing the upload.
                return

            async def replay() -> Message:
                nonlocal body
                if body is not None:
                    chunk, body = body, None
                    return {"type": "http.request", "body": chunk, "more_body": False}
                return await receive()

            await self.app(scope, replay, send_with_id)
        except Exception:
            failed = True
            if status is None:
                status = 500  # The outer server-error handler will send the response.
            raise
        finally:
            try:
                if status is not None:
                    method = scope["method"]
                    _logger.log(
                        logging.ERROR if failed else logging.INFO,
                        "request failed" if failed else "request",
                        extra={
                            "method": method if method in _METHODS else "OTHER",
                            "status": status,
                        },
                    )
            finally:
                current_request_id.reset(token)
