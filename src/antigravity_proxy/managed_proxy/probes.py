import asyncio
import logging
import socket
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from ipaddress import IPv6Address, ip_address
from time import monotonic
from typing import Protocol
from urllib.parse import quote

import httpx

from antigravity_proxy.managed_proxy.platforms.base import (
    IPAddress,
    TunnelPlatform,
    TunnelProcess,
    canonical_ip,
)
from antigravity_proxy.managed_proxy.types import (
    TUN_IPV4,
    TUN_IPV6,
    ManagedProxyConfig,
    ProxyError,
    ProxyErrorCode,
)

_PRIVATE_PROBE = ContextVar("managed_proxy_private_probe", default=False)


def _public_log(record: logging.LogRecord) -> bool:
    return not _PRIVATE_PROBE.get()


@contextmanager
def private_transport_logs(*emitters: str) -> Iterator[None]:
    # HTTPcore's SOCKS traces format raw auth tuples. Filter at the emitting
    # loggers, before propagation, and leave concurrent unrelated traffic alone.
    for name in emitters or (
        "httpcore.socks",
        "httpcore.connection",
        "httpcore.http11",
        "httpcore.http2",
        "httpcore.proxy",
        "httpx",
        "asyncio",
    ):
        logging.getLogger(name).addFilter(_public_log)
    token = _PRIVATE_PROBE.set(True)
    try:
        yield
    finally:
        _PRIVATE_PROBE.reset(token)


@dataclass(frozen=True, slots=True)
class ProbeSummary:
    helper: bool = False
    dns: bool = False
    route: bool = False
    https: bool = False
    upstream: bool = False
    error_code: ProxyErrorCode | None = None
    duration_ms: int = 0


class ProbeFailure(ProxyError):
    def __init__(self, summary: ProbeSummary, timed_out: bool):
        assert summary.error_code is not None
        super().__init__(summary.error_code)
        self.summary = summary
        self.timed_out = timed_out


def proxy_url(
    scheme: str, config: ManagedProxyConfig, address: IPAddress, password: str | None
) -> str:
    address = canonical_ip(address)
    host = f"[{address}]" if isinstance(address, IPv6Address) else str(address)
    auth = ""
    if config.username is not None or password is not None:
        auth = quote(config.username or "", safe="")
        if password is not None:
            auth += ":" + quote(password, safe="")
        auth += "@"
    return f"{scheme}://{auth}{host}:{config.upstream_port}"


def proxy_environment(
    config: ManagedProxyConfig, address: IPAddress, password: str | None
) -> dict[str, str]:
    http = proxy_url("http", config, address, password)
    return {
        "HTTP_PROXY": http,
        "HTTPS_PROXY": http,
        "ALL_PROXY": proxy_url("socks5h", config, address, password),
        "NO_PROXY": "localhost,127.0.0.1,::1",
    }


async def _resolve(host: str, port: int) -> tuple[IPAddress, ...]:
    answers = await asyncio.get_running_loop().getaddrinfo(
        host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
    )
    return tuple(dict.fromkeys(ip_address(row[4][0]) for row in answers))


async def lookup_managed_dns(
    hostname: str, server: IPAddress = ip_address("8.8.8.8")
) -> tuple[IPAddress, ...]:
    import dns.asyncresolver  # type: ignore[import-not-found]
    import dns.exception  # type: ignore[import-not-found]
    import dns.resolver  # type: ignore[import-not-found]

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [str(server)]
    addresses: list[IPAddress] = []
    try:
        for kind in ("A", "AAAA"):
            result = await resolver.resolve(
                hostname,
                kind,
                tcp=True,
                search=False,
                raise_on_no_answer=False,
            )
            addresses.extend(ip_address(record.to_text()) for record in result)
    except dns.exception.Timeout:
        raise TimeoutError from None
    except (dns.exception.DNSException, ValueError, OSError):
        raise ProxyError("proxy_dns_failed") from None
    if not addresses:
        raise ProxyError("proxy_dns_failed")
    return tuple(dict.fromkeys(map(canonical_ip, addresses)))


class HttpsProbe(Protocol):
    async def __call__(
        self, url: str, *, target: IPAddress | None, proxy: str | None, timeout: int
    ) -> None: ...


async def probe_https(
    url: str, *, target: IPAddress | None, proxy: str | None, timeout: int
) -> None:
    # A fresh transport ignores all ambient proxy/CA variables, does not follow
    # redirects, and avoids logging the probe URL in httpx's client request log.
    original = httpx.URL(url)
    request = httpx.Request(
        "GET",
        original,
        extensions={
            "timeout": httpx.Timeout(timeout).as_dict(),
            "sni_hostname": original.raw_host.decode("ascii"),
        },
    )
    if target is not None:
        # Keep the original Host (including any port) for this exact TLS peer.
        request.url = original.copy_with(host=str(target))
    with private_transport_logs():
        async with httpx.AsyncHTTPTransport(trust_env=False, proxy=proxy) as transport:
            response = await transport.handle_async_request(request)
            try:
                if not response.is_success:
                    raise ProxyError(
                        "proxy_upstream_unreachable"
                        if proxy
                        else "proxy_google_probe_failed"
                    )
            finally:
                await response.aclose()


class TunnelProbes:
    def __init__(
        self,
        *,
        resolve: Callable[[str, int], Awaitable[tuple[IPAddress, ...]]] = _resolve,
        request: HttpsProbe = probe_https,
    ):
        self._resolve = resolve
        self._request = request

    async def bootstrap(self, config: ManagedProxyConfig) -> tuple[IPAddress, ...]:
        if not config.upstream_host or not config.upstream_port:
            raise ProxyError("proxy_configuration_error")
        try:
            literal = ip_address(config.upstream_host)
        except ValueError:
            literal = None
        addresses: tuple[IPAddress, ...]
        if literal is not None:
            addresses = (literal,)
        else:
            async with asyncio.timeout(config.connect_timeout_seconds):
                addresses = await self._resolve(
                    config.upstream_host, config.upstream_port
                )
        if not addresses:
            raise ProxyError("proxy_upstream_unreachable")
        for address in addresses:
            if isinstance(address, IPv6Address) and address.scope_id is not None:
                raise ProxyError("proxy_configuration_error")
            effective = canonical_ip(address)
            if effective in TUN_IPV4.network or effective in TUN_IPV6.network:
                raise ProxyError("proxy_configuration_error")
        return tuple(dict.fromkeys(map(canonical_ip, addresses)))

    async def upstream(
        self, config: ManagedProxyConfig, password: str | None
    ) -> ProbeSummary:
        began = monotonic()
        code: ProxyErrorCode | None = None
        try:
            addresses = await self.bootstrap(config)
            proxy = proxy_url("socks5h", config, addresses[0], password)
            async with asyncio.timeout(config.probe_timeout_seconds):
                await self._request(
                    config.probe_url,
                    target=None,
                    proxy=proxy,
                    timeout=config.probe_timeout_seconds,
                )
        except ProxyError as exc:
            code = exc.code
        except (OSError, ValueError, httpx.HTTPError):
            code = "proxy_upstream_unreachable"
        return ProbeSummary(
            upstream=code is None,
            error_code=code,
            duration_ms=int((monotonic() - began) * 1000),
        )

    async def verify(
        self,
        platform: TunnelPlatform,
        config: ManagedProxyConfig,
        process: TunnelProcess,
        upstream_ips: tuple[IPAddress, ...],
    ) -> ProbeSummary:
        began = monotonic()
        checks = ProbeSummary()
        stage: ProxyErrorCode = "proxy_tun_failed"
        timed_out = False
        try:
            async with asyncio.timeout(config.probe_timeout_seconds):
                await process.check_ready()
                checks = replace(checks, helper=True)
                stage = "proxy_dns_failed"
                url = httpx.URL(config.probe_url)
                answers = await platform.dns_probe(url.raw_host.decode("ascii"))
                if not answers:
                    raise ProxyError(stage)
                checks = replace(checks, dns=True)
                stage = "proxy_route_failed"
                exclusions = {canonical_ip(ip) for ip in upstream_ips}
                target = next(
                    (ip for ip in map(canonical_ip, answers) if ip not in exclusions),
                    None,
                )
                if target is None:
                    raise ProxyError(stage)
                await platform.route_probe(target, url.port or 443)
                checks = replace(checks, route=True)
                stage = "proxy_google_probe_failed"
                await self._request(
                    config.probe_url,
                    target=target,
                    proxy=None,
                    timeout=config.probe_timeout_seconds,
                )
            return replace(
                checks, https=True, duration_ms=int((monotonic() - began) * 1000)
            )
        except (TimeoutError, httpx.TimeoutException):
            timed_out = True
        except ProxyError as exc:
            stage = exc.code
        except (OSError, ValueError, httpx.HTTPError):
            pass
        raise ProbeFailure(
            replace(
                checks, error_code=stage, duration_ms=int((monotonic() - began) * 1000)
            ),
            timed_out,
        )
