import json
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Literal
from urllib.parse import urlsplit

from antigravity_proxy.managed_proxy.platforms.base import canonical_ip
from antigravity_proxy.managed_proxy.types import (
    TUN_IPV4,
    TUN_IPV6,
    ManagedProxyConfig,
    ProxyError,
)

MANAGEMENT_NETWORKS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)


def _management_bypass() -> list[str]:
    bypass: list[str] = []
    for cidr in MANAGEMENT_NETWORKS:
        network = ip_network(cidr)
        reserved = TUN_IPV4 if network.version == 4 else TUN_IPV6
        # Native bypass routes must leave the TUN gateway and DNS endpoints captured.
        if reserved.ip in network:
            # The version selection above supplies the same family for address_exclude.
            parts = network.address_exclude(reserved.network)  # type: ignore[arg-type]
            bypass.extend(map(str, parts))
        else:
            bypass.append(cidr)
    return bypass


@dataclass(frozen=True, slots=True)
class SecretDocument:
    _content: bytes = field(repr=False)

    def to_bytes(self) -> bytes:
        return self._content


class SingBoxCompiler:
    @staticmethod
    def compile(
        config: ManagedProxyConfig,
        password: str | None,
        upstream_ips: tuple[IPv4Address | IPv6Address, ...],
        platform: Literal["linux", "win32"],
    ) -> SecretDocument:
        if (
            platform not in ("linux", "win32")
            or not config.upstream_host
            or not config.upstream_port
            or not upstream_ips
        ):
            raise ProxyError("proxy_configuration_error")
        if config.password_configured and password is None:
            raise ProxyError("proxy_secret_unavailable")
        try:
            literal = ip_address(config.upstream_host)
        except ValueError:
            literal = None
        pins = []
        if any(
            isinstance(ip, IPv6Address) and ip.scope_id is not None
            for ip in upstream_ips
        ):
            raise ProxyError("proxy_configuration_error")
        for address in dict.fromkeys(map(canonical_ip, upstream_ips)):
            if (
                address in TUN_IPV4.network
                or address in TUN_IPV6.network
                or (literal is not None and address != literal)
            ):
                raise ProxyError("proxy_configuration_error")
            pins.append(f"{address}/{address.max_prefixlen}")
        socks: dict[str, object] = {
            "type": "socks",
            "tag": "upstream",
            "version": "5",
            "server": str(canonical_ip(upstream_ips[0])),
            "server_port": config.upstream_port,
            "connect_timeout": f"{config.connect_timeout_seconds}s",
        }
        if config.username is not None:
            socks["username"] = config.username
        if password is not None:
            socks["password"] = password
        tun: dict[str, object] = {
            "type": "tun",
            "tag": "tun",
            "address": [str(TUN_IPV4), str(TUN_IPV6)],
            "auto_route": True,
            "strict_route": True,
            "dns_mode": "hijack",
            "route_exclude_address": [*_management_bypass(), *pins],
        }
        if platform == "win32":
            tun["interface_name"] = "AntigravityProxy"
        else:
            tun["interface_name"] = "agp-tun"
        # Linux auto_redirect uses nftables marks. Ordinary unmarked route
        # lookups must expose the actual TUN path to the unprivileged supervisor.
        url = urlsplit(config.remote_dns_url)
        # The pinned DoH transport accepts a URL path but no RawQuery option.
        if url.query:
            raise ProxyError("proxy_configuration_error")
        resolver = {
            "type": "https",
            "tag": "remote",
            "server": url.hostname,
            "server_port": url.port or 443,
            "path": url.path or "/dns-query",
            "detour": "upstream",
        }
        document = {
            "log": {"disabled": True},
            "dns": {"servers": [resolver], "final": "remote"},
            "inbounds": [tun],
            "outbounds": [
                socks,
                {"type": "direct", "tag": "local"},
                {"type": "block", "tag": "block"},
            ],
            "route": {
                "auto_detect_interface": True,
                "rules": [
                    {"port": 53, "action": "hijack-dns"},
                    {
                        "ip_cidr": [str(TUN_IPV4.network), str(TUN_IPV6.network)],
                        "action": "route",
                        "outbound": "block",
                    },
                    {
                        "ip_cidr": [*MANAGEMENT_NETWORKS, *pins],
                        "action": "route",
                        "outbound": "local",
                    },
                ],
                "final": "upstream",
            },
        }
        return SecretDocument(json.dumps(document).encode("utf-8"))
