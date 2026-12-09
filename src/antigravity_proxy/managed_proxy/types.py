import re
from ipaddress import ip_address, ip_interface
from typing import Literal, Self
from unicodedata import category
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

from antigravity_proxy.managed_proxy.platforms.base import canonical_ip

TUN_IPV4 = ip_interface("172.19.0.1/30")
TUN_IPV6 = ip_interface("fdfe:dcba:9876::1/126")
PASSWORD_REF = "managed-proxy-upstream"

ProxyAuditAction = Literal[
    "config_update",
    "password_set",
    "password_cleared",
    "upstream_test",
    "enable",
    "disable",
    "retry",
    "auto_restore",
    "fail_closed",
]
ProxyAuditOutcome = Literal["success", "failure"]
PasswordAction = Literal["password_set", "password_cleared"]
ProxyErrorCode = Literal[
    "proxy_disabled",
    "proxy_configuration_error",
    "proxy_secret_unavailable",
    "proxy_privilege_required",
    "proxy_helper_invalid",
    "proxy_upstream_unreachable",
    "proxy_tun_failed",
    "proxy_route_failed",
    "proxy_dns_failed",
    "proxy_google_probe_failed",
    "proxy_lost",
]


class ProxyError(Exception):
    def __init__(self, code: ProxyErrorCode):
        self.code = code
        super().__init__(code)


class ProxyDatabaseIdentityError(ProxyError):
    def __init__(self) -> None:
        super().__init__("proxy_secret_unavailable")


class SupersededTransition(ProxyError):
    def __init__(self) -> None:
        super().__init__("proxy_configuration_error")


class ProxyCredentialRetryRequired(ProxyError):
    def __init__(self, retry_action: PasswordAction):
        self.retry_action = retry_action
        super().__init__("proxy_secret_unavailable")


def _host(value: str, *, upstream: bool) -> str:
    if "%" in value:
        raise ValueError("Invalid host")
    try:
        address = ip_address(value)
    except ValueError:
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
        labels = name.split(".")
        if (
            len(name) > 253
            or all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", label) for label in labels)
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels
            )
        ):
            raise ValueError("Invalid host") from None
        return name
    effective = canonical_ip(address)
    if upstream and (effective in TUN_IPV4.network or effective in TUN_IPV6.network):
        raise ValueError("Upstream overlaps managed TUN")
    return str(effective)


class ManagedProxyConfig(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", frozen=True, hide_input_in_errors=True
    )

    enabled: bool = False
    upstream_host: str | None = None
    upstream_port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = Field(default=None, repr=False)
    password_secret_ref: Literal["managed-proxy-upstream"] | None = Field(
        default=None, exclude=True, repr=False
    )
    remote_dns_url: str = "https://dns.google/dns-query"
    probe_url: str = "https://www.google.com/generate_204"
    probe_interval_seconds: int = Field(default=30, ge=10, le=300)
    connect_timeout_seconds: int = Field(default=10, ge=1, le=30)
    probe_timeout_seconds: int = Field(default=10, ge=1, le=30)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def password_configured(self) -> bool:
        return self.password_secret_ref is not None

    @field_validator("upstream_host", "username", "remote_dns_url", "probe_url")
    @classmethod
    def reject_controls(cls, value: str | None) -> str | None:
        if value is not None and any(category(c) == "Cc" for c in value):
            raise ValueError("Control character")
        return value

    @field_validator("upstream_host")
    @classmethod
    def normalize_host(cls, value: str | None) -> str | None:
        return _host(value, upstream=True) if value is not None else None

    @field_validator("remote_dns_url", "probe_url")
    @classmethod
    def https_url(cls, value: str) -> str:
        url = urlsplit(value)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or "\\" in value
            or any(c.isspace() for c in value)
            or url.port == 0
        ):
            raise ValueError("Invalid HTTPS URL")
        _host(url.hostname, upstream=False)
        return value

    @model_validator(mode="after")
    def require_enabled_endpoint(self) -> Self:
        if self.enabled and (self.upstream_host is None or self.upstream_port is None):
            raise ValueError("Enabled proxy requires upstream host and port")
        return self

    def stored_values(self) -> dict[str, object]:
        # Keep the reference inside SQLite and the derived flag in public responses.
        return self.model_dump(exclude={"password_configured"}) | {
            "password_secret_ref": self.password_secret_ref,
        }


CONFIG_FIELDS = frozenset(ManagedProxyConfig.model_fields) - {"password_secret_ref"}
