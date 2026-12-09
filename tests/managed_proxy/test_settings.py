import asyncio

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from antigravity_proxy.db.models import ProxyAuditEvent, SystemSetting
from antigravity_proxy.managed_proxy.audit import ProxyAudit
from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
from antigravity_proxy.managed_proxy.types import ManagedProxyConfig, ProxyError


@pytest.mark.parametrize("host", ["0xAC130001", "0xac.0x13.0.1", "172.0x13.1"])
def test_legacy_ipv4_spelling_cannot_reach_managed_tun(host):
    with pytest.raises(ValidationError):
        ManagedProxyConfig(upstream_host=host)
    assert (
        ManagedProxyConfig(upstream_host="0xac.example").upstream_host == "0xac.example"
    )


@pytest.mark.asyncio
async def test_disabled_defaults_and_subsequent_settings_survive_reopen(database):
    service = ManagedProxySettingsService(database)
    config = await service.get()
    assert config.model_dump() == {
        "enabled": False,
        "upstream_host": None,
        "upstream_port": None,
        "username": None,
        "password_configured": False,
        "remote_dns_url": "https://dns.google/dns-query",
        "probe_url": "https://www.google.com/generate_204",
        "probe_interval_seconds": 30,
        "connect_timeout_seconds": 10,
        "probe_timeout_seconds": 10,
    }
    await service.update({"upstream_host": "PrOxY.Example.", "upstream_port": 65535})
    await asyncio.gather(
        service.update({"enabled": True}), service.update({"username": "user@example"})
    )
    reopened = await ManagedProxySettingsService(database).get()
    assert reopened.enabled and reopened.upstream_host == "proxy.example"
    assert reopened.upstream_port == 65535 and reopened.username == "user@example"
    async with database() as db:
        row = await db.get(SystemSetting, "managed_proxy.config")
        assert row.value["upstream_host"] == "proxy.example"
        events = (await db.scalars(select(ProxyAuditEvent))).all()
        assert sorted(event.changed_fields for event in events) == [
            ["enabled"],
            ["upstream_host", "upstream_port"],
            ["username"],
        ]
        assert {(e.action, e.outcome, e.error_code) for e in events} == {
            ("config_update", "success", None)
        }


@pytest.mark.parametrize(
    ("host", "normalized"),
    [
        ("192.0.2.8", "192.0.2.8"),
        ("::ffff:192.0.2.8", "192.0.2.8"),
        ("2001:0db8:0:0:0:0:0:8", "2001:db8::8"),
        ("LOCALHOST", "localhost"),
    ],
)
def test_normalizes_upstream(host, normalized):
    config = ManagedProxyConfig(
        upstream_host=host,
        upstream_port=1,
        probe_interval_seconds=10,
        probe_timeout_seconds=1,
        connect_timeout_seconds=30,
    )
    assert config.upstream_host == normalized
    assert (
        ManagedProxyConfig(
            probe_interval_seconds=300,
            probe_timeout_seconds=30,
            connect_timeout_seconds=1,
        ).probe_interval_seconds
        == 300
    )


@pytest.mark.parametrize(
    "patch",
    [
        {"upstream_host": ""},
        {"upstream_host": "proxy\n"},
        {"upstream_host": "a..b"},
        {"upstream_host": "172.19.0.2"},
        {"upstream_host": "fdfe:dcba:9876::1"},
        {"upstream_host": "::ffff:172.19.0.1"},
        {"upstream_host": "127.000.0.1"},
        {"upstream_host": "alice:secret@example.org"},
        {"username": "alice\r"},
        {"upstream_port": 0},
        {"upstream_port": 65536},
        {"upstream_port": "42"},
        {"probe_interval_seconds": 9},
        {"probe_interval_seconds": 301},
        {"connect_timeout_seconds": 0},
        {"connect_timeout_seconds": 31},
        {"probe_timeout_seconds": 0},
        {"probe_timeout_seconds": 31},
        {"remote_dns_url": "http://example.org"},
        {"probe_url": "http://example.org"},
        {"probe_url": "https://alice:secret@example.org"},
        {"probe_url": "https:///"},
        {"probe_url": "https://example.org\n"},
        {"enabled": True},
        {"enabled": 1},
        {"password": "secret"},
        {"password_configured": True},
        {"password_secret_ref": "managed-proxy-upstream"},
    ],
)
@pytest.mark.asyncio
async def test_invalid_patch_returns_fixed_error_and_preserves_configuration(
    database, patch
):
    service = ManagedProxySettingsService(database)
    before = await service.get()
    with pytest.raises(ProxyError, match="^proxy_configuration_error$"):
        await service.update(patch)
    assert await service.get() == before


@pytest.mark.asyncio
async def test_audit_accepts_only_fixed_fields(database):
    audit = ProxyAudit(database)
    await audit.record("auto_restore", "failure", error_code="proxy_tun_failed")
    for args in [
        ("alice:secret@example", "failure"),
        ("retry", "arbitrary exception"),
        ("retry", "failure", ("alice:secret@example",)),
        ("retry", "failure", (), "arbitrary exception"),
    ]:
        with pytest.raises(ValueError):
            await audit.record(*args)
    async with database() as db:
        event = (await db.scalars(select(ProxyAuditEvent))).one()
        assert (
            event.action,
            event.outcome,
            event.error_code,
            event.changed_fields,
        ) == (
            "auto_restore",
            "failure",
            "proxy_tun_failed",
            [],
        )
        assert event.created_at
