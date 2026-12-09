import asyncio
import logging
from ipaddress import ip_address

import httpx
import pytest

from .fakes import Rig, config

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("platform", ["linux", "win32"])
@pytest.mark.parametrize("host", ["mixed.example", "::ffff:192.0.2.44"])
async def test_mapped_upstream_has_one_ipv4_family_through_activation(
    database, tmp_path, platform, host, monkeypatch
):
    import json

    from antigravity_proxy.managed_proxy.probes import TunnelProbes

    rig = Rig(database, tmp_path)
    rig.platform.name = platform
    start = rig.platform.start

    async def resolve(host, port):
        assert (host, port) == ("mixed.example", 1080)
        return tuple(map(ip_address, ("::ffff:192.0.2.44", "192.0.2.44")))

    async def verify_pins(path, upstream_ips, claim, *, upstream_port, route_mutation):
        # The native platform receives the exact pins that were compiled.
        assert upstream_ips == (ip_address("192.0.2.44"),)
        document = json.loads(path.read_bytes())
        excluded = document["inbounds"][0]["route_exclude_address"]
        assert "192.0.2.44/32" in excluded
        assert not any("::ffff:" in cidr for cidr in excluded)
        assert document["outbounds"][0]["server"] == "192.0.2.44"
        await start(
            path,
            upstream_ips,
            claim,
            upstream_port=upstream_port,
            route_mutation=route_mutation,
        )

    monkeypatch.setattr(rig.platform, "start", verify_pins)
    rig.manager.probes = TunnelProbes(resolve=resolve, request=rig.network.request)
    await rig.manager.start()
    try:
        result = await rig.manager.apply(
            config(upstream_host=host), None, confirm_global_route=True
        )
        assert result.phase == "ready" and result.checks.route
        async with rig.manager.acquire("acp") as lease:
            assert lease.environment["ALL_PROXY"] == "socks5h://192.0.2.44:1080"
    finally:
        await rig.manager.close()


async def test_upstream_only_uses_explicit_socks_and_leaves_tun_disabled(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    summary = await rig.manager.test_upstream(config(username="u@"), "p:/%")
    assert summary.upstream and summary.error_code is None
    assert rig.platform.events == [
        ("bootstrap", "mixed.example"),
        ("https", "None", "socks5h://u%40:p%3A%2F%25@192.0.2.44:1080"),
    ]
    assert not rig.platform.processes
    assert not (await rig.settings.get()).enabled and rig.keyring.value is None
    await rig.manager.close()


async def test_only_upstream_is_resolved_before_tun_and_https_uses_checked_ip(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    result = await rig.enable(probe_url="https://target.example:8443/sentinel")
    assert result.phase == "ready"
    assert rig.platform.events == [
        ("bootstrap", "mixed.example"),
        ("dns", "target.example"),
        ("route", "203.0.113.8", 8443),
        ("https", "203.0.113.8", None),
    ]
    assert result.checks.route and result.checks.dns and result.checks.https
    assert result.checks.helper and result.helper_version == "1.14.8"
    await rig.manager.close()


async def test_transparent_https_pins_socket_preserves_host_sni_ignores_ambient(
    monkeypatch, caplog
):
    from antigravity_proxy.managed_proxy.probes import probe_https

    for key in ("HtTp_PrOxY", "HTTPS_PROXY", "all_proxy", "NO_PROXY"):
        monkeypatch.setenv(key, "http://ambient.invalid:1")
    seen = []

    class Transport(httpx.AsyncHTTPTransport):
        def __init__(self, *, trust_env, proxy):
            assert trust_env is False and proxy is None
            super().__init__(trust_env=trust_env, proxy=proxy)

        async def handle_async_request(self, request):
            seen.append(
                (
                    str(request.url),
                    request.headers["host"],
                    request.extensions["sni_hostname"],
                )
            )
            return httpx.Response(204, content=b"private response")

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", Transport)
    with caplog.at_level("INFO"):
        await probe_https(
            "https://target.example:8443/check?q=secret",
            target=ip_address("2001:db8::7"),
            proxy=None,
            timeout=3,
        )
    assert seen == [
        (
            "https://[2001:db8::7]:8443/check?q=secret",
            "target.example:8443",
            "target.example",
        )
    ]
    assert "secret" not in caplog.text and "private response" not in caplog.text


async def test_real_socks_upstream_auth_failure_has_fixed_code_and_no_route_change(
    database, tmp_path, monkeypatch, caplog
):
    from antigravity_proxy.managed_proxy.probes import TunnelProbes

    frame = []

    async def socks(reader, writer):
        try:
            logging.getLogger("httpcore.socks").debug(
                "unrelated trace from concurrent server task"
            )
            version, count = await reader.readexactly(2)
            frame.append((version, await reader.readexactly(count)))
            writer.write(b"\x05\x02")
            await writer.drain()
            version, length = await reader.readexactly(2)
            username = await reader.readexactly(length)
            length = (await reader.readexactly(1))[0]
            frame.append((version, username, await reader.readexactly(length)))
            writer.write(b"\x01\x01")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    monkeypatch.setenv("ALL_PROXY", "http://ambient.invalid:1")
    rig = Rig(database, tmp_path)
    server = await asyncio.start_server(socks, "127.0.0.1", 0)
    caplog.set_level("DEBUG", logger="httpcore")
    async with server:
        result = await TunnelProbes().upstream(
            config(
                upstream_host="127.0.0.1",
                upstream_port=server.sockets[0].getsockname()[1],
                username="u@",
            ),
            "private:/",
        )
    assert frame[0][0] == 5 and 2 in frame[0][1]
    assert frame[1] == (1, b"u@", b"private:/")
    assert result.error_code == "proxy_upstream_unreachable" and not result.upstream
    assert "private" not in repr(result) and not rig.platform.events
    assert "private:/" not in caplog.text and "127.0.0.1" not in caplog.text
    assert "unrelated trace from concurrent server task" in caplog.text


async def test_overlapping_bootstrap_answer_is_rejected_before_launch(
    database, tmp_path
):
    from antigravity_proxy.managed_proxy.probes import TunnelProbes

    async def overlapping(host, port):
        return (ip_address("::ffff:172.19.0.2"),)

    rig = Rig(database, tmp_path)
    rig.manager.probes = TunnelProbes(resolve=overlapping, request=rig.network.request)
    await rig.manager.start()
    failed = await rig.enable()
    assert (failed.phase, failed.error_code) == (
        "suspended",
        "proxy_configuration_error",
    )
    assert not rig.platform.processes
    await rig.manager.close()


async def test_upstream_test_uses_saved_password_for_public_candidate(
    database, tmp_path
):
    rig = Rig(database, tmp_path)
    await rig.manager.start()
    await rig.settings.set_password("stored%")
    result = await rig.manager.test_upstream(config(username="user"))
    assert result.upstream
    assert rig.platform.events[-1] == (
        "https",
        "None",
        "socks5h://user:stored%25@192.0.2.44:1080",
    )
    assert not rig.platform.processes
    await rig.manager.close()


async def test_public_candidate_cannot_supply_internal_credential_reference(
    database, tmp_path
):
    from antigravity_proxy.managed_proxy.types import PASSWORD_REF, ProxyError

    rig = Rig(database, tmp_path)
    await rig.manager.start()
    candidate = config(password_secret_ref=PASSWORD_REF)
    assert (
        await rig.manager.test_upstream(candidate, "override")
    ).error_code == "proxy_configuration_error"
    with pytest.raises(ProxyError, match="proxy_configuration_error"):
        await rig.manager.apply(candidate, "override", True)
    assert not rig.platform.events and not (await rig.settings.get()).enabled
    await rig.manager.close()


@pytest.mark.parametrize("answer", ["192.0.2.44", "::ffff:192.0.2.44"])
async def test_probe_target_cannot_alias_a_direct_upstream_pin(
    database, tmp_path, monkeypatch, answer
):
    rig = Rig(database, tmp_path)

    async def overlapping(hostname):
        return (ip_address(answer),)

    monkeypatch.setattr(rig.platform, "dns_probe", overlapping)
    await rig.manager.start()
    try:
        result = await rig.enable()
        assert (result.phase, result.error_code) == ("suspended", "proxy_route_failed")
        assert result.checks.dns and not result.checks.route and not result.checks.https
        assert not any(
            isinstance(e, tuple) and e[0] in {"route", "https"}
            for e in rig.platform.events
        )
    finally:
        await rig.manager.close()
