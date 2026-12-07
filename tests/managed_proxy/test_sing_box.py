import json
from ipaddress import ip_address, ip_network

import pytest

from antigravity_proxy.managed_proxy.types import ManagedProxyConfig, ProxyError


@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_public_routes_dns_and_pinned_upstream(platform, caplog):
    from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler

    user, password = "user@:%2F", "private:%40/#"
    config = ManagedProxyConfig(
        upstream_host="upstream.example",
        upstream_port=7890,
        username=user,
        remote_dns_url="https://resolver.example:8443/custom-dns",
    )
    addresses = (ip_address("2001:db8::4"), ip_address("203.0.113.8"))
    document = SingBoxCompiler.compile(config, password, addresses, platform)
    for value in (user, password, "upstream.example"):
        assert value not in repr(document) + str(document) + caplog.text
    data = json.loads(document.to_bytes())
    (inbound,) = data["inbounds"]
    assert inbound["type"] == "tun"
    assert inbound["address"] == ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    assert inbound["strict_route"] is True and inbound["auto_route"] is True
    assert inbound.get("auto_redirect", False) == (platform == "linux")
    bypass = [ip_network(cidr) for cidr in inbound["route_exclude_address"]]
    for address in (
        "127.0.0.1",
        "::1",
        "10.10.0.2",
        "172.19.0.4",
        "192.168.1.1",
        "169.254.2.3",
        "fdfe:dcba:9876::4",
        "fe80::3",
        "2001:db8::4",
        "203.0.113.8",
    ):
        assert any(ip_address(address) in network for network in bypass), address
    for reserved in ("172.19.0.0/30", "fdfe:dcba:9876::/126"):
        assert not any(network.overlaps(ip_network(reserved)) for network in bypass)
    for public in ("1.1.1.1", "203.0.113.9", "2001:db8::5"):
        assert not any(ip_address(public) in network for network in bypass)
    assert inbound["dns_mode"] == "hijack"
    outbounds = {out["type"]: out for out in data["outbounds"]}
    assert len(data["outbounds"]) == 3 and outbounds.keys() == {
        "socks",
        "direct",
        "block",
    }
    socks = outbounds["socks"]
    assert (socks["server"], socks["server_port"], socks["version"]) == (
        "2001:db8::4",
        7890,
        "5",
    )
    assert (socks["username"], socks["password"]) == (user, password)
    (dns,) = data["dns"]["servers"]
    assert (
        dns["type"],
        dns["server"],
        dns["server_port"],
        dns["path"],
        dns["detour"],
    ) == ("https", "resolver.example", 8443, "/custom-dns", socks["tag"])
    assert data["dns"]["final"] == dns["tag"]
    assert data["route"]["final"] == socks["tag"]
    rules = data["route"]["rules"]
    assert rules[0] == {"port": 53, "action": "hijack-dns"}
    (direct,) = [
        rule for rule in rules if rule.get("outbound") == outbounds["direct"]["tag"]
    ]
    assert set(direct["ip_cidr"]) == {
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "2001:db8::4/128",
        "203.0.113.8/32",
    }
    (block,) = [
        rule for rule in rules if rule.get("outbound") == outbounds["block"]["tag"]
    ]
    assert rules.index(block) < rules.index(direct)
    assert {ip_network(net) for net in block["ip_cidr"]} == {
        ip_network("172.19.0.0/30"),
        ip_network("fdfe:dcba:9876::/126"),
    }


def test_ipv6_literal_is_used_without_userinfo_or_brackets():
    from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler

    config = ManagedProxyConfig(upstream_host="2001:db8::23", upstream_port=1080)
    doc = SingBoxCompiler.compile(config, None, (ip_address("2001:db8::23"),), "linux")
    (socks,) = [
        out for out in json.loads(doc.to_bytes())["outbounds"] if out["type"] == "socks"
    ]
    assert socks["server"] == "2001:db8::23"
    assert "password" not in socks and "username" not in socks


def test_unrepresentable_doh_query_cannot_silently_change_dns_endpoint():
    from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler

    config = ManagedProxyConfig(
        upstream_host="192.0.2.1",
        upstream_port=1080,
        remote_dns_url="https://dns.example/query?tenant=private",
    )
    with pytest.raises(ProxyError, match="proxy_configuration_error") as caught:
        SingBoxCompiler.compile(config, None, (ip_address("192.0.2.1"),), "linux")
    assert "private" not in repr(caught.value)


@pytest.mark.parametrize(
    ("host", "pins"),
    [
        (None, []),
        ("proxy.example", []),
        ("proxy.example", ["172.19.0.1"]),
        ("proxy.example", ["1.2.3.4", "fdfe:dcba:9876::2"]),
        ("proxy.example", ["::ffff:172.19.0.2"]),
        ("192.0.2.13", ["192.0.2.14"]),
    ],
)
def test_invalid_endpoint_cannot_reveal_userinfo(host, pins, caplog):
    from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler

    config = ManagedProxyConfig(
        upstream_host=host, upstream_port=1080, username="U:@%40"
    )
    with pytest.raises(ProxyError) as error:
        SingBoxCompiler.compile(config, "P@%3A/", tuple(map(ip_address, pins)), "linux")
    assert error.value.code == "proxy_configuration_error"
    for value in ("U:@%40", "P@%3A/"):
        assert value not in repr(error.value) + caplog.text
