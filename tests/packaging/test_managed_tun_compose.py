import hashlib
import importlib.util
import io
import tarfile
from ipaddress import ip_address
from pathlib import Path

import pytest

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest
from antigravity_proxy.managed_proxy.platforms.linux import LinuxKernel
from antigravity_proxy.managed_proxy.types import ProxyError

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "deploy/docker/managed-proxy-check.py"


def checker():
    assert CHECK.is_file(), "Missing managed-profile build and startup check"
    spec = importlib.util.spec_from_file_location("docker_managed_check", CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_overlay_limits_changes_to_network_prerequisites():
    base = (ROOT / "compose.yml").read_text()
    assert "cap_drop: [ALL]" in base and "no-new-privileges:true" in base
    assert "cap_add" not in base and "/dev/net/tun" not in base
    overlay = ROOT / "compose.managed-tun.yml"
    assert overlay.is_file(), "Missing opt-in Compose overlay"
    profile = overlay.read_text()
    assert [s for s in profile.splitlines() if s.startswith("  ") and s[2] != " "] == [
        "  proxy:"
    ]
    assert "cap_add: [NET_ADMIN]" in profile
    assert 'devices: ["/dev/net/tun:/dev/net/tun:rw"]' in profile
    assert "security_opt: !override []" in profile
    assert 'net.ipv6.conf.default.disable_ipv6: "0"' in profile
    assert "${ANTIGRAVITY_RESOLV_CONF:?" in profile
    assert "target: /etc/resolv.conf" in profile and "read_only: true" in profile
    # Engine health checks are separate execs and do not run the image entrypoint.
    health = profile.partition("healthcheck:")[2].partition("volumes:")[0]
    assert (
        health.index("setpriv")
        < health.index("--ambient-caps=-all")
        < health.index("python")
    )
    for forbidden in (
        "docker.sock",
        "privileged:",
        "network_mode:",
        "pid:",
        "user:",
        "entrypoint:",
        "command:",
        "cap_drop:",
        "secrets:",
        "password",
        "oauth",
    ):
        assert forbidden not in profile.lower()


def test_image_installs_only_locked_native_helper_and_runs_precheck():
    image = (ROOT / "Dockerfile").read_text()
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    entry = (ROOT / "deploy/docker/entrypoint.sh").read_text()
    assert "!deploy/docker/managed-proxy-check.py" in ignore
    assert not any("agy" in line or "secret" in line for line in ignore[1:])
    assert "managed-proxy-check.py --install" in image
    assert "setcap cap_net_admin=ep" in image
    assert entry.index("managed-proxy-check.py") < entry.index("dbus-daemon --session")
    assert "USER 1000:1000" in image
    asset = AssetManifest.load().select("sing-box", "linux", "amd64")
    assert asset.version == "1.14.8" and len(asset.sha256) == 64


@pytest.mark.parametrize("damage", ["archive", "member", "symlink", None])
def test_install_verifies_archive_and_regular_member_before_publishing(
    tmp_path, damage
):
    check = checker()
    binary = b"test helper"
    archive = tmp_path / "release"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("pinned/sing-box")
        if damage == "symlink":
            info.type = tarfile.SYMTYPE
            info.linkname = "/other"
        else:
            info.size = len(binary)
        tar.addfile(info, io.BytesIO(binary))
    asset = Asset(
        "sing-box",
        "linux",
        "amd64",
        "1.14.8",
        archive.as_uri(),
        "0" * 64
        if damage == "archive"
        else hashlib.sha256(archive.read_bytes()).hexdigest(),
        "pinned/sing-box",
        "0" * 64 if damage == "member" else hashlib.sha256(binary).hexdigest(),
    )
    destination = tmp_path / "sing-box"
    if damage:
        with pytest.raises(ProxyError, match="proxy_helper_invalid"):
            check.install(asset, destination)
        assert not destination.exists()
    else:
        check.install(asset, destination)
        assert destination.read_bytes() == binary


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.11",
        "127.0.0.1",
        "::1",
        "fe80::1",
        "169.254.1.1",
        "10.1.2.3",
        "192.168.1.1",
        "172.19.0.2",
        "fd00::1",
        "::ffff:127.0.0.11",
        "224.1.2.3",
    ],
)
def test_precheck_rejects_one_uncaptured_resolver_among_valid_entries(address):
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        checker().check_resolvers((ip_address("8.8.8.8"), ip_address(address)))


def test_precheck_requires_routable_resolvers():
    check = checker()
    check.check_resolvers((ip_address("8.8.8.8"), ip_address("2606:4700:4700::1111")))
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        check.check_resolvers(())
    # A deployer's reachable carrier-grade NAT resolver is outside management bypass.
    check.check_resolvers((ip_address("100.64.0.53"),))


def test_startup_check_rejects_retained_app_capability_and_unrouted_dns(monkeypatch):
    import os
    from types import SimpleNamespace

    check = checker()
    refused = SimpleNamespace(
        verify=lambda path: (_ for _ in ()).throw(
            ProxyError("proxy_privilege_required")
        )
    )
    monkeypatch.setattr(check.sys, "platform", "linux")
    monkeypatch.setattr(check, "LinuxKernel", lambda: refused)
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        check.preflight()
    kernel = SimpleNamespace(
        verify=lambda path: "1.14.8",
        nameservers=lambda: (ip_address("8.8.8.8"),),
        route=lambda address, *, protocol, port: None,
    )
    monkeypatch.setattr(check, "LinuxKernel", lambda: kernel)
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda *args, **kw: SimpleNamespace(stdout=b"sing-box version 1.14.8\n"),
    )
    monkeypatch.setattr(check.socket, "if_nametoindex", lambda name: 1)
    monkeypatch.setattr(os, "ST_NOSUID", 2, raising=False)
    monkeypatch.setattr(os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(
        os, "statvfs", lambda path: SimpleNamespace(f_flag=3), raising=False
    )
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        check.preflight()
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_flag=1))
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        check.preflight()


def test_missing_docker_tun_device_reports_required_profile(monkeypatch, tmp_path):
    import os
    from unittest.mock import patch

    for name in ("O_NOFOLLOW", "O_NONBLOCK"):
        monkeypatch.setattr(os, name, 0, raising=False)

    with (
        patch("sys.platform", "linux"),
        patch("platform.machine", return_value="amd64"),
        patch("antigravity_proxy.managed_proxy.assets.AssetVerifier.verify"),
        patch("os.open", side_effect=FileNotFoundError),
        pytest.raises(ProxyError, match="proxy_privilege_required"),
    ):
        LinuxKernel().verify(tmp_path.absolute() / "sing-box")


def test_native_gate_requires_explicit_upstream_without_credentials():
    host = ROOT / "tests/system/managed_tun_host.py"
    assert host.is_file(), "Missing Linux outage gate driver"
    spec = importlib.util.spec_from_file_location("gate", host)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for value in ("", "user:password@192.0.2.1:8080", "server", "127.0.0.1:65536"):
        with pytest.raises(ValueError):
            module.endpoint(value)
    assert module.endpoint("[2001:db8::1]:8080") == (ip_address("2001:db8::1"), 8080)


def test_routed_resolver_must_answer_its_own_bounded_query(monkeypatch, capsys):
    import os
    from types import SimpleNamespace

    import dns.exception
    import dns.resolver

    check = checker()
    kernel = SimpleNamespace(
        verify=lambda path: "1.14.8",
        nameservers=lambda: (ip_address("1.1.1.1"), ip_address("9.9.9.9")),
        route=lambda *args, **kw: 2,
    )
    monkeypatch.setattr(check, "LinuxKernel", lambda: kernel)
    monkeypatch.setattr(check.sys, "platform", "linux")
    monkeypatch.setattr(os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(os, "ST_NOSUID", 2, raising=False)
    monkeypatch.setattr(
        os, "statvfs", lambda _: SimpleNamespace(f_flag=1), raising=False
    )
    monkeypatch.setattr(check.socket, "if_nametoindex", lambda _: 1)
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(stdout=b"sing-box version 1.14.8\n"),
    )
    seen = []

    def resolve(resolver, qname, rdtype, *, lifetime, search):
        assert qname == "www.google.com." and rdtype == "A"
        assert search is False and 0 < lifetime <= 5
        seen.append(list(resolver.nameservers))
        if resolver.nameservers == ["9.9.9.9"]:
            raise dns.exception.Timeout("private diagnostic")
        return [ip_address("192.0.2.1")]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    with pytest.raises(ProxyError, match="^proxy_dns_failed$"):
        check.preflight()
    assert seen == [["1.1.1.1"], ["9.9.9.9"]]
    assert capsys.readouterr() == ("", "")
