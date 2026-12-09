import hashlib
import importlib.util
import io
import socket
import tarfile
from ipaddress import ip_address
from pathlib import Path

import pytest

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest
from antigravity_proxy.managed_proxy.platforms import linux
from antigravity_proxy.managed_proxy.platforms.linux import LinuxKernel, check_resolvers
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
    authority = "/opt/antigravity-proxy/namespace-authority/host-net"
    assert "/proc/1/ns/net" not in base and authority not in base
    assert (
        f"source: /proc/1/ns/net\n        target: {authority}\n"
        "        read_only: true\n        bind:\n          create_host_path: false"
    ) in profile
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


def test_image_installs_only_locked_native_helper():
    image = (ROOT / "Dockerfile").read_text()
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    assert "!deploy/docker/managed-proxy-check.py" in ignore
    assert not any("agy" in line or "secret" in line for line in ignore[1:])
    assert "managed-proxy-check.py --install" in image
    assert "setcap cap_net_admin=ep" in image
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
        check_resolvers((ip_address("8.8.8.8"), ip_address(address)))


def test_precheck_requires_routable_resolvers():
    check_resolvers((ip_address("8.8.8.8"), ip_address("2606:4700:4700::1111")))
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        check_resolvers(())
    # A deployer's reachable carrier-grade NAT resolver is outside management bypass.
    check_resolvers((ip_address("100.64.0.53"),))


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
        linux.subprocess,
        "run",
        lambda *args, **kw: SimpleNamespace(stdout=b"sing-box version 1.14.8\n"),
    )
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 1)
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


def fake_profile_preflight(check, monkeypatch):
    import os
    import subprocess
    from types import SimpleNamespace

    kernel = SimpleNamespace(
        verify=lambda path: "1.14.8",
        nameservers=lambda: (ip_address("1.1.1.1"), ip_address("9.9.9.9")),
        route=lambda *args, **kw: 2,
    )
    monkeypatch.setattr(check, "LinuxKernel", lambda: kernel)
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(os, "ST_NOSUID", 2, raising=False)
    monkeypatch.setattr(
        os, "statvfs", lambda _: SimpleNamespace(f_flag=1), raising=False
    )
    monkeypatch.setattr(socket, "if_nametoindex", lambda _: 1)
    monkeypatch.setattr(
        linux,
        "subprocess",
        SimpleNamespace(
            run=lambda *a, **kw: SimpleNamespace(stdout=b"sing-box version 1.14.8\n"),
            DEVNULL=subprocess.DEVNULL,
        ),
    )
    return kernel


def test_operator_preflight_queries_all_resolvers_with_one_deadline(monkeypatch):
    import dns.exception
    import dns.resolver

    check = checker()
    fake_profile_preflight(check, monkeypatch)
    clock = iter((0, 1, 3))
    monkeypatch.setattr(check, "monotonic", lambda: next(clock))
    seen = []

    def answer(resolver, name, rrtype, *, lifetime, search):
        assert (name, rrtype, search) == ("www.google.com.", "A", False)
        (address,) = resolver.nameservers
        seen.append((address, lifetime))
        if address == "9.9.9.9":
            raise dns.exception.Timeout("private diagnostic")
        return [ip_address("192.0.2.1")]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", answer)
    with pytest.raises(ProxyError, match="^proxy_dns_failed$") as error:
        check.probe_resolvers(check.preflight())
    assert error.value.__context__ is None
    assert seen == [("1.1.1.1", 4), ("9.9.9.9", 2)]


@pytest.mark.asyncio
@pytest.mark.parametrize("existing_disabled", [False, True])
async def test_disabled_docker_startup_does_not_preflight_or_query_dns(
    monkeypatch, capsys, tmp_path, existing_disabled
):
    import io
    import os
    from functools import partial

    import dns.asyncresolver
    import dns.resolver

    from deploy.docker import asgi

    def forbidden(*args, **kwargs):
        pytest.fail("Disabled Docker startup inspected TUN or resolved DNS")

    def observe_paths(operation):
        def observe(path, *args, **kwargs):
            if not isinstance(path, int):
                assert (
                    os.fsdecode(path)
                    != "/opt/antigravity-proxy/namespace-authority/host-net"
                )
            return operation(path, *args, **kwargs)

        return observe

    for module, method in ((os, "stat"), (os, "open"), (io, "open")):
        monkeypatch.setattr(module, method, observe_paths(getattr(module, method)))
    monkeypatch.setattr(linux.LinuxEgressGuard, "_run", forbidden)
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", forbidden)
    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", forbidden)
    monkeypatch.setenv("ANTIGRAVITY_DOCKER_MANAGED_TUN", "1")
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(
        asgi,
        "create_proxy_app",
        partial(asgi.create_proxy_app, output_sink=lambda _: None),
    )
    monkeypatch.setattr(asgi, "DIST", tmp_path)
    (tmp_path / "assets").mkdir()
    for method in ("verify", "nameservers", "route", "tunnel", "fingerprint"):
        monkeypatch.setattr(LinuxKernel, method, forbidden)
    if existing_disabled:
        base = asgi.create_proxy_app()
        async with base.router.lifespan_context(base):
            assert (await base.state.managed_proxy.status()).phase == "disabled"
    app = asgi.create_app()
    async with app.router.lifespan_context(app):
        assert (await app.state.managed_proxy.status()).phase == "disabled"
        assert app.state.admin_auth
    assert "private diagnostic" not in str(capsys.readouterr())


def test_managed_entrypoint_runs_app_without_python_preflight(tmp_path):
    import os
    import shutil
    import subprocess

    shell = shutil.which("sh")
    if shell is None and (git := shutil.which("git")):
        candidate = Path(git).resolve().parents[1] / "bin/sh.exe"
        if candidate.is_file():
            shell = str(candidate)
    if shell is None:
        pytest.skip("POSIX shell unavailable")
    source = (ROOT / "deploy/docker/entrypoint.sh").read_text()
    (tmp_path / "secret").write_text("fixture\n")
    script = tmp_path / "entrypoint.sh"
    script.write_bytes(
        source.replace("/run/secrets/keyring_unlock", "./secret").encode()
    )
    for name, code in {
        "python": "exit 91",
        "dbus-daemon": "exit 0",
        "timeout": 'shift; exec "$@"',
        "gnome-keyring-daemon": "exit 0",
        "gdbus": "printf '%s\\n' '(<false>,)'",
    }.items():
        path = tmp_path / name
        path.write_bytes(f"#!/bin/sh\n{code}\n".encode())
        path.chmod(0o700)
    env = os.environ | {
        key: "."
        for key in (
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
        )
    }
    env |= {
        "ANTIGRAVITY_DOCKER_MANAGED_TUN": "1",
        "DBUS_SESSION_BUS_ADDRESS": "fixture",
    }
    result = subprocess.run(
        [shell, "-c", 'PATH=.:"$PATH" exec sh ./entrypoint.sh printf app-started'],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert (result.returncode, result.stdout) == (0, "app-started"), result.stderr


@pytest.mark.parametrize(
    ("exit_code", "diagnostic", "accepted"),
    [
        (1, "proxy_dns_failed", True),
        (0, "proxy_dns_failed", False),
        (12, "proxy_dns_failed", False),
        (12, "private Compose mount failure", False),
        (1, "proxy_helper_invalid", False),
        (1, "warning\nproxy_dns_failed", False),
    ],
)
def test_negative_resolver_runbook_requires_exact_private_result(
    tmp_path, exit_code, diagnostic, accepted
):
    import os
    import shutil
    import subprocess

    shell = shutil.which("sh")
    if shell is None and (git := shutil.which("git")):
        candidate = Path(git).resolve().parents[1] / "bin/sh.exe"
        if candidate.is_file():
            shell = str(candidate)
    if shell is None:
        pytest.skip("POSIX shell unavailable")
    guide = (ROOT / "deploy/docker/README.md").read_text(encoding="utf-8")
    command = guide.split("# Demonstrate fail-closed resolver handling", 1)[1]
    command = command.split("\n", 1)[1].split("\nANTIGRAVITY_DESTRUCTIVE_TUN=1", 1)[0]
    stub = 'dc() { printf "%s\\n" "$DIAGNOSTIC" >&2; return "$EXIT_CODE"; }\n'
    result = subprocess.run(
        [shell, "-c", stub + command],
        cwd=tmp_path,
        env=os.environ | {"DIAGNOSTIC": diagnostic, "EXIT_CODE": str(exit_code)},
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert (result.returncode == 0) == accepted
    assert diagnostic not in result.stdout + result.stderr


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "saved", ["enabled", "outage", "ambiguous", "incomplete", "ownership", "privilege"]
)
async def test_profile_restart_defers_resolver_packets_until_restored(
    tmp_path, monkeypatch, saved
):
    import dns.asyncresolver
    import dns.resolver
    from managed_proxy.fakes import Keyring, Network, Platform

    from antigravity_proxy.db.models import SystemSetting
    from antigravity_proxy.db.session import create_engine, session_factory
    from antigravity_proxy.main import create_app
    from antigravity_proxy.managed_proxy.credentials import CredentialStore
    from antigravity_proxy.managed_proxy.probes import TunnelProbes
    from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
    from antigravity_proxy.managed_proxy.transitions import ConfigTransitions
    from antigravity_proxy.managed_proxy.types import ManagedProxyConfig
    from antigravity_proxy.settings import Settings
    from deploy.docker import asgi

    platform = Platform()
    network = Network(platform)

    def factory(**options):
        return create_app(
            Settings(data_dir=tmp_path / "data"),
            output_sink=lambda _: None,
            platform_factory=lambda *_: platform,
            store_factory=lambda: CredentialStore(Keyring()),
            probe_factory=lambda: TunnelProbes(
                resolve=network.resolve, request=network.request
            ),
            **options,
        )

    monkeypatch.setenv("ANTIGRAVITY_DOCKER_MANAGED_TUN", "1")
    monkeypatch.setattr(asgi, "create_proxy_app", factory)
    monkeypatch.setattr(asgi, "DIST", tmp_path)
    (tmp_path / "assets").mkdir()
    # Persist real SQLite state in one lifespan and restart the Docker application.
    config = ManagedProxyConfig(
        enabled=True, upstream_host="192.0.2.44", upstream_port=1080
    )
    seed = factory()
    async with seed.router.lifespan_context(seed):
        manager = seed.state.managed_proxy
        if saved == "ambiguous":
            async with seed.state.session_factory.begin() as db:
                db.add(
                    SystemSetting(
                        key="managed_proxy.transition", value={"invalid": True}
                    )
                )
        elif saved == "incomplete":
            await ConfigTransitions(manager.settings).stage(
                config, "set", restore_required=False
            )
        elif saved != "ownership":
            if saved == "outage":
                network.failures.append(ProxyError("proxy_upstream_unreachable"))
            result = await manager.apply(config, None, False)
            assert result.phase == ("suspended" if saved == "outage" else "ready")
    if saved == "outage":
        network.failures.append(ProxyError("proxy_upstream_unreachable"))
    if saved == "ownership":
        # Simulate an interrupted owner after the seed's orderly shutdown.
        engine = create_engine(Settings(data_dir=tmp_path / "data"))
        try:
            settings = ManagedProxySettingsService(session_factory(engine))
            transitions = ConfigTransitions(settings)
            await transitions.mark_routes_owned(
                transitions.launch_authorization(await transitions.prepare_launch())
            )
        finally:
            await engine.dispose()
        platform.faults["stop"] = "proxy_route_failed"
    if saved == "privilege":
        platform.faults["privilege"] = "proxy_privilege_required"
    platform.events.clear()
    check = checker()
    fake_profile_preflight(check, monkeypatch)

    def forbidden(*args, **kwargs):
        pytest.fail(
            "Persisted or unresolved managed intent sent a direct resolver packet"
        )

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", forbidden)
    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", forbidden)
    check.preflight()
    app = asgi.create_app()
    async with app.router.lifespan_context(app):
        snapshot = await app.state.managed_proxy.status()
        expected = {"enabled": "ready", "ownership": "error"}.get(saved, "suspended")
        assert snapshot.phase == expected
        if saved == "privilege":
            assert snapshot.error_code == "proxy_privilege_required"
            assert (
                app.state.managed_proxy.network_admission()[1]
                == "proxy_privilege_required"
            )
        assert any(isinstance(e, tuple) and e[0] == "dns" for e in platform.events) == (
            saved in ("enabled", "outage")
        )
        if saved == "ownership":
            assert (
                "restored" in platform.events
                and snapshot.error_code == "proxy_route_failed"
            )
            del platform.faults["stop"]  # Release the fixture for orderly shutdown.
