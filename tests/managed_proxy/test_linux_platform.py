import asyncio
from ipaddress import ip_address

import pytest

from antigravity_proxy.managed_proxy.platforms import linux
from antigravity_proxy.managed_proxy.types import ProxyError

PIN = ip_address("198.51.100.5")
PIN6 = ip_address("2001:db8::5")
TARGET = ip_address("203.0.113.12")
DNS = ip_address("8.8.8.8")
pytestmark = pytest.mark.asyncio


class Kernel:
    def __init__(self):
        self.tun = None
        self.interfaces = {PIN: 2, PIN6: 3, DNS: 7, TARGET: 7}
        self.baseline = "1" * 64
        self.identity = "00000000-0000-0000-0000-000000000001:1:2"
        self.ok = True
        self.operations = []

    def verify(self, path):
        self.operations.append(("verify", path))
        if not self.ok:
            raise ProxyError("proxy_helper_invalid")
        return "1.14.8"

    def namespace(self):
        return self.identity

    def nameservers(self):
        return (DNS,)

    def fingerprint(self, *, require_unused=False):
        return self.baseline

    def tunnel(self):
        return self.tun

    def route(self, ip, *, protocol=None, port=None):
        return self.interfaces.get(ip)


class Child:
    def __init__(self, kernel):
        self.kernel = kernel
        self.running = True
        self.result = None
        self.ignore_term = False
        self.signals = []
        self.reaped = False

    def status(self):
        return self.result

    def signal_group(self, force):
        self.signals.append(force)
        if force or not self.ignore_term:
            self.running = False
            self.result = -9 if force else 0
            self.kernel.tun = None

    def group_alive(self):
        return self.running

    def reap(self):
        assert not self.running
        self.reaped = True
        return self.result


class Rig:
    def __init__(self, tmp_path):
        self.kernel = Kernel()
        self.path = tmp_path / "private" / "config.json"
        self.helper = tmp_path / "pinned" / "sing-box"
        self.dir = tmp_path / "owned"
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.release.set()
        self.children = []
        self.queries = []
        self.claimed = []
        self.adapter = self.new()

    async def spawn(self, helper, path):
        assert (helper, path) == (self.helper, self.path)
        self.started.set()
        await self.release.wait()
        child = Child(self.kernel)
        self.children.append(child)
        return child

    async def lookup(self, hostname, server):
        self.queries.append(hostname)
        return (TARGET,)

    def new(self):
        return linux.LinuxTunnelPlatform(
            self.helper,
            self.dir,
            kernel=self.kernel,
            spawn=self.spawn,
            lookup=self.lookup,
        )

    async def launch(self, pins=(PIN,)):
        await self.adapter.preflight()
        await self.adapter.start(self.path, pins, self.claimed.append)
        self.kernel.tun = 7
        return self.claimed[-1]


async def test_disabled_construction_touches_no_files_devices_or_children(tmp_path):
    rig = Rig(tmp_path)
    assert rig.kernel.operations == [] and rig.children == []
    assert not rig.dir.exists()


async def test_launch_rechecks_verified_helper(tmp_path):
    rig = Rig(tmp_path)
    assert await rig.adapter.preflight() == "1.14.8"
    rig.kernel.ok = False
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        await rig.adapter.start(rig.path, (PIN,), rig.claimed.append)
    assert not rig.started.is_set()


async def test_privilege_checks_bound_file_capability_and_tun_identity(tmp_path):
    import stat
    import struct

    mask = 1 << 12
    caps = struct.pack("<5I", 0x02000001, mask, 0, 0, 0)
    status = (
        f"CapBnd:\t{mask:x}\nCapAmb:\t0\nCapEff:\t0\nCapPrm:\t0\n"
        "Uid:1000 1000 1000 1000\nNoNewPrivs:\t0\n"
    )
    linux.check_privileges(stat.S_IFCHR, (10, 200), status, caps, 1000)
    for mode, device, proc, xattr, code in (
        (stat.S_IFREG, (10, 200), status, caps, "proxy_tun_failed"),
        (stat.S_IFCHR, (1, 3), status, caps, "proxy_tun_failed"),
        (
            stat.S_IFCHR,
            (10, 200),
            status.replace("CapBnd:\t1000", "CapBnd:\t0"),
            caps,
            "proxy_privilege_required",
        ),
        (
            stat.S_IFCHR,
            (10, 200),
            status.replace("Privs:\t0", "Privs:\t1"),
            caps,
            "proxy_privilege_required",
        ),
        (stat.S_IFCHR, (10, 200), status, b"", "proxy_privilege_required"),
        (stat.S_IFCHR, (10, 200), status, caps[:8], "proxy_privilege_required"),
    ):
        with pytest.raises(ProxyError, match=code):
            linux.check_privileges(mode, device, proc, xattr, 1000)


async def test_readiness_requires_same_live_interface_and_each_pin_direct(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch((PIN, PIN6))
    await process.wait_ready()
    rig.kernel.interfaces[PIN6] = 7
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()
    rig.kernel.interfaces[PIN6] = 3
    rig.kernel.tun = 9
    with pytest.raises(ProxyError, match="proxy_tun_failed"):
        await process.check_ready()


async def test_watcher_detects_loss_of_verified_route_while_helper_lives(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    try:
        await process.wait_ready()
        await rig.adapter.route_probe(TARGET, 443)
        rig.kernel.interfaces[TARGET] = 2  # Still has a usable physical route.
        async with asyncio.timeout(0.5):
            await process.wait()
        assert rig.children[0].status() is None
    finally:
        await process.terminate()
        await rig.adapter.stop()


async def test_new_launch_replaces_pins_after_hostname_answer_changes(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()
    await process.terminate()
    await rig.adapter.stop()
    rig.kernel.interfaces[PIN] = 7
    process = await rig.launch((PIN6,))
    await process.wait_ready()
    rig.kernel.interfaces[PIN6] = None
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()


async def test_dns_requires_captured_destination_and_route_probe_checks_target(
    tmp_path,
):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()
    assert await rig.adapter.dns_probe("example.org") == (TARGET,)
    rig.kernel.interfaces[DNS] = 2
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        await rig.adapter.dns_probe("blocked.example")
    assert rig.queries == ["example.org"]
    await rig.adapter.route_probe(TARGET, 443)
    for index in (None, 2):
        rig.kernel.interfaces[TARGET] = index
        with pytest.raises(ProxyError, match="proxy_route_failed"):
            await rig.adapter.route_probe(TARGET, 443)


async def test_late_or_rejected_claim_is_joined_before_namespace_cleanup(tmp_path):
    rig = Rig(tmp_path)
    await rig.adapter.preflight()
    rig.release.clear()
    launch = asyncio.create_task(
        rig.adapter.start(rig.path, (PIN,), rig.claimed.append)
    )
    await rig.started.wait()
    launch.cancel()
    with pytest.raises(asyncio.CancelledError):
        await launch
    stop = asyncio.create_task(rig.adapter.stop())
    await asyncio.sleep(0)
    assert not stop.done()
    rig.release.set()
    await stop
    assert rig.claimed == [] and rig.children[-1].reaped

    def reject(handle):
        raise ProxyError("proxy_tun_failed")

    await rig.adapter.preflight()
    with pytest.raises(ProxyError, match="proxy_tun_failed"):
        await rig.adapter.start(rig.path, (PIN,), reject)
    await rig.adapter.stop()
    assert rig.children[-1].reaped


async def test_dead_helper_reported_and_unclean_namespace_survives_restart(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()
    child = rig.children[0]
    child.running = False
    child.result = 2
    rig.kernel.tun = None
    assert await process.wait() == 2
    with pytest.raises(ProxyError, match="proxy_lost"):
        await process.check_ready()
    await process.terminate()
    assert child.reaped
    for adapter in (rig.adapter, rig.new()):
        with pytest.raises(ProxyError, match="proxy_route_failed"):
            await adapter.stop()
    rig.kernel.identity = "00000000-0000-0000-0000-000000000001:1:3"
    await rig.new().stop()


async def test_hung_helper_killed_and_reaped_without_claiming_clean_routes(
    tmp_path, monkeypatch
):
    rig = Rig(tmp_path)
    monkeypatch.setattr(linux, "_TERM_SECONDS", 0.02)
    process = await rig.launch()
    rig.children[0].ignore_term = True
    await asyncio.wait_for(process.terminate(), 1)
    assert rig.children[0].reaped and rig.children[0].signals == [False, True]
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await rig.adapter.stop()


async def test_graceful_exit_still_requires_restored_policy_routes(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()
    await process.terminate()
    rig.kernel.baseline = "2" * 64
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await rig.adapter.stop()
    rig.kernel.baseline = "1" * 64
    await rig.adapter.stop()
    await rig.new().stop()


async def test_pin_moving_to_another_external_interface_fails(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()
    rig.kernel.interfaces[PIN] = 4
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()


async def test_definite_spawn_failure_does_not_strand_namespace(tmp_path):
    rig = Rig(tmp_path)

    async def missing(helper, config):
        raise FileNotFoundError

    rig.spawn = missing
    adapter = rig.new()
    await adapter.preflight()
    with pytest.raises(ProxyError, match="proxy_tun_failed"):
        await adapter.start(rig.path, (PIN,), rig.claimed.append)
    await adapter.stop()


async def test_route_digest_handles_pyroute2_partial_methods_and_policy_changes(
    monkeypatch,
):
    from contextlib import nullcontext
    from functools import partial
    from types import SimpleNamespace

    port = {"index": 2}

    def dump(attr, *, family):
        return [
            {
                "event": "RTM_NEWROUTE",
                "family": family,
                "attrs": [(attr, port["index"])],
                "header": {"sequence_number": 3},
            }
        ]

    ipr = SimpleNamespace(
        get_routes=partial(dump, "RTA_OIF"), get_rules=partial(dump, "FRA_TABLE")
    )
    monkeypatch.setattr(linux, "_netlink", lambda: nullcontext(ipr))
    kernel = linux.LinuxKernel()
    before = kernel.fingerprint()
    port["index"] = 7
    assert kernel.fingerprint() != before


@pytest.mark.parametrize("resolver", ["127.0.0.11", "10.0.0.2", "fe80::1"])
async def test_system_resolver_bypass_fails_before_any_dns_packet(tmp_path, resolver):
    rig = Rig(tmp_path)
    rig.kernel.nameservers = lambda: (DNS, ip_address(resolver))
    rig.kernel.interfaces[ip_address(resolver)] = 2
    process = await rig.launch()
    await process.wait_ready()
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        await rig.adapter.dns_probe("example.org")
    assert rig.queries == []


async def test_verified_tun_queries_each_mounted_resolver_before_readiness(tmp_path):
    rig = Rig(tmp_path)
    mounted = ip_address("9.9.9.9")
    rig.kernel.nameservers = lambda: (mounted, mounted)
    rig.kernel.interfaces[mounted] = 7
    destinations = []

    async def lookup(host, server=DNS):
        assert rig.kernel.tun == 7 and rig.kernel.interfaces[server] == 7
        destinations.append(server)
        return (TARGET,)

    rig.adapter._lookup = lookup
    process = await rig.launch()
    await process.wait_ready()
    assert await rig.adapter.dns_probe("example.org") == (TARGET,)
    assert set(destinations) == {DNS, mounted} and len(destinations) == 2


async def test_reads_all_resolver_candidates_without_system_resolution(
    tmp_path, monkeypatch
):
    file = tmp_path / "resolv.conf"
    file.write_text(
        "search internal\nnameserver 8.8.8.8 # comment\n"
        "  nameserver 2001:4860:4860::8888 ; comment\n"
    )
    monkeypatch.setattr(linux, "_RESOLV_CONF", file, raising=False)
    assert linux.LinuxKernel().nameservers() == (
        DNS,
        ip_address("2001:4860:4860::8888"),
    )
    for body in ("# none", "nameserver", "nameserver resolver.example"):
        file.write_text(body)
        with pytest.raises(ProxyError, match="proxy_dns_failed"):
            linux.LinuxKernel().nameservers()


async def test_resolver_udp_route_may_differ_from_ordinary_https_route(tmp_path):
    rig = Rig(tmp_path)

    def route(dest, *, protocol=None, port=None):
        if dest == DNS and protocol == 17 and port == 53:
            return 2
        return rig.kernel.interfaces.get(dest)

    rig.kernel.route = route
    process = await rig.launch()
    await process.wait_ready()
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        await rig.adapter.dns_probe("example.org")
    assert not rig.queries


async def test_preflight_rejects_existing_helper_rule_range():
    from contextlib import nullcontext
    from types import SimpleNamespace
    from unittest.mock import patch

    ipr = SimpleNamespace(
        get_routes=lambda **kw: [],
        get_rules=lambda **kw: [
            {"attrs": [("FRA_PRIORITY", 9007), ("FRA_TABLE", 254)]}
        ],
        get_addr=lambda: [],
        link_lookup=lambda **kw: [],
    )
    with patch.object(linux, "_netlink", lambda: nullcontext(ipr)):
        with pytest.raises(ProxyError, match="proxy_route_failed"):
            linux.LinuxKernel().fingerprint(require_unused=True)


async def test_helper_check_precedes_tun_device_access(tmp_path, monkeypatch):
    from types import SimpleNamespace

    helper = tmp_path / "sing-box"
    monkeypatch.setattr(linux, "sys", SimpleNamespace(platform="linux"))
    calls = []

    def verify(path, asset):
        assert path == helper and asset.platform == "linux"
        calls.append("verify")

    def missing(path, flags):
        calls.append("tun")
        assert path == "/dev/net/tun"
        raise FileNotFoundError

    monkeypatch.setattr(linux.AssetVerifier, "verify", verify)
    monkeypatch.setattr(
        linux, "os", SimpleNamespace(open=missing, O_NOFOLLOW=1, O_NONBLOCK=2, O_RDWR=4)
    )
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        linux.LinuxKernel().verify(helper)
    assert calls == ["verify", "tun"]


async def test_helper_spawn_uses_only_verified_path_and_private_config(
    tmp_path, monkeypatch
):
    import subprocess

    seen = []

    def popen(argv, **options):
        seen.append((argv, options))

    monkeypatch.setattr(linux.subprocess, "Popen", popen)
    helper = tmp_path / "private" / "sing-box"
    cfg = tmp_path / "private runtime" / "config.json"
    await linux._spawn(helper, cfg)
    ((argv, options),) = seen
    assert argv == [str(helper), "run", "-c", str(cfg)]
    assert options["shell"] is False and options["start_new_session"] is True
    assert options["env"] == {}
    assert all(
        options[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr")
    )


async def test_native_netlink_errors_stay_fixed_and_timeouts_remain_retriable(tmp_path):
    rig = Rig(tmp_path)
    process = await rig.launch()
    await process.wait_ready()

    def unreadable(*args, **kwargs):
        raise OSError("private route diagnostics")

    rig.kernel.route = unreadable
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await rig.adapter.route_probe(TARGET, 443)
    rig.kernel.tunnel = unreadable
    with pytest.raises(ProxyError, match="proxy_tun_failed"):
        await process.check_ready()

    def deadline():
        raise TimeoutError

    rig.kernel.tunnel = deadline
    with pytest.raises(TimeoutError):
        await process.check_ready()


@pytest.mark.parametrize(
    "record", [None, {"namespace": "unknown", "fingerprint": "x" * 64, "active": True}]
)
async def test_lost_or_corrupt_native_state_cannot_clear_ownership(tmp_path, record):
    import json

    rig = Rig(tmp_path)
    await rig.launch()
    path = rig.dir / "namespace.json"
    if record is None:
        path.unlink()
    else:
        path.write_text(json.dumps(record))
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await rig.new().stop()


@pytest.mark.parametrize(
    ("uid", "effective", "permitted", "ambient"),
    [(0, 0, 0, 0), (1000, 4096, 0, 0), (1000, 0, 4096, 0), (1000, 0, 0, 4096)],
)
async def test_privileged_supervisor_cannot_launch_capable_helper(
    uid, effective, permitted, ambient
):
    import stat
    import struct

    caps = struct.pack("<5I", 0x02000001, 4096, 0, 0, 0)
    status = (
        f"Uid:{uid} {uid} {uid} {uid}\nCapBnd:1000\n"
        f"CapEff:{effective:x}\nCapPrm:{permitted:x}\n"
        f"CapAmb:{ambient:x}\nNoNewPrivs:0\n"
    )
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        linux.check_privileges(stat.S_IFCHR, (10, 200), status, caps, uid)


async def test_tcp_policy_for_custom_https_port_cannot_select_direct(tmp_path):
    rig = Rig(tmp_path)

    def route(dest, *, protocol=None, port=None):
        if (dest, protocol, port) == (TARGET, 6, 8443):
            return 2
        return rig.kernel.interfaces.get(dest)

    rig.kernel.route = route
    process = await rig.launch()
    await process.wait_ready()
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await rig.adapter.route_probe(TARGET, 8443)


@pytest.mark.parametrize("protocol", [None, 6, 17])
async def test_mapped_resolver_uses_effective_ipv4_route(monkeypatch, protocol):
    from contextlib import nullcontext
    from types import SimpleNamespace

    address = ip_address("::ffff:127.0.0.11")

    def rows(dest):
        class Route(dict):
            def get_attr(self, name):
                assert name == "RTA_OIF"
                return 1 if str(dest) == "127.0.0.11" else 7

        return [Route(type=1)]

    fake = SimpleNamespace(route=lambda cmd, *, dst: rows(dst))
    monkeypatch.setattr(linux, "_netlink", lambda: nullcontext(fake))
    monkeypatch.setattr(
        linux, "_transport_route", lambda ipr, dest, proto, port: rows(dest)
    )
    assert linux.LinuxKernel().route(address, protocol=protocol, port=53) == 1


@pytest.mark.parametrize("collision", ["tun", "rules"])
async def test_launch_time_collision_rejects_helper(tmp_path, collision):
    rig = Rig(tmp_path)
    await rig.adapter.preflight()
    if collision == "tun":
        rig.kernel.tun = 7
    else:

        def fingerprint(*, require_unused=False):
            if require_unused:
                raise ProxyError("proxy_route_failed")
            return "2" * 64

        rig.kernel.fingerprint = fingerprint
    with pytest.raises(ProxyError):
        await rig.adapter.start(rig.path, (PIN,), rig.claimed.append)
    assert not rig.children
    # A service restart can occur before SQLite releases its route obligation.
    await rig.new().stop()
    await rig.adapter.stop()


@pytest.mark.parametrize("effective,ambient", [(0, 0), (1024, 0), (1024, 1024)])
async def test_unrelated_capability_allows_verified_helper(effective, ambient):
    import stat
    import struct

    # CAP_NET_BIND_SERVICE in the supervisor and CAP_NET_ADMIN on the helper.
    status = (
        "Uid:1000 1000 1000 1000\nCapBnd:1400\nCapPrm:400\nCapInh:400\n"
        f"CapEff:{effective:x}\nCapAmb:{ambient:x}\nNoNewPrivs:0\n"
    )
    file_caps = struct.pack("<5I", 0x02000001, 4096, 0, 0, 0)
    linux.check_privileges(stat.S_IFCHR, (10, 200), status, file_caps, 1000)


async def test_launch_time_route_digest_is_cleanup_reference(tmp_path):
    rig = Rig(tmp_path)
    await rig.adapter.preflight()
    rig.kernel.baseline = "2" * 64
    await rig.adapter.start(rig.path, (PIN,), rig.claimed.append)
    await rig.claimed[0].terminate()
    await rig.adapter.stop()


async def test_netlink_debug_records_are_private_during_route_lookup(
    monkeypatch, caplog
):
    import logging
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace

    logger = logging.getLogger("pyroute2.netlink.core")

    def get(command, *, dst):
        logger.debug("message %s", dst)
        return []

    monkeypatch.setitem(
        sys.modules,
        "pyroute2",
        SimpleNamespace(IPRoute=lambda: nullcontext(SimpleNamespace(route=get))),
    )
    with caplog.at_level("DEBUG", logger=logger.name):
        assert linux.LinuxKernel().route(TARGET) is None
        logger.debug("unrelated rtnetlink request")
    assert str(TARGET) not in caplog.text
    assert "unrelated rtnetlink request" in caplog.text


async def test_equal_priority_rule_reordering_invalidates_cleanup_digest(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    tables = [100, 200]
    ipr = SimpleNamespace(
        get_routes=lambda **kw: [],
        get_rules=lambda **kw: [
            {"attrs": [("FRA_PRIORITY", 1234), ("FRA_TABLE", t)]} for t in tables
        ],
    )
    monkeypatch.setattr(linux, "_netlink", lambda: nullcontext(ipr))
    kernel = linux.LinuxKernel()
    before = kernel.fingerprint()
    tables.reverse()
    assert kernel.fingerprint() != before


@pytest.mark.parametrize("uids", ["0 1000 1000 1000", "1000 1000 0 1000"])
async def test_supervisor_cannot_retain_real_or_saved_root(uids):
    import stat
    import struct

    caps = struct.pack("<5I", 0x02000001, 4096, 0, 0, 0)
    status = f"Uid:{uids}\nCapBnd:1000\nCapEff:0\nCapPrm:0\nCapAmb:0\nNoNewPrivs:0\n"
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        linux.check_privileges(stat.S_IFCHR, (10, 200), status, caps, 1000)
