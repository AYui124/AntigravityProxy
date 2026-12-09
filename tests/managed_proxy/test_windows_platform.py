import asyncio
import hashlib
import sys
import zipfile
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path

import pytest

from antigravity_proxy.managed_proxy.assets import AssetManifest
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy

PIN = ip_address("203.0.113.7")
PUBLIC = ip_address("8.8.8.8")
DNS = ip_address("172.19.0.2")


class Kernel:
    admin = True
    tun = None

    def __init__(self):
        self.adapters = {8: "Wi-Fi", 11: "Ethernet"}
        self.rows = [
            (8, "0.0.0.0/0", "192.168.2.1", 10),
            (8, "192.168.2.0/24", "0.0.0.0", 4),
        ]
        self.direct = {PIN, ip_address("192.168.2.1")}
        self.calls = []
        self.metric = 1

    def metrics(self):
        return {luid: (self.metric, self.metric) for luid in self.adapters}

    def is_admin(self):
        self.calls.append("admin")
        return self.admin

    def prepare(self):
        self.calls.append("verify-assets")
        return "1.14.8"

    def tunnel(self):
        return self.tun

    def interfaces(self):
        return self.adapters.copy()

    def notify_interfaces(self, wake):
        self.wake = wake
        return lambda: setattr(self, "wake", None)

    def name_in_use(self):
        return self.tun is not None

    def routes(self):
        return self.rows.copy()

    def best_route(self, address, port=0):
        self.calls.append((address, port))
        return 8 if address in self.direct or self.tun is None else self.tun

    def dns_servers(self, luid):
        return (DNS,) if luid == self.tun else ()


class Job:
    status = None

    def __init__(self, kernel):
        self.kernel = kernel

    def poll(self):
        return self.status

    def terminate(self):
        self.status = 1
        self.kernel.tun = None
        self.kernel.adapters.pop(99, None)


@pytest.fixture
def fixture(tmp_path):
    from antigravity_proxy.managed_proxy.platforms.windows import WindowsTunnelPlatform

    kernel = Kernel()
    job = Job(kernel)
    agy = tmp_path / "agy.exe"
    agy.touch()
    verified = VerifiedAgy.capture(agy)
    calls = []

    def spawn(helper, config):
        job.status = None
        kernel.tun = 99
        kernel.adapters[99] = "AntigravityProxy"
        return job

    async def lookup(hostname):
        return (PUBLIC,)

    def platform():
        return WindowsTunnelPlatform(
            tmp_path / "assets",
            tmp_path / "state",
            kernel=kernel,
            spawn=spawn,
            verified_executable=lambda: verified,
            descendants_reaped=lambda: True,
            firewall=lambda op, entries: calls.extend(op for _ in entries),
            lookup=lookup,
        )

    return platform, kernel, job, tmp_path / "config.json", calls


@pytest.mark.asyncio
async def test_lazy_initialization_and_nonadmin_preflight(fixture):
    factory, kernel, _, _, calls = fixture
    platform = factory()
    assert not kernel.calls and not calls
    kernel.admin = False
    with pytest.raises(ProxyError, match="proxy_privilege_required"):
        await platform.preflight()
    assert kernel.calls == ["admin"] and not calls


async def start(fixture):
    factory, kernel, job, config, calls = fixture
    platform = factory()
    assert await platform.preflight() == "1.14.8"
    claimed = []
    await platform.start(config, (PIN,), claimed.append, upstream_port=1080)
    (process,) = claimed
    await process.wait_ready()
    await process.verify_guard()
    return platform, process


@pytest.mark.asyncio
async def test_route_dns_and_restoration_evidence(fixture):
    factory, kernel, _, _, calls = fixture
    platform, process = await start(fixture)
    assert calls.count("add") == 2
    await platform.route_probe(PUBLIC, 8443)
    assert (PUBLIC, 8443) in kernel.calls
    assert await platform.dns_probe("example.test") == (PUBLIC,)
    kernel.direct.add(DNS)
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        await platform.dns_probe("example.test")
    kernel.direct.add(PUBLIC)
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await platform.route_probe(PUBLIC, 8443)
    kernel.direct.remove(PIN)
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()
    kernel.direct.add(PIN)
    kernel.direct.remove(ip_address("192.168.2.1"))
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()
    await process.terminate()
    baseline = kernel.rows.copy()
    kernel.rows[0] = (8, "0.0.0.0/0", "192.168.2.99", 10)
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await factory().stop()
    assert "remove" not in calls
    kernel.rows = baseline
    await factory().stop()
    assert calls[-1] == "remove"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["add", "rename", "remove"])
async def test_interface_change_invalidates_generation_before_firewall_mutation(
    fixture, change
):
    _, kernel, _, _, calls = fixture
    platform, process = await start(fixture)
    before = calls.copy()
    if change == "add":
        kernel.adapters[10] = "USB"
    elif change == "rename":
        kernel.adapters[8] = "Wireless"
    else:
        del kernel.adapters[11]
    assert await asyncio.wait_for(process.wait(), 2) != 0
    assert calls == before
    await process.terminate()
    await platform.stop()
    assert calls[-1] == "remove"


@pytest.mark.asyncio
@pytest.mark.parametrize("transient", [False, True], ids=["add", "add-then-delete"])
async def test_manager_fences_before_tree_reap_then_rechecks_dns_https(
    fixture, database, monkeypatch, transient
):
    from .fakes import Rig

    factory, kernel, job, path, calls = fixture
    rig = Rig(database, path.parent)
    manager = rig.manager
    from antigravity_proxy.managed_proxy.platforms import windows

    monkeypatch.setattr(windows, "_POLL", 5)
    platform = factory()
    manager.platform = platform
    kernel.direct.add(ip_address("192.0.2.44"))
    reap_started, release = asyncio.Event(), asyncio.Event()

    async def launch():
        return object()

    async def reap(child):
        reap_started.set()
        await release.wait()

    await manager.start()
    try:
        assert (await manager.status()).phase == "disabled"
        assert not calls and not kernel.calls
        assert (await rig.enable()).phase == "ready"
        assert getattr(kernel, "wake", None) is not None
        before = calls.copy()
        async with manager.acquire("acp") as lease, lease.child(launch, reap):
            try:
                kernel.adapters[35] = "USB"
                kernel.wake(35, 1)
                if transient:
                    # No await between native reports. The next topology snapshot
                    # is identical to the verified one when the waiter resumes.
                    del kernel.adapters[35]
                    kernel.wake(35, 2)
                await asyncio.wait_for(reap_started.wait(), 3)
                assert lease.revoked and calls == before and job.status is None
                with pytest.raises(ProxyError, match="proxy_lost"):
                    await platform.guard.reconcile()
                assert calls == before
                with pytest.raises(ProxyError):
                    async with manager.acquire("login"):
                        pytest.fail("live lease during reconciliation")
            finally:
                release.set()
        await rig.phase("suspended")
        assert kernel.wake is None
        assert calls[-1] == "remove" and job.status == 1
        kernel.calls.clear()
        rig.platform.events.clear()
        assert (await manager.retry()).phase == "ready"
        assert (DNS, 53) in kernel.calls and (PUBLIC, 443) in kernel.calls
        assert ("https", "8.8.8.8", None) in rig.platform.events
        assert calls.count("add") == (4 if transient else 5)
    finally:
        release.set()
        await manager.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("reported_luid", [99, 35])
async def test_only_proven_wintun_setup_events_survive_startup(fixture, reported_luid):
    factory, kernel, _, config, _ = fixture
    platform = factory()
    await platform.preflight()
    claimed = []
    await platform.start(config, (PIN,), claimed.append, upstream_port=1080)
    (process,) = claimed
    waiter = asyncio.create_task(process.wait())
    try:
        async with asyncio.timeout(2):
            while not getattr(kernel, "wake", None):
                await asyncio.sleep(0)
        kernel.wake(reported_luid, 1)
        kernel.wake(reported_luid, 0)
        if reported_luid == 99:
            await process.wait_ready()
            await process.verify_guard()
            assert not waiter.done()
            # Parameter-only notification after startup also fences, even
            # though the same aliases and routes remain visible in the fake.
            kernel.wake(8, 0)
        else:
            with pytest.raises(ProxyError, match="proxy_lost"):
                await process.wait_ready()
        assert await asyncio.wait_for(asyncio.shield(waiter), 2) == 1
    finally:
        await process.terminate()
        await asyncio.wait_for(waiter, 2)
        await platform.stop()


@pytest.mark.asyncio
async def test_single_probe_host_route_cannot_mask_physical_default(fixture):
    _, kernel, _, _, _ = fixture
    platform, process = await start(fixture)
    kernel.direct.add(ip_address("1.1.1.1"))
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await process.check_ready()
    await process.terminate()
    await platform.stop()


@pytest.mark.asyncio
async def test_restored_generation_never_uses_stale_proxy_pin_or_lan_bypass(fixture):
    factory, kernel, _, config, _ = fixture
    platform = factory()
    installed = []

    def record(operation, entries):
        if operation == "add":
            installed.append([(r["AG_PINS"], r["AG_PORT"]) for r in entries])

    platform._firewall = record
    old = None
    for address, port in [(PIN, 1080), (ip_address("203.0.113.9"), 65535)]:
        kernel.direct.add(address)
        claimed = []
        await platform.preflight()
        await platform.start(config, (address,), claimed.append, upstream_port=port)
        await claimed[0].wait_ready()
        await claimed[0].verify_guard()
        if old:
            with pytest.raises(ProxyError, match="proxy_lost"):
                await old.install(platform.verified_executable().path)
        old = platform.guard
        await claimed[0].terminate()
        await platform.stop()
    assert installed == [[("203.0.113.7", "1080")] * 2, [("203.0.113.9", "65535")] * 2]


@pytest.mark.asyncio
async def test_secondary_physical_dns_on_wintun_denies_ready(fixture):
    _, kernel, _, _, _ = fixture
    platform, process = await start(fixture)
    kernel.dns_servers = lambda luid: (DNS, ip_address("192.168.2.1"))
    with pytest.raises(ProxyError, match="proxy_dns_failed"):
        await platform.dns_probe("test.invalid")
    await process.terminate()
    await platform.stop()


@pytest.mark.asyncio
async def test_effective_metric_change_prevents_restoration_ack(fixture):
    _, kernel, _, _, calls = fixture
    platform, process = await start(fixture)
    await process.terminate()
    kernel.metric += 1
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await platform.stop()
    assert "remove" not in calls
    kernel.metric -= 1
    await platform.stop()


@pytest.mark.asyncio
async def test_stale_tun_prefix_on_renamed_interface_cannot_be_acknowledged(fixture):
    factory, kernel, _, _, calls = fixture
    _, process = await start(fixture)
    await process.terminate()
    kernel.adapters[99] = "Renamed"
    kernel.rows.append((99, "172.19.0.0/30", "0.0.0.0", 0))
    with pytest.raises(ProxyError, match="proxy_route_failed"):
        await factory().stop()
    assert "remove" not in calls


@pytest.mark.asyncio
async def test_cancelled_creation_joins_and_reaps_before_restoring(fixture):
    from threading import Event

    factory, kernel, job, config, calls = fixture
    platform = factory()
    spawn = platform._spawn
    entered, release = Event(), Event()

    def delayed(helper, path):
        entered.set()
        assert release.wait(5)
        return spawn(helper, path)

    platform._spawn = delayed
    await platform.preflight()
    claimed = []
    launch = asyncio.create_task(
        platform.start(config, (PIN,), claimed.append, upstream_port=1080)
    )
    try:
        assert await asyncio.to_thread(entered.wait, 3)
        launch.cancel()
        with pytest.raises(asyncio.CancelledError):
            await launch
        cleanup = asyncio.create_task(platform.stop())
        await asyncio.sleep(0)
        assert not cleanup.done() and not calls
    finally:
        release.set()
    await cleanup
    assert not claimed and job.status == 1 and calls[-1] == "remove"


@pytest.mark.asyncio
async def test_other_instance_cannot_discharge_ownership_while_creation_is_pending(
    fixture,
):
    from threading import Event

    factory, _, _, config, calls = fixture
    owner = factory()
    entered, release = Event(), Event()
    spawn = owner._spawn

    def delayed(helper, path):
        entered.set()
        assert release.wait(5)
        return spawn(helper, path)

    owner._spawn = delayed
    await owner.preflight()
    claimed = []
    launch = asyncio.create_task(
        owner.start(config, (PIN,), claimed.append, upstream_port=1080)
    )
    try:
        assert await asyncio.to_thread(entered.wait, 3)
        with pytest.raises(ProxyError):
            await factory().stop()
        assert not calls
    finally:
        release.set()
        await launch
        await claimed[0].terminate()
        await owner.stop()


@pytest.mark.asyncio
async def test_reused_luid_alias_with_different_adapter_rejects_guard_install(fixture):
    _, kernel, _, _, _ = fixture
    platform, process = await start(fixture)
    kernel.tun = 111
    with pytest.raises(ProxyError, match="proxy_lost"):
        await platform.guard.reconcile()
    await process.terminate()
    await platform.stop()


def test_extracts_only_pinned_verified_member(tmp_path):
    from antigravity_proxy.managed_proxy.platforms.windows import install_asset

    asset = AssetManifest.load().select("wintun", "win32", "amd64")
    archive = tmp_path / "wintun.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(asset.member, b"verified member")
        bundle.writestr("../forbidden", b"bad")
    asset = replace(
        asset,
        archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        sha256=hashlib.sha256(b"verified member").hexdigest(),
    )
    target = tmp_path / "private" / "wintun.dll"
    install_asset(target, asset, archive)
    assert target.read_bytes() == b"verified member"
    assert not (tmp_path / "forbidden").exists()
    target.write_bytes(b"tampered")
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        install_asset(target, asset, archive)
    target.unlink()
    archive.write_bytes(b"corrupt archive")
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        install_asset(target, asset, archive)
    assert not target.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows IP Helper ABI")
def test_native_readonly_routes_and_luids():
    from antigravity_proxy.managed_proxy.platforms.windows import WindowsKernel

    kernel = WindowsKernel(Path("unused"))
    cancel = kernel.notify_interfaces(lambda luid, kind: None)
    cancel()
    luid = kernel.best_route(ip_address("127.0.0.1"), 443)
    assert luid in kernel.interfaces()
    assert any(row[0] == luid for row in kernel.routes())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object ABI")
def test_job_reaps_descendant_after_leader_exits(tmp_path):
    import time

    import psutil

    from antigravity_proxy.managed_proxy.windows_job import WindowsJob

    pidfile = tmp_path / "child"
    script = (
        "import pathlib,subprocess,sys; "
        "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)']); "
        "pathlib.Path(sys.argv[1]).write_text(str(p.pid))"
    )
    job = WindowsJob.launch(Path(sys.executable), ["-c", script, str(pidfile)])
    try:
        deadline = time.monotonic() + 10
        while job.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert job.poll() == 0
        child = psutil.Process(int(pidfile.read_text()))
        assert child.is_running()
    finally:
        job.terminate()
    assert not child.is_running()
    job.terminate()
