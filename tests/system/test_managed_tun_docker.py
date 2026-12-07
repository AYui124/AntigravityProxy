"""Opt-in, disposable Linux Docker gate. See deploy/docker/README.md."""

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(
    os.environ.get("ANTIGRAVITY_DESTRUCTIVE_TUN") != "1",
    reason="requires explicitly provisioned Linux Docker outage gate",
)
@pytest.mark.parametrize("profile", ["default", "managed"])
def test_native_docker_network_gate(profile, tmp_path):
    from .managed_tun_host import Gate

    Gate(ROOT, tmp_path, profile).run()


@pytest.mark.parametrize(
    "missing", [None, "dns", "google", "recovery_traffic", "recovery_leak"]
)
def test_measured_probes_and_observed_recovery(tmp_path, monkeypatch, missing):
    from ipaddress import ip_address

    from . import managed_tun_host as host

    gate = object.__new__(host.Gate)
    gate.control, gate.address, gate.port = tmp_path, ip_address("192.0.2.4"), 8080
    gate.net, gate.table = ["nft"], "gate"
    commands, stages = [], []
    packets = dict.fromkeys(
        ("mixed", "tun", "direct", "loss", "direct_dns", "dns", "google"), 0
    )

    def command(*args, data=None):
        commands.append(data or " ".join(args))

    def observe(stage, seconds=180):
        stages.append(stage)
        if stage == "interface":
            return "tun0"
        if stage == "resolver":
            return "1.1.1.1"
        if stage == "google-target":
            assert (tmp_path / "armed").exists()
            assert any(
                'oifname "tun0" ip daddr 1.1.1.1 tcp dport 53' in c for c in commands
            )
            packets["dns"] = int(missing != "dns")
            return "203.0.113.1"
        if stage == "probed":
            assert (tmp_path / "https-armed").exists()
            assert any(
                'oifname "tun0" ip daddr 203.0.113.1 tcp dport 443' in c
                for c in commands
            )
            packets["google"] = int(missing != "google")
        if stage == "running-queued":
            packets.update(mixed=10, tun=11)
        if stage == "suspended":
            packets["loss"] = 1
        if stage == "recovered":
            assert (tmp_path / "reconnected").exists()
            if any("delete table" in c for c in commands):
                pytest.fail("Recovery began after the observation table was deleted")
            if not any("flush chain inet gate outage" in c for c in commands):
                pytest.fail("Recovery needs only the outage rule removed")
            if missing != "recovery_traffic":
                packets["mixed"] += 1
                packets["tun"] += 1
            packets["direct"] = int(missing == "recovery_leak")
        return ""

    monkeypatch.setattr(host, "command", command)
    monkeypatch.setattr(host, "host_routes", lambda: "baseline")
    monkeypatch.setattr(host.time, "sleep", lambda duration: None)
    monkeypatch.setattr(gate, "observe", observe)
    monkeypatch.setattr(gate, "counters", packets.copy)
    if missing:
        with pytest.raises(AssertionError):
            gate.outage("baseline")
        # Failure has to occur at the measurement boundary that was corrupted.
        assert stages[-1] == {"dns": "google-target", "google": "probed"}.get(
            missing, "recovered"
        )
    else:
        gate.outage("baseline")
        assert stages.index("probed") < stages.index("running-queued")
        assert stages[-1] == "recovered"
    assert "delete table" in commands[-1]


@pytest.mark.asyncio
async def test_guest_queries_selected_dns_then_probes_resolved_google_ip(monkeypatch):
    from ipaddress import ip_address
    from types import SimpleNamespace

    from . import managed_tun_guest as guest

    log = []
    resolver, upstream, google = map(
        ip_address, ("1.1.1.1", "192.0.2.4", "203.0.113.1")
    )

    async def wait(stage):
        log.append(stage)

    async def lookup(hostname, server):
        assert (hostname, server) == ("www.google.com", resolver)
        log.append("dns")
        return (upstream, google)

    async def route(address, port):
        log.append((address, port))

    async def https(url, *, target, proxy, timeout):
        assert url == "https://www.google.com/generate_204" and proxy is None
        assert target == google and timeout == 5
        log.append("https")

    monkeypatch.setattr(guest, "wait_for", wait)
    monkeypatch.setattr(
        guest, "record", lambda name, value="": log.append((name, value))
    )
    monkeypatch.setattr(guest, "lookup_managed_dns", lookup, raising=False)
    monkeypatch.setattr(guest, "probe_https", https, raising=False)
    await guest.measured_probes(
        SimpleNamespace(route_probe=route), resolver, upstream, 5
    )
    assert log == [
        ("resolver", str(resolver)),
        "armed",
        (resolver, 53),
        "dns",
        ("google-target", str(google)),
        "https-armed",
        (google, 443),
        "https",
        ("probed", ""),
    ]


@pytest.mark.asyncio
async def test_turn_barrier_holds_the_selected_stream_until_teardown():
    from types import SimpleNamespace

    from antigravity_proxy.acp.events import TaskCompleted, TaskStarted, ToolStarted

    from . import managed_tun_guest as guest

    events = []

    async def stream():
        try:
            yield TaskStarted("synthetic-session")
            events.append("fetch")
            yield ToolStarted(SimpleNamespace(kind="fetch"))
        finally:
            events.append("closed")

    async with guest.active_fetch(SimpleNamespace(events=stream)):
        assert events == ["fetch"]
    assert events == ["fetch", "closed"]

    async def finished():
        yield TaskStarted("synthetic-session")
        yield TaskCompleted("end_turn")

    with pytest.raises(AssertionError):
        async with guest.active_fetch(SimpleNamespace(events=finished)):
            pytest.fail("A completed turn cannot authorize the outage")


@pytest.mark.asyncio
async def test_late_reparented_process_and_reused_pid_are_not_baseline(tmp_path):
    from . import managed_tun_guest as guest

    def proc(pid, parent, ticks, name):
        entry = tmp_path / str(pid)
        entry.mkdir(exist_ok=True)
        # /proc/<pid>/stat fields 3, 4, 5..21 and 22 (start time).
        (entry / "stat").write_text(
            f"{pid} ({name}) S {parent} " + "0 " * 17 + str(ticks)
        )

    proc(1, 0, 10, "init")
    proc(20, 1, 83, "uvicorn")
    proc(30, 1, 100, "healthcheck")
    before = guest.namespace_processes(tmp_path)
    proc(91, 1, 710, "renamed) orphan")
    with pytest.raises(AssertionError):
        await guest.verify_reaped(before, tmp_path, timeout=0)
    (tmp_path / "91/stat").unlink()
    (tmp_path / "91").rmdir()
    proc(30, 1, 820, "reused pid")
    with pytest.raises(AssertionError):
        await guest.verify_reaped(before, tmp_path, timeout=0)
    (tmp_path / "30/stat").unlink()
    (tmp_path / "30").rmdir()
    await guest.verify_reaped(before, tmp_path, timeout=0)
