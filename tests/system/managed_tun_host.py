"""Disposable host-side driver. Only the selected Proxy netns receives nft rules."""

import json
import os
import re
import subprocess
import sys
import time
import uuid
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from antigravity_proxy.managed_proxy.platforms.base import canonical_ip
from antigravity_proxy.managed_proxy.sing_box import MANAGEMENT_NETWORKS

ROUTE_LOSS_FAMILIES = {"route-loss-v4": "-4", "route-loss-v6": "-6"}
HOST_NETNS = "/opt/antigravity-proxy/namespace-authority/host-net"


def endpoint(value):
    try:
        url = urlsplit("//" + value)
        address = ip_address(url.hostname)
        port = url.port
        if (
            url.username is None
            and url.password is None
            and port
            and not (url.path or url.query or url.fragment or "%" in value)
        ):
            return canonical_ip(address), port
    except (ValueError, TypeError):
        pass
    raise ValueError("Supply the mixed upstream as a literal IP and port.")


def command(*args, data=None, timeout=180, env=None, expected_error=None):
    result = subprocess.run(
        args,
        input=data,
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env,
    )
    if expected_error is not None:
        if (result.returncode, result.stdout, result.stderr) != (
            1,
            "",
            expected_error + "\n",
        ):
            raise RuntimeError("Host network preflight did not refuse as expected")
    elif result.returncode:
        # Never print diagnostics, container logs, expanded config or API bodies.
        raise RuntimeError(f"{Path(args[0]).name} gate command failed")
    return result.stdout.strip()


def host_routes(*, require_unused=False):
    from antigravity_proxy.managed_proxy.platforms.linux import LinuxKernel

    return LinuxKernel().fingerprint(require_unused=require_unused)


def host_namespace_gate(root, work):
    if sys.platform != "linux" or os.getuid() != 1000 or not __debug__:
        raise RuntimeError(
            "Run with assertions on the disposable Linux host as UID 1000."
        )
    context = json.loads(command("docker", "context", "inspect"))[0]
    assert os.environ.get(
        "DOCKER_HOST", context["Endpoints"]["docker"]["Host"]
    ).startswith("unix://"), "Use a local Linux Engine."
    assert command("sudo", "-n", "stat", "-Lc", "%d:%i", "/proc/1/ns/net") == command(
        "stat", "-Lc", "%d:%i", "/proc/self/ns/net"
    ), "Run from the initial host network namespace."

    override = work / "host-network.yml"
    override.write_text(
        "services:\n  proxy:\n    network_mode: host\n"
        "    ports: !reset []\n    sysctls: !reset {}\n"
    )
    compose = (
        "docker",
        "compose",
        "-p",
        "agy-host-netns-" + uuid.uuid4().hex[:10],
        "-f",
        str(root / "compose.yml"),
        "-f",
        str(root / "compose.managed-tun.yml"),
        "--progress",
        "quiet",
    )
    host = (*compose, "-f", str(override))
    run = (
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--entrypoint",
        "/usr/bin/setpriv",
        "proxy",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--",
    )

    def unused_state():
        tables = json.loads(command("sudo", "-n", "nft", "-j", "list", "tables"))
        assert not any(
            table.get("family") == "inet" and table.get("name") == "antigravity_proxy"
            for item in tables["nftables"]
            if (table := item.get("table")) is not None
        ), "The production guard table is present on the host."
        return host_routes(require_unused=True)

    try:
        command(*compose, "build", "proxy", timeout=900)
        # This same image and managed mount must first prove a private namespace.
        command(
            *compose,
            *run,
            "/opt/antigravity-proxy/managed-proxy-assets/managed-egress",
            "verify-namespace",
        )
        baseline = unused_state()
        try:
            command(
                *host,
                *run,
                "python",
                "-c",
                "from os import ST_RDONLY, stat, statvfs; "
                "from os.path import samestat; "
                f"host = {HOST_NETNS!r}; "
                "assert statvfs(host).f_flag & ST_RDONLY; "
                "assert samestat(stat('/proc/self/ns/net'), stat(host))",
            )
            command(
                *host,
                *run,
                "python",
                "/opt/antigravity-proxy/deploy/docker/managed-proxy-check.py",
                expected_error="proxy_route_failed",
            )
        finally:
            assert unused_state() == baseline, "Host forwarding state changed."
        print("host networking preflight refused; host network state unchanged")
    finally:
        command(*compose, "down", "--volumes")


class Gate:
    def __init__(self, root, work, profile):
        if sys.platform != "linux" or os.getuid() != 1000:
            raise RuntimeError("Run on the disposable local Linux Engine as UID 1000.")
        self.address, self.port = endpoint(
            os.environ.get("ANTIGRAVITY_TEST_UPSTREAM", "")
        )
        self.managed = profile == "managed"
        self.fault = os.environ.get("ANTIGRAVITY_TUN_FAULT", "upstream")
        if self.fault not in {"upstream", "helper-exit", *ROUTE_LOSS_FAMILIES}:
            raise ValueError("Unknown managed TUN fault mode")
        self.project = (
            "agy-tun-gate" if self.managed else f"agy-tun-base-{uuid.uuid4().hex[:10]}"
        )
        self.work = work
        self.overlay = work / "gate.json"
        self.files = ["-f", str(root / "compose.yml")]
        if self.managed:
            self.files.extend(["-f", str(root / "compose.managed-tun.yml")])
        self.driver = root / "tests/system/managed_tun_guest.py"
        self.control = work / "control"
        self.control.mkdir(mode=0o700)
        self.phase = profile
        self.table = "agy_gate_" + uuid.uuid4().hex[:10]

    def compose(self, *args, instrument=True):
        return command(
            "docker",
            "compose",
            "-p",
            self.project,
            *self.files,
            *(["-f", str(self.overlay)] if instrument else []),
            *args,
            timeout=900,
            env=None if self.managed else os.environ | {"ANTIGRAVITY_PROXY_PORT": "0"},
        )

    def prepare(self):
        service = {
            "volumes": [
                f"{self.driver}:/opt/antigravity-proxy/deploy/docker/gate.py:ro",
                f"{self.control}:/gate",
            ],
            "command": [
                "uvicorn",
                "deploy.docker.gate:create_app",
                "--factory",
                "--host",
                "0.0.0.0",
                "--port",
                "8000",
                "--no-proxy-headers",
            ],
        }
        if not self.managed:
            # Share no volume, port or workspace with the provisioned project.
            (self.work / "workspace").mkdir()
            service["volumes"].append(f"{self.work / 'workspace'}:/workspaces")
        self.overlay.write_text(json.dumps({"services": {"proxy": service}}))
        (self.control / "inputs").write_text(
            json.dumps(
                {
                    "address": str(self.address),
                    "port": self.port,
                    "phase": self.phase,
                    "fault": self.fault,
                }
            )
        )

    def up(self):
        self.compose("up", "--build", "--force-recreate", "-d", "proxy")
        container = self.compose("ps", "-q", "proxy")
        info = json.loads(command("docker", "inspect", container))[0]
        assert info["Config"]["Labels"]["com.docker.compose.project"] == self.project
        assert (
            info["Config"]["User"] == "1000:1000"
            and info["HostConfig"]["ReadonlyRootfs"]
        )
        assert info["HostConfig"]["NetworkMode"] == self.project + "_default"
        assert info["HostConfig"]["PidMode"] in ("", "private")
        mounts = {m["Destination"]: m for m in info["Mounts"]}
        assert {m["Name"] for m in mounts.values() if m["Type"] == "volume"} == {
            self.project + "_" + name
            for name in ("proxy-data", "cli-home", "managed-agy", "keyring")
        }
        assert mounts["/workspaces"]["Type"] == "bind"
        assert mounts["/run/secrets/keyring_unlock"]["RW"] is False
        assert not info["HostConfig"]["Privileged"]
        assert {c.removeprefix("CAP_") for c in info["HostConfig"]["CapDrop"]} == {
            "ALL"
        }
        assert all("docker.sock" not in m.get("Source", "") for m in mounts.values())
        devices = info["HostConfig"]["Devices"] or []
        assert devices == (
            [
                {
                    "PathOnHost": "/dev/net/tun",
                    "PathInContainer": "/dev/net/tun",
                    "CgroupPermissions": "rw",
                }
            ]
            if self.managed
            else []
        )
        if self.managed:
            assert mounts["/etc/resolv.conf"]["Type"] == "bind"
            assert mounts["/etc/resolv.conf"]["RW"] is False
            assert mounts[HOST_NETNS]["Type"] == "bind"
            assert mounts[HOST_NETNS]["Source"] == "/proc/1/ns/net"
            assert mounts[HOST_NETNS]["RW"] is False
        else:
            assert HOST_NETNS not in mounts
        sandbox = info["NetworkSettings"]["SandboxKey"]
        assert re.fullmatch(r"/(?:var/)?run/docker/netns/[0-9a-f]+", sandbox)
        assert command("sudo", "-n", "stat", "-Lc", "%d:%i", sandbox) != command(
            "stat", "-Lc", "%d:%i", "/proc/self/ns/net"
        )
        caps = info["HostConfig"]["CapAdd"] or []
        assert {cap.removeprefix("CAP_") for cap in caps} == (
            {"NET_ADMIN"} if self.managed else set()
        )
        self.net = ["sudo", "-n", "nsenter", "--net=" + sandbox, "--", "nft"]
        return container

    def baseline(self):
        # Docker itself creates veth routes at recreation. Measure after Docker
        # allocates the new netns but before the application touches its routes.
        self.observe("prestart-" + self.phase)
        baseline = host_routes()
        (self.control / ("baseline-" + self.phase)).touch()
        return baseline

    def observe(self, name, seconds=180):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if (self.control / "failed").exists():
                raise RuntimeError("Guest check failed during " + name)
            if (self.control / name).is_file():
                return (self.control / name).read_text()
            time.sleep(0.1)
        raise RuntimeError("Timed out waiting for " + name)

    def counters(self):
        result = json.loads(
            command(*self.net, "-j", "list", "table", "inet", self.table)
        )
        return {
            entry["counter"]["name"]: entry["counter"]["packets"]
            for entry in result["nftables"]
            if "counter" in entry
        }

    def observed_ip(self, marker):
        value = self.observe(marker)
        assert "%" not in value
        return canonical_ip(ip_address(value))

    def outage(self, baseline, fault="upstream"):
        interface = self.observe("interface")
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", interface)
        resolver = self.observed_ip("resolver")
        dns_family = "ip" if resolver.version == 4 else "ip6"
        assert host_routes() == baseline
        family = "ip" if self.address.version == 4 else "ip6"
        upstream = f"{family} daddr {self.address} tcp dport {self.port}"
        table = f"inet {self.table}"
        rules = [
            f"create table {table}",
            *(
                f"add counter {table} {name}"
                for name in (
                    "mixed",
                    "tun",
                    "direct",
                    "loss",
                    "direct_dns",
                    "dns",
                    "google",
                )
            ),
            f"add chain {table} outage",
            f"add chain {table} dnscheck "
            "{ type filter hook output priority 20; policy accept; }",
            f"add rule {table} dnscheck {upstream} return",
            f'add rule {table} dnscheck oifname != "{interface}" '
            "meta l4proto { tcp, udp } th dport 53 counter name direct_dns",
            f"add chain {table} out "
            "{ type filter hook output priority 20; policy accept; }",
        ]
        chain = f"add rule {table} out"
        rules.extend(
            [
                f"{chain} jump outage",
                f'{chain} oifname "{interface}" {dns_family} daddr {resolver} '
                "tcp dport 53 counter name dns",
                f'{chain} oifname "{interface}" counter name tun return',
                f"{chain} {upstream} counter name mixed return",
                f'{chain} oifname "lo" return',
                f"{chain} ct direction reply return",
                f"{chain} ip6 daddr ff02::/16 return",
                *(
                    f"{chain} {'ip6' if ':' in cidr else 'ip'} daddr {cidr} return"
                    for cidr in MANAGEMENT_NETWORKS
                ),
                f"{chain} counter name direct",
            ]
        )
        command(*self.net, "-f", "-", data="\n".join(rules) + "\n")
        try:
            dns_before = self.counters()["dns"]
            (self.control / "armed").touch()
            google = self.observed_ip("google-target")
            dns_packets = self.counters()["dns"] - dns_before
            assert dns_packets > 0
            google_family = "ip" if google.version == 4 else "ip6"
            command(
                *self.net,
                "-f",
                "-",
                data=(
                    f'insert rule {table} out oifname "{interface}" '
                    f"{google_family} daddr {google} "
                    "tcp dport 443 counter name google\n"
                ),
            )
            google_before = self.counters()["google"]
            (self.control / "https-armed").touch()
            self.observe("probed")
            google_packets = self.counters()["google"] - google_before
            assert google_packets > 0
            self.observe("health-ok", 120)
            self.observe("fetch-ok", 180)
            self.observe("running-queued", 150)
            before = self.counters()
            assert before["mixed"] > 0 and before["tun"] > 0 and before["direct"] == 0
            assert before["direct_dns"] == 0
            if fault != "upstream":
                started = time.monotonic()
                if flag := ROUTE_LOSS_FAMILIES.get(fault):
                    # Match the pinned helper's private routing table and the
                    # measured TUN link in the selected container namespace.
                    command(
                        *self.net[:-1],
                        "ip",
                        flag,
                        "route",
                        "flush",
                        "table",
                        "2022",
                        "dev",
                        interface,
                    )
                (self.control / ("induce-" + fault)).touch()
                self.observe("fault-observed", 15)
                if flag:
                    # The client continues TCP and DNS attempts with a usable
                    # physical route while its drain barrier retains the helper.
                    time.sleep(1)
                    during_drain = self.counters()
                    assert during_drain["direct"] == during_drain["direct_dns"] == 0
                    (self.control / "route-loss-release").touch()
                self.observe("suspended", 30)
                elapsed_ms = round((time.monotonic() - started) * 1000)
                time.sleep(2)
                after = self.counters()
                assert after["direct"] == 0 and after["direct_dns"] == 0
                assert host_routes() == baseline
                print(
                    fault + " evidence",
                    json.dumps(
                        {
                            "detection_and_reap_ms": elapsed_ms,
                            "direct_packets": after["direct"],
                            "direct_dns_packets": after["direct_dns"],
                        }
                    ),
                )
                return
            command(
                *self.net,
                "-f",
                "-",
                data=(f"add rule {table} outage {upstream} counter name loss drop\n"),
            )
            started = time.monotonic()
            self.observe("suspended", 30)
            elapsed_ms = round((time.monotonic() - started) * 1000)
            assert host_routes() == baseline
            # Observe admission, process death and traffic while still disconnected.
            time.sleep(2)
            after = self.counters()
            assert after["loss"] > 0 and after["direct"] == 0
            assert after["direct_dns"] == 0
            # The dedicated outage chain holds one rule. Keep observing both paths
            # across reconnection, automatic/manual retry, and the fresh ACP fetch.
            command(*self.net, "flush", "chain", "inet", self.table, "outage")
            (self.control / "reconnected").touch()
            self.observe("recovery-health-ok", 150)
            self.observe("recovered", 180)
            recovered = self.counters()
            assert recovered["direct"] == 0 and recovered["direct_dns"] == 0
            assert (
                recovered["mixed"] > after["mixed"] and recovered["tun"] > after["tun"]
            )
            print(
                "outage evidence",
                json.dumps(
                    {
                        "detection_and_reap_ms": elapsed_ms,
                        "probe_dns_packets": dns_packets,
                        "probe_google_https_packets": google_packets,
                        "recovery_tunnel_packets": recovered["tun"] - after["tun"],
                        "recovery_upstream_packets": recovered["mixed"]
                        - after["mixed"],
                        "tunnel_packets": after["tun"],
                        "upstream_packets": after["mixed"],
                        "blocked_upstream_packets": after["loss"],
                        "direct_packets": recovered["direct"],
                        "direct_dns_packets": recovered["direct_dns"],
                    }
                ),
            )
        finally:
            command(*self.net, "delete", "table", "inet", self.table)

    def run(self):
        if not __debug__:
            raise RuntimeError("The native gate requires assertions.")
        context = json.loads(command("docker", "context", "inspect"))[0]
        assert os.environ.get(
            "DOCKER_HOST", context["Endpoints"]["docker"]["Host"]
        ).startswith("unix://"), "Use a local Linux Engine."
        self.prepare()
        if self.managed:
            # The operator provisioned this dedicated project through its real UI.
            assert self.compose("ps", "-q", "proxy", instrument=False)
        try:
            first = self.up()
            baseline = self.baseline()
            if self.managed:
                self.outage(baseline, self.fault)
                assert host_routes() == baseline
                if self.fault != "upstream":
                    return
                self.phase = "recreate"
                inputs = self.control / "inputs"
                inputs.write_text(
                    json.dumps(json.loads(inputs.read_text()) | {"phase": self.phase})
                )
                second = self.up()
                assert first != second
                baseline = self.baseline()
                self.observe("recreated")
                assert host_routes() == baseline
                self.phase = "restart"
                inputs.write_text(
                    json.dumps(json.loads(inputs.read_text()) | {"phase": self.phase})
                )
                self.compose("restart", "proxy")
                assert self.compose("ps", "-q", "proxy") == second
                baseline = self.baseline()
                self.observe("restarted")
                assert host_routes() == baseline
                versions = {
                    "engine": command(
                        "docker", "version", "--format", "{{.Server.Version}}"
                    ),
                    "compose": command("docker", "compose", "version", "--short"),
                    "helper": self.observe("helper-version"),
                    "agy": self.observe("agy-version"),
                }
                for key, value in versions.items():
                    match = re.match(r"v?(\d+\.\d+\.\d+)", value)
                    assert match
                    versions[key] = match[1]
                image = command("docker", "inspect", "-f", "{{.Image}}", second)
                assert re.fullmatch(r"sha256:[0-9a-f]{64}", image)
                print("versions", json.dumps(versions | {"image": image}))
            else:
                self.observe("default-ok")
                assert host_routes() == baseline
        finally:
            if self.managed:
                # Restore the normal application command and retain every volume.
                self.compose(
                    "up", "-d", "--force-recreate", "--wait", "proxy", instrument=False
                )
            else:
                self.compose("down", "--volumes")
