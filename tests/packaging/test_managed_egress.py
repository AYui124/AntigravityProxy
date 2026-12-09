import json
import re
import shutil
import subprocess
import sys
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from antigravity_proxy.managed_proxy import sing_box
from antigravity_proxy.managed_proxy.platforms.linux import LinuxEgressGuard

_ROOT = Path(__file__).resolve().parents[2]
_PIN = ip_address("203.0.113.19")


@pytest.fixture(scope="module")
def helper(tmp_path_factory):
    compiler = shutil.which("gcc") or (
        shutil.which("cc") if sys.platform != "win32" else None
    )
    if compiler is None:
        pytest.skip("requires GCC or a POSIX C compiler for the guard policy harness")
    work = tmp_path_factory.mktemp("managed-egress")
    native = (_ROOT / "deploy/docker/managed-egress.c").read_text()
    # Keep the real main/parser and nft rule writer. Replace only the headers
    # of Linux operations supplied by the unprivileged test driver.
    headers = (
        "arpa/inet.h",
        "linux/capability.h",
        "sys/mman.h",
        "sys/prctl.h",
        "sys/stat.h",
        "sys/syscall.h",
        "unistd.h",
    )
    for header in headers:
        native = native.replace(f"#include <{header}>\n", "")
    source = work / "managed-egress.c"
    source.write_text(
        native.replace(
            "#define _GNU_SOURCE\n",
            '#define _GNU_SOURCE\n#include "managed_egress_driver.h"\n',
            1,
        )
    )
    (work / "managed-egress-networks.h").write_text(
        "".join(json.dumps(cidr) + ",\n" for cidr in sing_box.management_bypass())
    )
    executable = work / "managed-egress.exe"
    win_link = ["-lws2_32"] if sys.platform == "win32" else []
    result = subprocess.run(
        [
            compiler,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            str(Path(__file__).parent),
            str(source),
            "-o",
            str(executable),
            *win_link,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return executable


def new_physical_flow(rules, dest, protocol, port):
    """Evaluate the emitted nft predicates relevant to a new TCP/UDP flow."""
    dest = ip_address(dest)
    policy = re.search(r"policy (accept|drop);", rules)[1]
    for rule in rules.splitlines():
        if not rule.startswith("add rule inet antigravity_proxy output "):
            continue
        match, verdict = rule.removeprefix(
            "add rule inet antigravity_proxy output "
        ).rsplit(" ", 1)
        if match.startswith(("oifname ", "ct direction ", "ip6 hoplimit ")):
            continue
        if tcp_udp := re.fullmatch(
            r"meta l4proto \{ tcp, udp \} th dport (\d+)", match
        ):
            if port == int(tcp_udp[1]):
                return verdict
            continue
        address = re.fullmatch(
            r"(ip|ip6) daddr ([\da-f:./]+)(?: (tcp|udp) dport (\d+))?", match
        )
        assert address is not None, match
        network = ip_network(address[2])
        assert (network.version == 4) == (address[1] == "ip")
        if dest in network and (
            address[3] is None or (protocol, port) == (address[3], int(address[4]))
        ):
            return verdict
    return policy


def test_python_helper_installs_management_paths_without_direct_dns_or_public_egress(
    helper, tmp_path, monkeypatch
):
    guard = LinuxEgressGuard(helper, tmp_path / "state")
    run = guard._run
    batches = []

    def capture(*args):
        result = run(*args)
        batches.append(result.decode())
        return result

    monkeypatch.setattr(guard, "_run", capture)
    guard.install((_PIN,), 1080)
    (rules,) = batches
    for destination in ("10.0.0.2", "172.19.0.4", "192.168.65.1", "fd00::1", "fe80::1"):
        assert new_physical_flow(rules, destination, "tcp", 443) == "accept"
        assert new_physical_flow(rules, destination, "tcp", 53) == "drop"
        assert new_physical_flow(rules, destination, "udp", 53) == "drop"
    for destination in (
        "172.32.0.1",
        "192.169.65.1",
        "fbff::1",
        "fec0::1",
        "172.19.0.1",
        "fdfe:dcba:9876::1",
    ):
        assert new_physical_flow(rules, destination, "tcp", 443) == "drop"
    assert new_physical_flow(rules, str(_PIN), "tcp", 1080) == "accept"
    assert new_physical_flow(rules, str(_PIN), "udp", 1080) == "drop"
    assert new_physical_flow(rules, str(_PIN), "tcp", 1081) == "drop"


@pytest.mark.parametrize(
    "cidrs",
    [
        ("0.0.0.0/0",),
        ("::/0",),
        ("0.0.0.0/32",),
        ("::/128",),
        ("224.0.0.0/4",),
        ("ff00::/8",),
        ("8.8.8.0/24",),
        ("2001:4860::/32",),
        ("172.19.0.0/30",),
        ("fdfe:dcba:9876::/126",),
        ("172.16.0.1/12",),
        ("10.0.0.0/8\n",),
        ("fe80::1%eth0/128",),
        ("10.0.0.0/8",) * 161,
    ],
)
def test_helper_refuses_management_input_outside_authority(helper, cidrs):
    result = subprocess.run(
        [helper, "install", "1080", str(_PIN), "--management", *cidrs],
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 1 and result.stdout == b""


def test_port_53_is_blocked_even_when_pinned(helper):
    result = subprocess.run(
        [helper, "install", "53", "192.168.65.1", "--management", "192.168.0.0/16"],
        capture_output=True,
        check=True,
        text=True,
        timeout=5,
    )
    assert new_physical_flow(result.stdout, "192.168.65.1", "tcp", 53) == "drop"
