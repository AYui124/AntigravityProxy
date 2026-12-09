"""Opt-in native gate. This test changes routes on the entire disposable VM."""

import asyncio
import hashlib
import os
import shutil
import socket
import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from antigravity_proxy.managed_proxy.platforms.windows import (
    WindowsKernel,
    WindowsTunnelPlatform,
)
from antigravity_proxy.managed_proxy.probes import TunnelProbes, proxy_environment
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler
from antigravity_proxy.managed_proxy.types import ManagedProxyConfig
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy
from antigravity_proxy.managed_proxy.windows_job import system_directory


@pytest.mark.managed_tun_windows
@pytest.mark.parametrize("probe_client", [False, True], ids=["verified-agy", "egress"])
def test_managed_tun_windows(tmp_path, probe_client):
    if sys.platform != "win32" or os.environ.get("RUN_MANAGED_TUN_WINDOWS") != "1":
        pytest.skip(
            "requires RUN_MANAGED_TUN_WINDOWS=1 in an elevated disposable Windows VM"
        )
    if not WindowsKernel(tmp_path).is_admin():
        pytest.skip("requires an elevated Windows VM administrator")
    required = (
        "MANAGED_TUN_WINDOWS_ARCHIVES",
        "MANAGED_TUN_WINDOWS_AGY",
        "MANAGED_TUN_WINDOWS_AGY_SHA256",
        "MANAGED_TUN_WINDOWS_HOST",
        "MANAGED_TUN_WINDOWS_PORT",
    )
    if not all(os.getenv(key) for key in required):
        pytest.skip(
            "requires pinned local archives, a verified agy.exe and a mixed upstream"
        )
    archives, agy = (Path(os.environ[key]) for key in required[:2])
    assert archives.is_absolute() and agy.is_absolute()
    with agy.open("rb") as stream:
        assert (
            hashlib.file_digest(stream, "sha256").hexdigest() == os.environ[required[2]]
        )
    if probe_client:
        # A dedicated disposable program identity gives the VM gate a client
        # with controllable proxy/direct behavior. The system curl path never
        # receives a rule. The sibling case tests the real verified agy path.
        original = system_directory() / "curl.exe"
        agy = tmp_path / "agy.exe"
        shutil.copyfile(original, agy)
        with original.open("rb") as source, agy.open("rb") as copy:
            assert (
                hashlib.file_digest(source, "sha256").digest()
                == hashlib.file_digest(copy, "sha256").digest()
            )
    asyncio.run(_native(tmp_path, archives, agy, probe_client))


def _curl_peer(executable, url, public, proxy=None):
    target = urlsplit(url)
    system = system_directory()
    env = {"SystemRoot": str(system.parent), "PATH": str(system)}
    args = [
        str(executable),
        "--disable",
        "--silent",
        "--fail",
        "--max-time",
        "8",
        "--output",
        "NUL",
        "--write-out",
        "%{remote_ip} %{remote_port}",
    ]
    if proxy is not None:
        env.update(proxy)
    else:
        args.extend(
            (
                "--noproxy",
                "*",
                "--resolve",
                f"{target.hostname}:{target.port or 443}:{public}",
            )
        )
    result = subprocess.run(
        [*args, url],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd=executable.parent,
        timeout=10,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        return None
    ip, port = result.stdout.decode("ascii").split()
    return ip_address(ip), int(port)


async def _native(tmp_path, archives, agy, probe_client):
    config = ManagedProxyConfig(
        enabled=True,
        upstream_host=os.environ["MANAGED_TUN_WINDOWS_HOST"],
        upstream_port=int(os.environ["MANAGED_TUN_WINDOWS_PORT"]),
        username=os.environ.get("MANAGED_TUN_WINDOWS_USER"),
        probe_url=os.environ.get(
            "MANAGED_TUN_WINDOWS_PROBE_URL", "https://www.google.com/generate_204"
        ),
        probe_timeout_seconds=30,
    )
    verified = VerifiedAgy.capture(agy)
    platform = WindowsTunnelPlatform(
        tmp_path / "assets",
        tmp_path / "state",
        archives=archives,
        verified_executable=lambda: verified,
        descendants_reaped=lambda: True,
    )
    runtime = PrivateRuntimeFiles(tmp_path / "runtime")
    probes = TunnelProbes()
    password = os.getenv("MANAGED_TUN_WINDOWS_PASSWORD")
    public = None
    if probe_client:
        target = urlsplit(config.probe_url)
        for row in socket.getaddrinfo(
            target.hostname, 443, socket.AF_INET, socket.SOCK_STREAM
        ):
            candidate = ip_address(row[4][0])
            if candidate.is_global and _curl_peer(agy, config.probe_url, candidate) == (
                candidate,
                target.port or 443,
            ):
                public = candidate
                break
        assert public is not None, "VM needs a reachable direct public HTTPS control"
    await platform.preflight()
    originals = set(platform.kernel.routes())
    addresses = await probes.bootstrap(config)
    if probe_client:
        assert all(not addr.is_loopback for addr in addresses)
        assert public not in addresses
    document = SingBoxCompiler.compile(config, password, addresses, "win32")
    owners = []
    try:
        async with runtime.write_config(document) as path:
            async with asyncio.timeout(90):
                await platform.start(
                    path, addresses, owners.append, upstream_port=config.upstream_port
                )
                await owners[0].wait_ready()
        await owners[0].verify_guard()
        assert platform.kernel.tunnel() in platform.kernel.interfaces()
        assert set(platform.kernel.routes()) != originals
        result = await probes.verify(platform, config, owners[0], addresses)
        assert result.helper and result.dns and result.route and result.https
        if probe_client:
            proxy = proxy_environment(config, addresses[0], password)
            peer = await asyncio.to_thread(
                _curl_peer, agy, config.probe_url, public, proxy
            )
            assert peer == (addresses[0], config.upstream_port)
            # Leave the program guard installed across helper loss. The same
            # direct destination must still work from an unrelated executable.
            await owners[0].terminate()
            assert platform.kernel.tunnel() is None
            assert await asyncio.to_thread(
                _curl_peer, system_directory() / "curl.exe", config.probe_url, public
            ) == (public, urlsplit(config.probe_url).port or 443)
            assert (
                await asyncio.to_thread(_curl_peer, agy, config.probe_url, public)
                is None
            )
    finally:
        if owners:
            await owners[0].terminate()
        await platform.stop()
    assert set(platform.kernel.routes()) == originals
