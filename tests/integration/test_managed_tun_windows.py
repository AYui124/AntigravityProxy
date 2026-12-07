"""Opt-in native gate. This test changes routes on the entire disposable VM."""

import asyncio
import hashlib
import os
import sys
from pathlib import Path

import pytest

from antigravity_proxy.managed_proxy.platforms.windows import (
    WindowsKernel,
    WindowsTunnelPlatform,
)
from antigravity_proxy.managed_proxy.probes import TunnelProbes
from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
from antigravity_proxy.managed_proxy.sing_box import SingBoxCompiler
from antigravity_proxy.managed_proxy.types import ManagedProxyConfig
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


@pytest.mark.managed_tun_windows
def test_managed_tun_windows(tmp_path):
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
    asyncio.run(_native(tmp_path, archives, agy))


async def _native(tmp_path, archives, agy):
    config = ManagedProxyConfig(
        enabled=True,
        upstream_host=os.environ["MANAGED_TUN_WINDOWS_HOST"],
        upstream_port=int(os.environ["MANAGED_TUN_WINDOWS_PORT"]),
        username=os.environ.get("MANAGED_TUN_WINDOWS_USER"),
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
    await platform.preflight()
    originals = set(platform.kernel.routes())
    addresses = await probes.bootstrap(config)
    document = SingBoxCompiler.compile(
        config, os.getenv("MANAGED_TUN_WINDOWS_PASSWORD"), addresses, "win32"
    )
    owners = []
    try:
        async with runtime.write_config(document) as path:
            async with asyncio.timeout(90):
                await platform.start(path, addresses, owners.append)
                await owners[0].wait_ready()
        assert platform.kernel.tunnel() in platform.kernel.interfaces()
        assert set(platform.kernel.routes()) != originals
        result = await probes.verify(platform, config, owners[0], addresses)
        assert result.helper and result.dns and result.route and result.https
    finally:
        if owners:
            await owners[0].terminate()
        await platform.stop()
    assert set(platform.kernel.routes()) == originals
