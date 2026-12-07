"""Exercise the singleton manager without changing host routes or credentials."""

import sys
from pathlib import Path

from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.probes import TunnelProbes


def proxy_factories():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
    from managed_proxy.fakes import Keyring, Network, Platform

    platform = Platform()
    platform.name = "win32"
    network = Network(platform)
    keyring = Keyring()
    fail_verification = True

    async def request(url, *, target, proxy, timeout):
        nonlocal fail_verification
        if target is not None and fail_verification:
            fail_verification = False
            raise OSError("fixture probe failure")

    return {
        "platform_factory": lambda paths, registry, assets: platform,
        "store_factory": lambda: CredentialStore(keyring),
        "probe_factory": lambda: TunnelProbes(resolve=network.resolve, request=request),
    }
