"""Build the locked helper or check its Linux Docker execution prerequisites."""

import hashlib
import platform
import shutil
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryFile
from time import monotonic
from urllib.request import urlopen

import dns.resolver

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest
from antigravity_proxy.managed_proxy.platforms.base import IPAddress
from antigravity_proxy.managed_proxy.platforms.linux import (
    LinuxKernel,
    verify_docker_environment,
)
from antigravity_proxy.managed_proxy.types import ProxyError

HELPER = Path("/opt/antigravity-proxy/managed-proxy-assets/sing-box")


def install(asset: Asset, destination: Path) -> None:
    with TemporaryFile() as archive:
        with urlopen(asset.url, timeout=60) as download:
            shutil.copyfileobj(download, archive)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != asset.archive_sha256:
            raise ProxyError("proxy_helper_invalid")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as tar:
            member = tar.getmember(asset.member)
            if not member.isfile() or (reader := tar.extractfile(member)) is None:
                raise ProxyError("proxy_helper_invalid")
            with reader, TemporaryFile() as binary:
                shutil.copyfileobj(reader, binary)
                binary.seek(0)
                if hashlib.file_digest(binary, "sha256").hexdigest() != asset.sha256:
                    raise ProxyError("proxy_helper_invalid")
                binary.seek(0)
                with destination.open("xb") as target:
                    shutil.copyfileobj(binary, target)


def preflight() -> tuple[IPAddress, ...]:
    kernel = LinuxKernel()
    return verify_docker_environment(kernel, HELPER, kernel.verify(HELPER))


def probe_resolvers(servers: tuple[IPAddress, ...]) -> None:
    deadline = monotonic() + 5
    try:
        for address in servers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [str(address)]
            remaining = deadline - monotonic()
            if remaining <= 0 or not resolver.resolve(
                "www.google.com.", "A", lifetime=remaining, search=False
            ):
                raise ProxyError("proxy_dns_failed")
    except Exception:
        pass
    else:
        return
    raise ProxyError("proxy_dns_failed")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--install":
            asset = AssetManifest.load().select("sing-box", "linux", platform.machine())
            install(asset, Path(sys.argv[2]))
        elif len(sys.argv) == 1:
            probe_resolvers(preflight())
        else:
            raise SystemExit(2)
    except ProxyError as exc:
        sys.exit(exc.code)
    except Exception:
        sys.exit("Managed helper installation or preflight failed.")
