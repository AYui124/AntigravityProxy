"""Build the locked helper or check its Linux Docker execution prerequisites."""

import hashlib
import os
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryFile
from time import monotonic
from urllib.request import urlopen

import dns.exception
import dns.resolver

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest
from antigravity_proxy.managed_proxy.platforms.base import canonical_ip
from antigravity_proxy.managed_proxy.platforms.linux import LinuxKernel
from antigravity_proxy.managed_proxy.sing_box import MANAGEMENT_NETWORKS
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


def check_resolvers(addresses) -> None:
    bypass = tuple(map(ip_network, MANAGEMENT_NETWORKS))
    if not addresses or any(
        address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or any(address in net for net in bypass)
        for address in map(canonical_ip, addresses)
    ):
        raise ProxyError("proxy_dns_failed")


def preflight() -> None:
    kernel = LinuxKernel()
    version = kernel.verify(HELPER)
    if sys.platform != "linux":
        raise ProxyError("proxy_privilege_required")
    flags = os.statvfs(HELPER).f_flag
    if flags & os.ST_NOSUID or not flags & os.ST_RDONLY:
        raise ProxyError("proxy_privilege_required")
    # Exercise file-capability exec under this mount/bounding set before serving.
    result = subprocess.run(
        [HELPER, "version"], capture_output=True, timeout=5, check=True
    )
    if f"sing-box version {version}".encode() not in result.stdout.splitlines():
        raise ProxyError("proxy_helper_invalid")
    resolvers = kernel.nameservers()
    check_resolvers(resolvers)
    loopback = socket.if_nametoindex("lo")
    deadline = monotonic() + 5
    for address in dict.fromkeys(resolvers):
        for protocol in (socket.IPPROTO_UDP, socket.IPPROTO_TCP):
            if kernel.route(address, protocol=protocol, port=53) in (None, loopback):
                raise ProxyError("proxy_dns_failed")
        # Exercise the file's individual resolver before any TUN or account exists.
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [str(address)]
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ProxyError("proxy_dns_failed")
        try:
            if not resolver.resolve(
                "www.google.com.", "A", lifetime=remaining, search=False
            ):
                raise ProxyError("proxy_dns_failed")
        except (dns.exception.DNSException, OSError):
            raise ProxyError("proxy_dns_failed") from None


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--install":
            asset = AssetManifest.load().select("sing-box", "linux", platform.machine())
            install(asset, Path(sys.argv[2]))
        elif len(sys.argv) == 1:
            preflight()
        else:
            raise SystemExit(2)
    except ProxyError as exc:
        sys.exit(exc.code)
    except Exception:
        sys.exit("Managed helper installation or preflight failed.")
