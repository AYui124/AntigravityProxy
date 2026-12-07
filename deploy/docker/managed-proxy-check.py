"""Build the locked helper or check its Linux Docker execution prerequisites."""

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryFile
from urllib.request import urlopen

from antigravity_proxy.managed_proxy.assets import Asset, AssetManifest
from antigravity_proxy.managed_proxy.platforms.linux import (
    LinuxKernel,
    routable_nameservers,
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
    # Durable network intent has not been loaded yet. Inspect routes without I/O
    # to a resolver. The app's manager authorizes active DNS after restoration.
    routable_nameservers(kernel)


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
