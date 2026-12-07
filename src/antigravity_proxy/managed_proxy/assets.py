import hashlib
import json
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from antigravity_proxy.managed_proxy.types import ProxyError


@dataclass(frozen=True)
class Asset:
    component: str
    platform: str
    architecture: str
    version: str
    url: str
    archive_sha256: str
    member: str
    sha256: str


@dataclass(frozen=True)
class AssetManifest:
    assets: tuple[Asset, ...]

    @classmethod
    def load(cls) -> "AssetManifest":
        name = "managed-proxy-assets.lock.json"
        path = Path(__file__).with_name(name)
        if not path.exists() and path.parents[2].name == "src":
            # Source checkouts use the same lock file that Hatch puts in the wheel.
            path = Path(__file__).resolve().parents[3] / "packaging" / name
        try:
            document = json.loads(path.read_bytes())
            if document["schema"] == 1:
                return cls(tuple(Asset(**row) for row in document["assets"]))
        except (OSError, ValueError, KeyError, TypeError):
            pass
        raise ProxyError("proxy_helper_invalid")

    def select(self, component: str, platform: str, architecture: str) -> Asset:
        arch = architecture.lower()
        if arch == "x86_64":
            arch = "amd64"
        for asset in self.assets:
            if (asset.component, asset.platform, asset.architecture) == (
                component,
                platform,
                arch,
            ):
                return asset
        raise ProxyError("proxy_helper_invalid")


@contextmanager
def _protected_asset_directory(directory: Path) -> Iterator[None]:
    with ExitStack() as stack:
        if sys.platform == "win32":
            from antigravity_proxy.agy import staging

            staging._pin(stack, directory, staging._current_sid(), directory=True)
        else:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ProxyError("proxy_helper_invalid")
        yield


class AssetVerifier:
    @staticmethod
    def verify(path: Path, asset: Asset) -> Path:
        try:
            for parent in path.absolute().parents:
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or (
                    getattr(info, "st_file_attributes", 0)
                    & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    raise ProxyError("proxy_helper_invalid")
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or (
                getattr(before, "st_file_attributes", 0)
                & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise ProxyError("proxy_helper_invalid")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            if sys.platform != "win32":
                flags |= os.O_NOFOLLOW | os.O_NONBLOCK
            with (
                _protected_asset_directory(path.parent),
                os.fdopen(os.open(path, flags), "rb") as reader,
            ):
                info = os.fstat(reader.fileno())
                if not os.path.samestat(before, info):
                    raise ProxyError("proxy_helper_invalid")
                if sys.platform == "win32":
                    import msvcrt

                    from antigravity_proxy.agy.staging import _current_sid, _verify_acl

                    _verify_acl(
                        msvcrt.get_osfhandle(reader.fileno()), _current_sid(), False
                    )
                elif (
                    info.st_uid != os.geteuid()
                    or info.st_mode & 0o7022
                    or (
                        asset.component == "sing-box"
                        and not info.st_mode & stat.S_IXUSR
                    )
                ):
                    raise ProxyError("proxy_helper_invalid")
                digest = hashlib.file_digest(reader, "sha256").hexdigest()
                if digest == asset.sha256 and os.path.samestat(info, path.lstat()):
                    return path
        except (ValueError, OSError):
            pass
        raise ProxyError("proxy_helper_invalid")
