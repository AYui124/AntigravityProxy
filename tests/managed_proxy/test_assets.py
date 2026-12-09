import hashlib
import os
import sys
from dataclasses import replace

import pytest

from antigravity_proxy.agy.staging import installer_staging
from antigravity_proxy.managed_proxy.types import ProxyError


@pytest.mark.parametrize(
    "platform,component,version,url,member,archive_hash,member_hash",
    [
        (
            "win32",
            "sing-box",
            "1.14.8",
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/"
            "sing-box-1.14.8-windows-amd64.zip",
            "sing-box-1.14.8-windows-amd64/sing-box.exe",
            "2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6",
            "3d017d140f8036abbadb1d66da82511a79db26312e46b2df03f19ec89f5cec1f",
        ),
        (
            "linux",
            "sing-box",
            "1.14.8",
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/"
            "sing-box-1.14.8-linux-amd64.tar.gz",
            "sing-box-1.14.8-linux-amd64/sing-box",
            "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7",
            "f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c",
        ),
        (
            "win32",
            "wintun",
            "0.14.1",
            "https://www.wintun.net/builds/wintun-0.14.1.zip",
            "wintun/bin/amd64/wintun.dll",
            "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        ),
    ],
)
def test_selects_official_archive_and_installed_member(
    platform, component, version, url, member, archive_hash, member_hash
):
    from antigravity_proxy.managed_proxy.assets import AssetManifest

    asset = AssetManifest.load().select(component, platform, "AMD64")
    assert (
        asset.version,
        asset.url,
        asset.member,
        asset.archive_sha256,
        asset.sha256,
    ) == (version, url, member, archive_hash, member_hash)


def test_unknown_architecture_fails_closed():
    from antigravity_proxy.managed_proxy.assets import AssetManifest

    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        AssetManifest.load().select("sing-box", "linux", "arm64")


def test_rejects_link_or_junction_in_helper_path(tmp_path):
    from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier

    asset = AssetManifest.load().select("sing-box", sys.platform, "amd64")
    asset = replace(asset, sha256=hashlib.sha256(b"").hexdigest())
    with installer_staging(tmp_path, ".exe") as path:
        path.chmod(0o700)
        indirect = tmp_path / "redirected-assets"
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(path.parent), str(indirect))
        else:
            indirect.symlink_to(path.parent, target_is_directory=True)
        try:
            with pytest.raises(ProxyError, match="proxy_helper_invalid"):
                AssetVerifier.verify(indirect / path.name, asset)
        finally:
            if sys.platform == "win32":
                indirect.rmdir()
            else:
                indirect.unlink()


def test_verifies_actual_installed_bytes_and_rejects_tampering(tmp_path):
    from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier

    asset = AssetManifest.load().select("sing-box", sys.platform, "x86_64")
    asset = replace(asset, sha256=hashlib.sha256(b"verified").hexdigest())
    with installer_staging(tmp_path, ".exe") as path:
        path.write_bytes(b"verified")
        path.chmod(0o700)
        assert AssetVerifier.verify(path, asset) == path
        path.write_bytes(b"changed")
        with pytest.raises(ProxyError, match="proxy_helper_invalid"):
            AssetVerifier.verify(path, asset)
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        AssetVerifier.verify(tmp_path, asset)


def test_rejects_valid_helper_in_replaceable_asset_directory(tmp_path):
    from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier

    asset = AssetManifest.load().select("sing-box", sys.platform, "amd64")
    asset = replace(asset, sha256=hashlib.sha256(b"installed").hexdigest())
    with installer_staging(tmp_path, ".exe") as path:
        path.write_bytes(b"installed")
        path.chmod(0o700)
        assert AssetVerifier.verify(path, asset) == path
        if sys.platform == "win32":
            import subprocess

            # Directory-only DELETE_CHILD lets Everyone replace a protected helper.
            subprocess.run(
                ["icacls", str(path.parent), "/grant", "*S-1-1-0:(DC)"],
                check=True,
                capture_output=True,
            )
        else:
            path.parent.chmod(0o770)
        with pytest.raises(ProxyError, match="proxy_helper_invalid"):
            AssetVerifier.verify(path, asset)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file ownership and mode")
def test_rejects_unsafe_permissions_owner_and_symlink(tmp_path, monkeypatch):
    from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier

    asset = AssetManifest.load().select("sing-box", "linux", "amd64")
    asset = replace(asset, sha256=hashlib.sha256(b"").hexdigest())
    path = tmp_path / "helper"
    path.touch(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        AssetVerifier.verify(link, asset)
    path.chmod(0o777)
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        AssetVerifier.verify(path, asset)
    path.chmod(0o700)
    monkeypatch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        AssetVerifier.verify(path, asset)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows filesystem ACL")
def test_windows_helper_with_permissive_dacl_rejected(tmp_path):
    from antigravity_proxy.managed_proxy.assets import AssetManifest, AssetVerifier

    asset = AssetManifest.load().select("sing-box", "win32", "amd64")
    asset = replace(asset, sha256=hashlib.sha256(b"").hexdigest())
    with installer_staging(tmp_path, ".exe") as private:
        path = private.parent / "public.exe"
        path.touch()
        import subprocess

        try:
            subprocess.run(
                ["icacls", str(path), "/grant", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
            )
            with pytest.raises(ProxyError, match="proxy_helper_invalid"):
                AssetVerifier.verify(path, asset)
        finally:
            path.unlink()
