"""Exercise the Windows archive contract without contacting release servers."""

import hashlib
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from test_frozen_paths import frozen as frozen

from antigravity_proxy import main
from antigravity_proxy.managed_proxy.assets import AssetManifest
from antigravity_proxy.managed_proxy.platforms import windows
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
WINDOWS = ROOT / "packaging/windows"
PINNED = {
    "sing-box": (
        "1.14.8",
        "sing-box-1.14.8-windows-amd64.zip",
        "sing-box-1.14.8-windows-amd64/sing-box.exe",
        "2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6",
        "3d017d140f8036abbadb1d66da82511a79db26312e46b2df03f19ec89f5cec1f",
    ),
    "wintun": (
        "0.14.1",
        "wintun-0.14.1.zip",
        "wintun/bin/amd64/wintun.dll",
        "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
        "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    ),
}


def test_manifest_pins_the_two_official_windows_archives():
    manifest = AssetManifest.load()
    for component, expected in PINNED.items():
        asset = manifest.select(component, "win32", "AMD64")
        assert (
            asset.version,
            asset.url.rsplit("/", 1)[-1],
            asset.member,
            asset.archive_sha256,
            asset.sha256,
        ) == expected


def stage_archive_fixture(project):
    """Local ZIPs with fixture-only digests for offline script and spec checks."""
    cache = project / "build/managed-proxy-assets"
    cache.mkdir(parents=True)
    manifest = AssetManifest.load()
    assets = []
    for component, (_, name, member, _, _) in PINNED.items():
        content = f"{component} fixture".encode()
        archive = cache / name
        with ZipFile(archive, "w") as bundle:
            bundle.writestr(member, content)
        assets.append(
            replace(
                manifest.select(component, "win32", "amd64"),
                archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                sha256=hashlib.sha256(content).hexdigest(),
            )
        )
    packaging = project / "packaging"
    packaging.mkdir(exist_ok=True)
    (packaging / "managed-proxy-assets.lock.json").write_text(
        json.dumps({"schema": 1, "assets": [asdict(asset) for asset in assets]}),
        encoding="utf-8",
    )
    return cache, assets


def evaluate_spec(project, monkeypatch, assets):
    monkeypatch.setattr(AssetManifest, "load", lambda: AssetManifest(tuple(assets)))
    work = project / "work"
    work.mkdir()
    with ZipFile(work / "base_library.zip", "w"):
        pass
    return runpy.run_path(
        str(ROOT / "packaging/antigravity-proxy.spec"),
        init_globals={
            "SPECPATH": str(project / "packaging"),
            "workpath": str(work),
            "Analysis": lambda _scripts, **kw: SimpleNamespace(
                pure=[], scripts=[], binaries=[], datas=kw["datas"]
            ),
            "EXE": lambda *_args, **kw: kw,
            "PYZ": lambda pure: pure,
        },
    )


def test_single_exe_spec_includes_only_the_locked_windows_archives(
    tmp_path, monkeypatch
):
    cache, assets = stage_archive_fixture(tmp_path)
    (cache / "unlisted.zip").write_bytes(b"excluded archive")
    spec = evaluate_spec(tmp_path, monkeypatch, assets)
    assert spec["exe"]["name"] == "AntigravityProxy"
    assert [
        Path(source).name
        for source, directory in spec["analysis"].datas
        if directory == "managed-proxy-assets"
    ] == [release[1] for release in PINNED.values()]


@pytest.mark.parametrize("corrupt", ["archive", "member"])
def test_spec_refuses_to_embed_unverified_windows_bytes(tmp_path, monkeypatch, corrupt):
    cache, assets = stage_archive_fixture(tmp_path)
    if corrupt == "archive":
        (cache / PINNED["wintun"][1]).write_bytes(b"tampered archive")
    else:
        assets[1] = replace(assets[1], sha256="0" * 64)
    with pytest.raises(SystemExit, match="Managed proxy asset verification failed"):
        evaluate_spec(tmp_path, monkeypatch, assets)


def run_windows_script(script, *args, cwd, env=None, timeout=30):
    env = dict(os.environ if env is None else env)
    # Python subprocesses can inherit PowerShell 7's binary module paths.
    env["PSMODULEPATH"] = str(
        Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/Modules"
    )
    return subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            script,
            *args,
        ],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell fetcher")
@pytest.mark.parametrize("cache_state", ["verified", "missing", "tampered"])
def test_offline_fetch_only_accepts_verified_cached_archives(tmp_path, cache_state):
    cache, _ = stage_archive_fixture(tmp_path)
    scripts = tmp_path / "packaging/windows"
    scripts.mkdir()
    source = WINDOWS / "fetch-managed-proxy-assets.ps1"
    assert source.is_file(), "the Windows build needs an offline asset fetcher"
    script = shutil.copy(source, scripts)
    target = cache / PINNED["wintun"][1]
    if cache_state == "missing":
        target.unlink()
    elif cache_state == "tampered":
        target.write_bytes(b"tampered archive")
    result = run_windows_script(script, "-Offline", cwd=tmp_path)
    if cache_state == "verified":
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert "Offline managed proxy asset" in result.stderr
        if cache_state == "missing":
            assert not target.exists()
        else:
            assert target.read_bytes() == b"tampered archive"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_requires_explicit_destructive_opt_in(tmp_path):
    script = WINDOWS / "Test-ManagedTunnel.ps1"
    assert script.is_file(), "the Windows release requires an opt-in VM gate"
    evidence = tmp_path / "evidence"
    result = run_windows_script(
        script,
        "-Checkpoint",
        "Baseline",
        "-UpstreamHost",
        "192.0.2.5",
        "-UpstreamPort",
        "1080",
        "-AgyExe",
        str(tmp_path / "agy.exe"),
        "-AgySha256",
        "0" * 64,
        "-ProxyExe",
        str(tmp_path / "AntigravityProxy.exe"),
        "-DataDirectory",
        str(tmp_path / "data"),
        "-EvidenceDirectory",
        str(evidence),
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert "requires -RunDestructiveGate" in result.stderr
    assert not evidence.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_rejects_wrong_agy_digest_before_observing_network(tmp_path):
    agy = tmp_path / "agy.exe"
    proxy = tmp_path / "AntigravityProxy.exe"
    agy.write_bytes(b"unverified")
    proxy.touch()
    evidence = tmp_path / "evidence"
    result = run_windows_script(
        WINDOWS / "Test-ManagedTunnel.ps1",
        "-RunDestructiveGate",
        "-Checkpoint",
        "Baseline",
        "-UpstreamHost",
        "192.0.2.5",
        "-UpstreamPort",
        "1080",
        "-AgyExe",
        str(agy),
        "-AgySha256",
        "0" * 64,
        "-ProxyExe",
        str(proxy),
        "-DataDirectory",
        str(tmp_path / "data"),
        "-EvidenceDirectory",
        str(evidence),
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert "failed during input validation" in result.stderr
    assert "unverified" not in result.stdout + result.stderr
    assert not evidence.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_rejects_upstream_userinfo_without_echo(tmp_path):
    marker = "fixture-password-do-not-echo"
    result = run_windows_script(
        WINDOWS / "Test-ManagedTunnel.ps1",
        "-RunDestructiveGate",
        "-Checkpoint",
        "Baseline",
        "-UpstreamHost",
        f"user:{marker}@192.0.2.5",
        "-UpstreamPort",
        "1080",
        "-AgyExe",
        str(tmp_path / "agy.exe"),
        "-AgySha256",
        "0" * 64,
        "-ProxyExe",
        str(tmp_path / "AntigravityProxy.exe"),
        "-DataDirectory",
        str(tmp_path / "data"),
        "-EvidenceDirectory",
        str(tmp_path / "evidence"),
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert marker not in result.stdout + result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="Windows frozen runtime")
def test_disabled_frozen_start_serves_admin_without_touching_tunnel(
    frozen, tmp_path, monkeypatch
):
    def forbidden(*args, **kwargs):
        pytest.fail("disabled frozen startup touched the Windows tunnel")

    for operation in ("is_admin", "prepare", "routes", "tunnel"):
        monkeypatch.setattr(windows.WindowsKernel, operation, forbidden)
    data = tmp_path / "私有 data"
    app = main.create_app(Settings(data_dir=data), output_sink=lambda _: None)
    with TestClient(app) as client:
        assert client.get("/admin").text == "packaged admin"
        assert client.get("/admin/api/auth/login").status_code == 405
        assert client.get("/admin/api/auth/session").status_code == 401
        platform = app.state.managed_proxy.platform
        assert platform.kernel.archives == Path(sys._MEIPASS) / "managed-proxy-assets"
    assert list(frozen.iterdir()) == [frozen / "AntigravityProxy.exe"]
    assert not list(data.glob("managed-proxy-*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows frozen runtime and ACL")
@pytest.mark.parametrize("tamper", [None, "archive", "private_member"])
def test_frozen_bundle_extracts_verified_private_windows_binaries(
    frozen, tmp_path, monkeypatch, tamper
):
    cache, assets = stage_archive_fixture(tmp_path)
    archives = main._packaged_assets()
    shutil.copytree(cache, archives)
    monkeypatch.setattr(AssetManifest, "load", lambda: AssetManifest(tuple(assets)))
    monkeypatch.setattr(windows.platform, "machine", lambda: "AMD64")
    data = tmp_path / "本地 data %20"
    data.mkdir()
    private = data / "managed-proxy-assets"
    kernel = windows.WindowsKernel(private, archives)
    loaded = []
    monkeypatch.setattr(windows.c, "WinDLL", lambda file, **_: loaded.append(file))
    driver = private / "wintun.dll"
    if tamper == "archive":
        (archives / PINNED["wintun"][1]).write_bytes(b"tampered")
        with pytest.raises(ProxyError, match="proxy_helper_invalid"):
            kernel.prepare()
        assert not driver.exists()
        assert not loaded
        return

    assert kernel.prepare() == "1.14.8"
    assert loaded == [str(driver)]
    for asset in assets:
        target = private / Path(asset.member).name
        info = target.lstat()
        assert stat.S_ISREG(info.st_mode)
        assert not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        with target.open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == asset.sha256
    assert list(frozen.iterdir()) == [frozen / "AntigravityProxy.exe"]
    if tamper == "private_member":
        driver.write_bytes(b"tampered")
        with pytest.raises(ProxyError, match="proxy_helper_invalid"):
            kernel.prepare()
        assert loaded == [str(driver)]


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("ANTIGRAVITY_TEST_EXE"),
    reason="requires the built Windows EXE",
)
def test_real_exe_contains_only_verified_windows_managed_assets():
    from PyInstaller.archive.readers import CArchiveReader

    exe = CArchiveReader(os.environ["ANTIGRAVITY_TEST_EXE"])
    paths = {
        name.replace("\\", "/"): name
        for name in exe.toc
        if name.replace("\\", "/").startswith("managed-proxy-assets/")
    }
    assert set(paths) == {
        f"managed-proxy-assets/{release[1]}" for release in PINNED.values()
    }
    for _, name, _, archive_hash, _ in PINNED.values():
        key = paths[f"managed-proxy-assets/{name}"]
        assert hashlib.sha256(exe.extract(key)).hexdigest() == archive_hash
