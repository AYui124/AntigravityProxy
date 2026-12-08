"""Exercise the Windows archive contract without contacting release servers."""

import ctypes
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


def run_windows_script(
    script, *args, cwd, env=None, timeout=30, shell="powershell.exe"
):
    env = dict(os.environ if env is None else env)
    if shell == "powershell.exe":
        # Python subprocesses can inherit PowerShell 7's binary module paths.
        env["PSMODULEPATH"] = str(
            Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/Modules"
        )
    return subprocess.run(
        [
            shell,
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
        encoding="utf-8" if shell == "pwsh.exe" else None,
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


def run_gate_observation(tmp_path, commands, *, shell="powershell.exe"):
    if not shutil.which(shell):
        pytest.skip(f"{shell} is not installed")
    # Load the gate's actual functions without running a destructive checkpoint.
    harness = tmp_path / "observe.ps1"
    harness.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        "$ast = [System.Management.Automation.Language.Parser]::ParseFile("
        "$env:GATE_SCRIPT, [ref]$null, [ref]$null)\n"
        "foreach ($fn in $ast.FindAll({param($node) "
        "$node -is [System.Management.Automation.Language.FunctionDefinitionAst]"
        "}, $false)) { . ([scriptblock]::Create($fn.Extent.Text)) }\n" + commands,
        encoding="utf-8",
    )
    return run_windows_script(
        harness,
        cwd=tmp_path,
        env=os.environ | {"GATE_SCRIPT": str(WINDOWS / "Test-ManagedTunnel.ps1")},
        shell=shell,
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
@pytest.mark.parametrize("owner", ["expected", "wrong_exe", "wrong_data", "ipv6"])
def test_vm_gate_proves_listener_owner_and_explicit_data_path(tmp_path, owner):
    result = run_gate_observation(
        tmp_path,
        f"$testOwner = '{owner}'\n"
        + r"""
$exe = 'C:\Program Files\AntigravityProxy.exe'
$data = 'C:\Trial Data'
function Get-NetTCPConnection {
    param($State)
    $address = if ($testOwner -eq 'ipv6') { '::1' } else { '127.0.0.1' }
    [pscustomobject]@{ LocalAddress = $address; LocalPort = 8123; OwningProcess = 123 }
}
function Get-CimInstance {
    param($ClassName, $Filter)
    if ($ClassName -ne 'Win32_Process' -or $Filter -ne 'ProcessId = 123') {
        throw 'Unexpected CIM process query.'
    }
    $location = if ($testOwner -eq 'wrong_exe') { 'C:\Other\AntigravityProxy.exe' }
                else { $exe }
    $db = if ($testOwner -eq 'wrong_data') { 'C:\Another Data' } else { $data }
    [pscustomobject]@{
        ProcessId = 123; CreationDate = [datetime]'2026-12-08T01:02:03Z'
        ExecutablePath = $location
        CommandLine = ('"{0}" serve --data-dir "{1}" --port 8123' -f $location, $db)
    }
}
Get-VerifiedProxyProcess 8123 $exe $data | ConvertTo-Json -Compress
""",
    )
    if owner == "expected":
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {
            "pid": 123,
            "started": "2026-12-08T01:02:03.0000000Z",
        }
    else:
        assert result.returncode != 0
        assert "verified release listener" in result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
@pytest.mark.parametrize("changed", ["upstream_host", "upstream_port", "data_path"])
def test_vm_gate_rejects_changes_to_bound_trial_settings(tmp_path, changed):
    result = run_gate_observation(
        tmp_path,
        f"$changed = '{changed}'\n"
        + r"""
$binding = @{
    upstream_host = '192.0.2.5'; upstream_port = 1080; proxy_port = 8123
    data_path = 'C:\Trial Data'; proxy_path = 'C:\Trial\AntigravityProxy.exe'
    agy_path = 'C:\Trial\agy.exe'; proxy_sha256 = 'abc'; agy_sha256 = 'def'
}
$saved = $binding | ConvertTo-Json | ConvertFrom-Json
Assert-TrialBinding $saved $binding
$binding[$changed] = 'changed'
Assert-TrialBinding $saved $binding
""",
    )
    assert result.returncode != 0
    assert "Trial binding changed" in result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
@pytest.mark.parametrize("restart", ["same_process", "pid_reused"])
def test_vm_gate_distinguishes_restart_from_pid_reuse(tmp_path, restart):
    result = run_gate_observation(
        tmp_path,
        f"$restart = '{restart}'\n"
        + """
$previous = @{ pid = 123; started = '2026-12-08T01:02:03.0000000Z' }
$current = if ($restart -eq 'same_process') { $previous }
           else { @{ pid = 123; started = '2026-12-08T01:03:04.0000000Z' } }
Assert-ProcessTransition 'ProxyRestart' $previous $current
'restart observed'
""",
    )
    if restart == "pid_reused":
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "restart observed"
    else:
        assert result.returncode != 0
        assert "Proxy restart was not observed" in result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
@pytest.mark.parametrize("shell", ["powershell.exe", "pwsh.exe"])
@pytest.mark.parametrize("transition", ["same_process", "restart", "reused_pid"])
def test_vm_gate_compares_json_process_timestamps_by_utc(tmp_path, shell, transition):
    result = run_gate_observation(
        tmp_path,
        f"$transition = '{transition}'\n"
        + """
$previous = ConvertFrom-Json '{"pid":123,"started":"2026-12-08T01:02:03.1234567Z"}'
$current = @{ pid = 123; started = '2026-12-07T20:02:03.1234567-05:00' }
switch ($transition) {
    'same_process' { Assert-ProcessTransition 'Disabled' $previous $current }
    'restart' {
        $current.pid = 124
        $current.started = [datetime]'2026-12-08T01:02:04.1234567Z'
        Assert-ProcessTransition 'ProxyRestart' $previous $current
    }
    'reused_pid' {
        $current.started = [datetimeoffset]'2026-12-08T01:02:03.1234568Z'
        Assert-ProcessTransition 'WindowsRestart' $previous $current
    }
}
'process identity checked'
""",
        shell=shell,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "process identity checked"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
@pytest.mark.parametrize("shell", ["powershell.exe", "pwsh.exe"])
def test_vm_gate_compares_json_boot_timestamps_by_utc(tmp_path, shell):
    result = run_gate_observation(
        tmp_path,
        """
$saved = (ConvertFrom-Json '{"boot":"2026-12-08T01:02:03.1250000Z"}').boot
$same = '2026-12-08T06:32:03.125+05:30'
$reboot = [datetimeoffset]'2026-12-08T01:02:03.1250001Z'
Assert-BootTransition 'Disabled' $saved $same
Assert-BootTransition 'ProxyRestart' $saved $same
Assert-BootTransition 'WindowsRestart' $saved $reboot
try { Assert-BootTransition 'WindowsRestart' $saved $same }
catch {
    if ($_ -match 'Windows boot identity') { 'unchanged boot rejected' } else { throw }
}
try { Assert-BootTransition 'Disabled' $saved $reboot }
catch {
    if ($_ -match 'Windows boot identity') { 'unexpected reboot rejected' }
    else { throw }
}
""",
        shell=shell,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "unchanged boot rejected",
        "unexpected reboot rejected",
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_rejects_non_google_https_probe_even_when_all_flags_pass(tmp_path):
    result = run_gate_observation(
        tmp_path,
        """
$view = @{
    config = @{ probe_url = 'https://www.google.com/generate_204' }
    snapshot = @{ checks = @{
        helper = $true; route = $true; dns = $true; https = $true
    } }
}
Assert-GoogleProbe $view
$view.config.probe_url = 'https://example.com/generate_204'
Assert-GoogleProbe $view
""",
    )
    assert result.returncode != 0
    assert "Expected the release Google probe URL" in result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_normalizes_routes_and_rejects_changed_metric_or_wintun(tmp_path):
    result = run_gate_observation(
        tmp_path,
        """
$observedIndex = 10
$observedMetric = 20
$driverState = 'Stopped'
function Get-NetRoute {
    param($PolicyStore)
    [pscustomobject]@{ InterfaceIndex = $observedIndex; DestinationPrefix = '0.0.0.0/0'
        NextHop = '192.0.2.1'; RouteMetric = 5 }
}
function Get-NetAdapter {
    param([switch]$IncludeHidden)
    [pscustomobject]@{ ifIndex = $observedIndex; Name = 'Ethernet'; Status = 'Up'
        InterfaceGuid = '{00000000-0000-0000-0000-000000000010}' }
}
function Get-NetIPInterface {
    param($PolicyStore)
    [pscustomobject]@{ InterfaceIndex = $observedIndex; AddressFamily = 'IPv4'
        InterfaceMetric = $observedMetric; AutomaticMetric = 'Disabled' }
}
function Get-CimInstance {
    param($ClassName, $Filter)
    if ($ClassName -eq 'Win32_SystemDriver') {
        [pscustomobject]@{
            Name = 'wintun'; PathName = 'wintun.sys'; State = $driverState
            Started = ($driverState -eq 'Running'); StartMode = 'Manual'
        }
    }
}
$baseline = Get-NetworkObservation
$observedIndex = 60
$reindexed = Get-NetworkObservation
if ($baseline.route_fingerprint -ne $reindexed.route_fingerprint) {
    throw 'Interface reassignment changed the normalized route fingerprint.'
}
Assert-BaselineNetwork $reindexed $baseline -RequireUnchangedDrivers
$driverState = 'Running'
$runningDriver = Get-NetworkObservation
try { Assert-BaselineNetwork $runningDriver $baseline -RequireUnchangedDrivers }
catch {
    if ($_ -match 'Wintun inventory changed') { 'driver change rejected' }
    else { throw }
}
$observedMetric = 21
$mismatchedRoutes = Get-NetworkObservation
try { Assert-BaselineNetwork $mismatchedRoutes $baseline }
catch {
    if ($_ -match 'Physical routes or metrics changed') { 'route change rejected' }
    else { throw }
}
""",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "driver change rejected",
        "route change rejected",
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell VM gate")
def test_vm_gate_records_private_trial_state_and_rejects_upstream_change(tmp_path):
    if ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("the trial baseline requires an unelevated Windows user")
    data = tmp_path / "private data"
    data.mkdir()
    agy = tmp_path / "agy.exe"
    agy.write_bytes(b"verified fixture")
    (tmp_path / "AntigravityProxy.exe").touch()
    evidence = tmp_path / "evidence"
    harness = tmp_path / "checkpoint.ps1"
    harness.write_text(
        """
param($Checkpoint, $MixedHost)
function Read-Host { 'PASS' }
function Get-NetRoute {}
function Get-NetAdapter {}
function Get-NetIPInterface {}
function Get-NetTCPConnection {}
function Get-CimInstance {
    param($ClassName)
    if ($ClassName -eq 'Win32_OperatingSystem') {
        [pscustomobject]@{
            Version = '10.0.26100'; LastBootUpTime = [datetime]'2026-12-08'
        }
    }
}
$arguments = @{
    RunDestructiveGate = $true; Checkpoint = $Checkpoint
    UpstreamHost = $MixedHost; UpstreamPort = 1080
    AgyExe = (Join-Path $PSScriptRoot 'agy.exe'); AgySha256 = $env:GATE_FIXTURE_DIGEST
    ProxyExe = (Join-Path $PSScriptRoot 'AntigravityProxy.exe')
    DataDirectory = (Join-Path $PSScriptRoot 'private data')
    EvidenceDirectory = (Join-Path $PSScriptRoot 'evidence')
}
& $env:GATE_SCRIPT @arguments
""",
        encoding="utf-8",
    )
    env = os.environ | {
        "GATE_SCRIPT": str(WINDOWS / "Test-ManagedTunnel.ps1"),
        "GATE_FIXTURE_DIGEST": hashlib.sha256(agy.read_bytes()).hexdigest(),
    }
    upstream = "192.0.2.5"
    baseline = run_windows_script(harness, "Baseline", upstream, cwd=tmp_path, env=env)
    assert baseline.returncode == 0, baseline.stderr
    assert baseline.stdout.strip() == "Baseline PASS"
    published = (evidence / "Baseline.json").read_text(encoding="utf-8")
    assert upstream not in published
    assert "private data" not in published
    checkpoint_id = json.loads(published)["checkpoint_id"]
    sealed = (data / "vm-gate-state" / f"{checkpoint_id}.dpapi").read_bytes()
    assert upstream.encode() not in sealed
    assert list(evidence.iterdir()) == [evidence / "Baseline.json"]
    switched = run_windows_script(
        harness, "Disabled", "192.0.2.6", cwd=tmp_path, env=env
    )
    assert switched.returncode != 0
    assert "failed during trial binding" in switched.stderr
    assert not (evidence / "Disabled.json").exists()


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
