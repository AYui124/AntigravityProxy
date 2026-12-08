"""Opt-in smoke test against the actual one-file Windows distribution."""

import csv
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from pathlib import Path

import httpx
import psutil
import pytest

EXE = os.environ.get("ANTIGRAVITY_TEST_EXE")
pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or not EXE, reason="requires a built Windows EXE"
)


@contextmanager
def read_only_install(directory):
    who = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
    sid = "*" + next(csv.reader(who.splitlines()))[1]
    acl = ["icacls", str(directory)]
    # Generic Write also includes Synchronize, which CreateProcess needs.
    subprocess.run([*acl, "/deny", f"{sid}:(OI)(CI)(WD,AD,WEA,WA)"], check=True)
    try:
        with pytest.raises(PermissionError):
            (directory / "write-probe").touch()
        yield
    finally:
        subprocess.run([*acl, "/remove:d", sid], check=True)


def test_executable_initializes_serves_and_discovers_external_agy(tmp_path):
    assert EXE
    install = tmp_path / "安装 Program Files"
    install.mkdir()
    exe = install / "AntigravityProxy.exe"
    shutil.copyfile(Path(EXE).resolve(strict=True), exe)
    data = tmp_path / "用户 data %20"
    data.mkdir()
    runtime_temp = data / "runtime-temp"
    runtime_temp.mkdir()
    fake = data / "agy.exe"
    source = tmp_path / "fixture.cs"
    source.write_text(
        "using System; class Fake { static int Main(string[] args) {"
        'switch (String.Join(" ", args)) {'
        'case "--version": Console.WriteLine("agy 1.2.3"); return 0;'
        'case "acp --help": Console.WriteLine("Usage: agy acp"); return 0;'
        "default: return 1; } } }"
    )
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319"
    subprocess.run(
        [compiler / "csc.exe", "/nologo", f"/out:{fake}", source], check=True
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ | {
        "ANTIGRAVITY_PROXY_AGY_EXECUTABLE": str(fake),
        "ANTIGRAVITY_PROXY_DATA_DIR": str(data),
        "LOCALAPPDATA": str(data),
        "PATH": str(Path(os.environ["SystemRoot"]) / "System32"),
        "TEMP": str(runtime_temp),
        "TMP": str(runtime_temp),
    }
    base = f"http://127.0.0.1:{port}"
    with (
        read_only_install(install),
        httpx.Client(base_url=base, trust_env=False) as client,
    ):
        process = subprocess.Popen(
            [exe, "serve", "--port", str(port)],
            cwd=install,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    pytest.fail(process.communicate()[1].decode(errors="replace"))
                try:
                    if client.get("/health/live").json() == {"status": "ok"}:
                        break
                except httpx.ConnectError:
                    pass
                time.sleep(0.25)
            else:
                pytest.fail("The packaged server did not become ready")
            page = client.get("/admin/settings")
            assert page.status_code == 200
            assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', page.text)
            assert assets and all(client.get(asset).is_success for asset in assets)
            assert client.get("/admin/api/unknown").status_code == 404
            assert client.get("/admin/api/auth/login").status_code == 405
            assert client.get("/admin/api/auth/session/").status_code == 307
            with closing(sqlite3.connect(data / "antigravity_proxy.sqlite3")) as db:
                assert db.execute(
                    "SELECT count(*) FROM auth_audit_events WHERE action='setup_issued'"
                ).fetchone() == (1,)
                assert db.execute(
                    "SELECT version_num FROM alembic_version"
                ).fetchone() == ("0007_proxy_installation",)
                row = db.execute(
                    "SELECT executable_path,version,status FROM cli_installations"
                ).fetchone()
                assert row == (str(fake), "1.2.3", "ready")
            assert (data / "cli-home/tmp").is_dir()
            assert not list(data.glob("managed-proxy-*"))
            assert list(install.iterdir()) == [exe]
            # A worker launched with the frozen server's environment reuses its
            # extracted runtime. Check this exact bundle path with a second CLI.
            (server,) = psutil.Process(process.pid).children()
            (bundle,) = runtime_temp.glob("_MEI*")
            rejected = subprocess.run(
                [exe, "admin-reset", "--data-dir", bundle / "accidental state"],
                cwd=install,
                env=server.environ(),
                capture_output=True,
                timeout=30,
            )
            assert rejected.returncode == 2
            assert b"outside" in rejected.stderr
            assert not (bundle / "accidental state").exists()
        finally:
            if process.poll() is None:
                # Stop the embedded server, leaving the bootloader to clean its files.
                children = psutil.Process(process.pid).children()
                for child in children:
                    child.terminate()
                if not children:
                    process.terminate()
                process.wait(timeout=30)
            if process.stderr:
                process.stderr.close()
        assert list(runtime_temp.iterdir()) == []
        reset = subprocess.run(
            [exe, "admin-reset", "--data-dir", data],
            cwd=install,
            env=env,
            capture_output=True,
            timeout=30,
        )
        assert reset.returncode == 0
        assert re.fullmatch(rb"[A-Za-z0-9_-]{32,}", reset.stdout.strip())
