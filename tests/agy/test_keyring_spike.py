import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2] / "deploy/keyring-spike"


def test_spike_build_context_and_manifest():
    image = (ROOT / "Dockerfile").read_text()
    copies = [line for line in image.splitlines() if line.startswith(("ADD ", "COPY "))]
    assert len(copies) == 1 and "entrypoint.sh" in copies[0]
    assert all(pkg in image for pkg in ("dbus", "gnome-keyring", "libglib2.0-bin"))
    assert "USER agy" in image
    compose = (ROOT / "compose.yaml").read_text()
    assert "secrets: [keyring_unlock]" in compose
    assert "secrets:" in compose and "file:" in compose and ":ro" in compose
    assert "keyring-home:/srv/agy/cli-home" in compose and "tmpfs:" in compose
    assert (ROOT / ".dockerignore").read_text().splitlines() == [
        "*",
        "!Dockerfile",
        "!entrypoint.sh",
    ]


def shell_script(tmp_path, script):
    sh = shutil.which("sh")
    if os.name == "nt" and (git := shutil.which("git")):
        candidate = Path(git).resolve().parents[1] / "bin/sh.exe"
        if candidate.exists():
            sh = str(candidate)
    if not sh:
        pytest.skip("POSIX shell unavailable")
    return subprocess.run(
        [sh, "-c", script, "test", (ROOT / "entrypoint.sh").as_posix()],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=8,
    )


def test_missing_secret_fails_before_launch(tmp_path):
    result = shell_script(
        tmp_path,
        """
        if [ -e /run/secrets/keyring_unlock ]; then exit 77; fi
        exec sh "$1" sh -c 'touch launched'
    """,
    )
    if result.returncode == 77:
        pytest.skip("host has a mounted unlock secret")
    assert result.returncode == 1 and "missing or unreadable" in result.stderr
    assert not (tmp_path / "launched").exists()


@pytest.mark.parametrize(
    ("reply", "expected"), [("(<false>,)", 0), ("(<true>,)", 1), ("malformed", 1)]
)
def test_health_check_exposes_only_unlocked_state(tmp_path, reply, expected):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gdbus = bin_dir / "gdbus"
    gdbus.write_bytes(f"#!/bin/sh\nprintf '%s\\n' '{reply}'\n".encode())
    gdbus.chmod(0o700)
    result = shell_script(
        tmp_path, 'PATH="./bin:$PATH"; export PATH; exec sh "$1" --check'
    )
    assert (result.returncode, result.stdout, result.stderr) == (expected, "", "")
