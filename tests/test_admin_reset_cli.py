import re
import subprocess
import sys
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


def reset(directory):
    executable = Path(sys.executable).parent / (
        "antigravity-proxy.exe" if sys.platform == "win32" else "antigravity-proxy"
    )
    return subprocess.run(
        [str(executable), "admin-reset", "--data-dir", str(directory)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_reset_requires_existing_local_database(tmp_path):
    result = reset(tmp_path / "missing")
    assert result.returncode != 0
    assert result.stdout == ""
    assert not (tmp_path / "missing").exists()


def test_local_reset_revokes_live_sessions_and_pending_challenges(tmp_path):
    tokens = []
    app = create_app(Settings(data_dir=tmp_path), output_sink=tokens.append)
    with TestClient(app, base_url="https://testserver") as client:

        def post(path, **payload):
            return client.post("/admin/api/" + path, json=payload)

        creds = {"username": "admin", "password": "local passphrase"}

        def setup(token):
            secret = post("setup/totp", token=token).json()["secret"]
            return post(
                "setup/complete",
                token=token,
                totp_code=pyotp.TOTP(secret).now(),
                **creds,
            ).json()["recovery_codes"]

        old_codes = setup(tokens[0])
        pending = post("auth/login", **creds).json()["pending_id"]
        session = post("auth/recovery", pending_id=pending, code=old_codes[0])
        pending = post("auth/login", **creds).json()["pending_id"]
        result = reset(tmp_path)
        assert result.returncode == 0
        assert result.stderr == ""
        token = result.stdout.strip()
        assert re.fullmatch(r"[A-Za-z0-9_-]{32,}", token)
        assert post("auth/login", **creds).status_code == 401
        assert (
            client.post(
                "/admin/api/auth/logout",
                headers={"X-CSRF-Token": session.json()["csrf_token"]},
            ).status_code
            == 401
        )
        setup(token)
        assert post("setup/totp", token=token).status_code == 401
        assert (
            post("auth/recovery", pending_id=pending, code=old_codes[1]).status_code
            == 401
        )
        assert all("reset" not in path for path in app.openapi()["paths"])
