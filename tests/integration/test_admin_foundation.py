import sqlite3
from contextlib import closing
from pathlib import Path
from secrets import token_urlsafe

import pyotp
import pytest
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


def test_admin_foundation_survives_restart(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    workspace_path = tmp_path / "workspace"
    workspace_path.mkdir()
    root = "/admin/api"
    tokens: list[str] = []
    target = "integration-model"

    def start() -> TestClient:
        app = create_app(
            Settings(data_dir=data_dir),
            output_sink=tokens.append,
            model_catalog=lambda: (target,),
        )
        return TestClient(app, base_url="https://testserver")

    workspace = {"name": "project", "path": str(workspace_path.resolve())}
    model = {"alias": "editor", "target_model": target, "default_effort": "high"}
    settings = {
        "global_concurrency": 5,
        "queue_timeout_seconds": 180,
        "probe_interval_seconds": 120,
        "retention_days": 19,
        "trusted_proxies": ["192.0.2.0/24"],
        "log_level": "INFO",
    }

    with start() as client:
        if len(tokens) != 1:
            pytest.fail("Fresh startup must issue one bootstrap token", pytrace=False)
        enrollment = client.post(f"{root}/setup/totp", json={"token": tokens[0]})
        enrollment.raise_for_status()
        try:
            otp = pyotp.parse_uri(enrollment.json()["provisioning_uri"])
        except ValueError:
            pytest.fail("Invalid authenticator provisioning URI", pytrace=False)
        if not isinstance(otp, pyotp.TOTP):
            pytest.fail("Expected TOTP enrollment", pytrace=False)
        credentials = {"username": "admin", "password": token_urlsafe()}
        complete = client.post(
            f"{root}/setup/complete",
            json={**credentials, "token": tokens.pop(), "totp_code": otp.now()},
        )
        complete.raise_for_status()
        login = client.post(f"{root}/auth/login", json=credentials)
        login.raise_for_status()
        # Use the issued recovery factor so login needn't wait for a new TOTP step.
        login_factor = client.post(
            f"{root}/auth/recovery",
            json={
                "pending_id": login.json()["pending_id"],
                "code": complete.json()["recovery_codes"][0],
            },
        )
        login_factor.raise_for_status()
        csrf = login_factor.json()["csrf_token"]
        cookies = client.cookies.jar
        denied = client.post(f"{root}/workspaces", json=workspace)
        assert denied.status_code == 403
        client.headers["X-CSRF-Token"] = csrf

        created = client.post(f"{root}/workspaces", json=workspace)
        assert created.status_code == 201
        workspace_id = created.json()["id"]
        issued = client.post(f"{root}/api-keys", json={"name": "build"})
        assert issued.status_code == 201
        assert issued.headers["cache-control"] == "no-store"
        key = issued.json()
        raw_key = key.pop("raw_key")
        if not raw_key or not key["prefix"] or raw_key == key["prefix"]:
            pytest.fail("Expected a one-time API key and public prefix", pytrace=False)
        key_url = f"{root}/api-keys/{key['id']}"
        binding_url = f"{key_url}/workspaces"
        bound = client.put(f"{binding_url}/{workspace_id}", json={"default": True})
        assert bound.status_code == 204
        created = client.post(f"{root}/models", json=model)
        assert created.status_code == 201
        model_id = created.json()["id"]
        client.patch(f"{root}/settings", json=settings).raise_for_status()

    database = data_dir / "antigravity_proxy.sqlite3"
    assert database.is_file()
    # Enrollment consumes the private setup state. Seed a private row in the
    # migrated database so the public settings read exercises actual filtering.
    with closing(sqlite3.connect(database)) as db:
        db.execute(
            "INSERT INTO system_settings (key, value) VALUES (?, ?)",
            ("integration.private", '"private fixture"'),
        )
        db.commit()
    with start() as client:
        if tokens:
            pytest.fail("Restart unexpectedly reissued bootstrap", pytrace=False)
        assert client.get(key_url).status_code == 401
        client.cookies.update(cookies)

        # Compare only with public response shapes. Never echo a leaking payload.
        expected_key = {
            "id": key["id"],
            "name": "build",
            "prefix": key["prefix"],
            "enabled": True,
            "created_at": key["created_at"],
            "expires_at": None,
            "last_used_at": None,
        }
        if key != expected_key:
            pytest.fail("Unexpected fields in key issuance response", pytrace=False)
        for url, expected in (
            (key_url, expected_key),
            (f"{root}/api-keys", [expected_key]),
            (binding_url, [{"workspace_id": workspace_id, "is_default": True}]),
            (
                f"{root}/workspaces/{workspace_id}",
                {**workspace, "id": workspace_id, "enabled": True},
            ),
            (
                f"{root}/models/{model_id}",
                {**model, "id": model_id, "enabled": True, "status": "available"},
            ),
            (f"{root}/settings", settings),
        ):
            response = client.get(url)
            assert response.status_code == 200
            if raw_key in response.text or response.json() != expected:
                pytest.fail(f"Unexpected public response for {url}", pytrace=False)
        logout = client.post(f"{root}/auth/logout", headers={"X-CSRF-Token": csrf})
        assert logout.status_code == 204
        assert client.get(key_url).status_code == 401
