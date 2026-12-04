import pyotp
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


def test_setup_login_and_session_bound_csrf(tmp_path):
    tokens = []
    app = create_app(Settings(data_dir=tmp_path), output_sink=tokens.append)
    with TestClient(app, base_url="https://testserver") as client:

        def post(path, **payload):
            return client.post("/admin/api/" + path, json=payload)

        assert post("setup/totp", token="wrong").status_code == 401
        secret = post("setup/totp", token=tokens[0]).json()["secret"]
        creds = {"username": "admin", "password": "test password"}
        result = post(
            "setup/complete",
            token=tokens[0],
            totp_code=pyotp.TOTP(secret).now(),
            **creds,
        )
        assert result.status_code == 200
        codes = result.json()["recovery_codes"]
        assert post("setup/totp", token=tokens[0]).status_code == 401
        assert post("auth/login", username="admin", password="wrong").status_code == 401
        pending = post("auth/login", **creds).json()["pending_id"]
        assert not client.cookies
        assert post("auth/totp", pending_id=pending, code="invalid").status_code == 401

        def login(code):
            challenge = post("auth/login", **creds).json()["pending_id"]
            return post("auth/recovery", pending_id=challenge, code=code)

        # Complete the next TOTP step without sleeping at a wall-clock boundary.
        now = app.state.admin_auth.clock() + 30
        app.state.admin_auth.clock = lambda: now
        challenge = post("auth/login", **creds).json()["pending_id"]
        first = post("auth/totp", pending_id=challenge, code=pyotp.TOTP(secret).at(now))
        assert first.status_code == 200
        attributes = first.headers["set-cookie"].lower()
        assert all(
            value in attributes for value in ["secure", "httponly", "samesite=strict"]
        )
        first_cookie = dict(client.cookies)
        csrf = first.json()["csrf_token"]
        second = login(codes[1])
        assert second.json()["csrf_token"] != csrf
        logout = "/admin/api/auth/logout"
        assert client.post(logout).status_code == 403
        assert client.post(logout, headers={"X-CSRF-Token": csrf}).status_code == 403
        cookie = dict(client.cookies)
        assert (
            client.post(
                logout, headers={"X-CSRF-Token": second.json()["csrf_token"]}
            ).status_code
            == 204
        )
        assert not client.cookies
        client.cookies.update(first_cookie)
        assert client.post(logout).status_code == 401
        client.cookies.clear()
        client.cookies.update(cookie)
        assert client.post(logout).status_code == 401
