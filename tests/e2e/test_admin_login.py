import pyotp
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.services.admin_auth import SESSION_SECONDS, SETUP_SECONDS
from antigravity_proxy.settings import Settings


def test_admin_setup_reload_logout_recovery_and_expiry(tmp_path):
    tokens = []
    app = create_app(Settings(data_dir=tmp_path), output_sink=tokens.append)
    session_url = "/admin/api/auth/session"
    logout_url = "/admin/api/auth/logout"
    credentials = {"username": "operator", "password": "browser-fixture-password"}
    with TestClient(app, base_url="https://testserver") as browser:

        def post(route, **fields):
            return browser.post("/admin/api/" + route, json=fields)

        def challenge():
            return post("auth/login", **credentials).json()["pending_id"]

        now = app.state.admin_auth.clock()
        app.state.admin_auth.clock = lambda: now
        assert browser.get(session_url).status_code == 401
        assert post("setup/totp", token="invalid").status_code == 401
        enrollment = post("setup/totp", token=tokens[0]).json()
        otp = pyotp.parse_uri(enrollment["provisioning_uri"])
        assert otp.secret == enrollment["secret"]
        result = post(
            "setup/complete", token=tokens[0], totp_code=otp.at(now), **credentials
        )
        recovery = result.json()["recovery_codes"][0]
        assert post("setup/totp", token=tokens[0]).status_code == 401
        assert browser.get(session_url).status_code == 401
        now += 30
        login = post("auth/totp", pending_id=challenge(), code=otp.at(now))
        assert login.status_code == 200
        assert all(
            flag in login.headers["set-cookie"].lower()
            for flag in ("secure", "httponly", "samesite=strict")
        )
        reload = browser.get(session_url)
        assert reload.json() == {"csrf_token": login.json()["csrf_token"]}
        assert reload.headers["cache-control"] == "no-store"
        assert browser.post(logout_url).status_code == 403
        headers = {"X-CSRF-Token": reload.json()["csrf_token"]}
        assert browser.post(logout_url, headers=headers).status_code == 204
        assert browser.get(session_url).status_code == 401
        assert (
            post("auth/recovery", pending_id=challenge(), code=recovery).status_code
            == 200
        )
        now += SESSION_SECONDS
        assert browser.get(session_url).status_code == 401
        assert browser.post(logout_url, headers=headers).status_code == 401
        assert (
            post("auth/recovery", pending_id=challenge(), code=recovery).status_code
            == 401
        )


def test_expired_setup_token_cannot_enroll(tmp_path):
    tokens = []
    app = create_app(Settings(data_dir=tmp_path), output_sink=tokens.append)
    with TestClient(app, base_url="https://testserver") as browser:
        expired = app.state.admin_auth.clock() + SETUP_SECONDS
        app.state.admin_auth.clock = lambda: expired
        result = browser.post("/admin/api/setup/totp", json={"token": tokens[0]})
        assert result.status_code == 401
        assert result.json()["error"]["code"] == "authentication_failed"
