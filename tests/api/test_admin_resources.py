import pyotp
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


def test_admin_resource_crud_and_secret_boundaries(tmp_path):
    tokens = []
    catalog = frozenset()
    app = create_app(
        Settings(data_dir=tmp_path / "data"),
        output_sink=tokens.append,
        model_catalog=lambda: catalog,
    )
    root = "/admin/api"
    with TestClient(app, base_url="https://testserver") as client:
        for path in ("api-keys", "workspaces", "models", "settings"):
            assert client.get(f"{root}/{path}").status_code == 401
        token = tokens[0]
        secret = client.post(root + "/setup/totp", json={"token": token}).json()[
            "secret"
        ]
        creds = {"username": "admin", "password": "test-password"}
        code = client.post(
            root + "/setup/complete",
            json={**creds, "token": token, "totp_code": pyotp.TOTP(secret).now()},
        ).json()["recovery_codes"][0]
        pending = client.post(root + "/auth/login", json=creds).json()["pending_id"]
        csrf = client.post(
            root + "/auth/recovery", json={"pending_id": pending, "code": code}
        ).json()["csrf_token"]
        workspace = {"name": "project", "path": str(tmp_path)}
        model = {"alias": "external", "target_model": "upstream"}
        for method, path, body in (
            ("POST", "api-keys", {"name": "key"}),
            ("POST", "workspaces", workspace),
            ("POST", "models", model),
            ("PATCH", "settings", {"retention_days": 10}),
            ("PUT", "api-keys/other/workspaces/unknown", {"default": True}),
        ):
            assert (
                client.request(method, f"{root}/{path}", json=body).status_code == 403
            )
        client.headers["X-CSRF-Token"] = csrf
        created = client.post(root + "/api-keys", json={"name": "key"})
        assert created.status_code == 201
        assert created.headers["cache-control"] == "no-store"
        issued = created.json()
        key_url = root + "/api-keys/" + issued["id"]
        assert set(issued) == set(client.get(key_url).json()) | {"raw_key"}
        wk = client.post(root + "/workspaces", json=workspace).json()
        wk_url = root + "/workspaces/" + wk["id"]
        binding_url = key_url + "/workspaces/" + wk["id"]
        assert client.put(binding_url, json={"default": True}).is_success
        assert client.get(key_url + "/workspaces").json() == [
            {"workspace_id": wk["id"], "is_default": True}
        ]
        assert client.delete(binding_url).status_code == 204
        initial = client.post(root + "/models", json=model)
        assert initial.status_code == 404
        assert initial.json()["error"]["code"] == "model_unavailable"
        catalog = frozenset({"upstream"})
        alias = client.post(root + "/models", json=model).json()
        model_url = root + "/models/" + alias["id"]
        catalog = frozenset()
        stale = client.patch(model_url, json={"target_model": "upstream"})
        assert stale.status_code == 404
        assert stale.json()["error"]["code"] == "model_unavailable"
        assert client.patch(model_url, json={"enabled": False}).status_code == 200
        stale_enable = client.patch(model_url, json={"enabled": True})
        assert stale_enable.status_code == 404
        assert stale_enable.json()["error"]["code"] == "model_unavailable"
        unavailable = client.post(root + "/models", json={**model, "alias": "new"})
        assert unavailable.status_code == 404
        assert unavailable.json()["error"]["code"] == "model_unavailable"
        assert (
            client.patch(key_url, json={"name": "renamed"}).json()["name"] == "renamed"
        )
        for url in (key_url, wk_url, model_url):
            assert client.patch(url, json={"enabled": False}).json()["enabled"] is False
            assert client.get(url).json()["enabled"] is False
        assert (
            client.patch(root + "/settings", json={"retention_days": 2}).json()[
                "retention_days"
            ]
            == 2
        )
        for name in ("admin.setup.enrollment", "admin.setup.token"):
            error = client.patch(root + "/settings", json={name: "hidden-value"})
            assert error.status_code == 422
            assert name not in error.text
            assert "hidden-value" not in error.text
        error = client.post(root + "/api-keys", json={"name": {"secret": code}})
        assert error.status_code == 422
        assert code not in error.text
        for url in (key_url, root + "/api-keys", root + "/settings", wk_url, model_url):
            body = client.get(url).text
            for private in (issued["raw_key"], "key_hash", "admin.setup", token, csrf):
                assert private not in body
        for url in (key_url, wk_url, model_url):
            assert client.patch(url, json={"enabled": None}).status_code == 422
            assert client.delete(url).status_code == 204
            assert client.get(url).status_code == 404
