import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pyotp
import pytest
from fastapi.testclient import TestClient
from managed_proxy.fakes import Keyring, Network, Platform
from managed_proxy.test_credentials import MemoryBackend

from antigravity_proxy.db.session import run_migrations
from antigravity_proxy.main import create_app
from antigravity_proxy.managed_proxy.credentials import CredentialStore
from antigravity_proxy.managed_proxy.probes import TunnelProbes
from antigravity_proxy.managed_proxy.types import (
    PASSWORD_REF,
    ManagedProxyConfig,
    ProxyError,
)
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings

ROOT = "/admin/api/managed-proxy"
MUTATIONS = (
    ("PATCH", "/config", {"upstream_port": 1080}),
    ("PUT", "/password", {"password": "private"}),
    ("DELETE", "/password", {}),
    ("POST", "/test", {}),
    ("POST", "/enable", {"confirm_global_route": True}),
    ("POST", "/disable", {}),
    ("POST", "/retry", {}),
    ("POST", "/recover-copied-routes", {"confirm_copied_database": True}),
)


def sign_in(client, token):
    root = "/admin/api"
    secret = client.post(root + "/setup/totp", json={"token": token}).json()["secret"]
    credentials = {"username": "admin", "password": "test-password"}
    code = client.post(
        root + "/setup/complete",
        json={**credentials, "token": token, "totp_code": pyotp.TOTP(secret).now()},
    ).json()["recovery_codes"][0]
    pending = client.post(root + "/auth/login", json=credentials).json()["pending_id"]
    return client.post(
        root + "/auth/recovery", json={"pending_id": pending, "code": code}
    ).json()["csrf_token"]


def proxy_app(tmp_path, platform, network, keyring, tokens):
    return create_app(
        Settings(data_dir=tmp_path),
        output_sink=tokens.append,
        platform_factory=lambda paths, registry, assets: platform,
        store_factory=lambda: CredentialStore(keyring),
        probe_factory=lambda: TunnelProbes(
            resolve=network.resolve, request=network.request
        ),
    )


def test_routes_require_admin_factor_session_csrf_and_strict_bodies(tmp_path):
    app = create_app(Settings(data_dir=tmp_path), output_sink=(tokens := []).append)
    assert ROOT in app.openapi()["paths"]
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get(ROOT).status_code == 401
        for method, path, body in MUTATIONS:
            assert client.request(method, ROOT + path, json=body).status_code == 401
        csrf = sign_in(client, tokens[0])
        assert client.get(ROOT).json()["snapshot"]["phase"] == "disabled"
        for method, path, body in MUTATIONS:
            assert client.request(method, ROOT + path, json=body).status_code == 403
        client.headers["X-CSRF-Token"] = csrf
        for method, path, body in MUTATIONS:
            response = client.request(
                method, ROOT + path, json=body | {"unknown": "private-canary"}
            )
            assert response.status_code == 422
            assert "private-canary" not in response.text
        for patch in (
            {"enabled": True},
            {"upstream_port": "1080"},
            {"password_secret_ref": None},
        ):
            assert client.patch(ROOT + "/config", json=patch).status_code == 422


def test_upstream_only_and_windows_mutations(tmp_path):
    platform = Platform()
    platform.name = "win32"
    network, keyring, tokens = Network(platform), Keyring(), []
    app = proxy_app(tmp_path, platform, network, keyring, tokens)
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        for path in ("/disable", "/retry"):
            assert client.post(ROOT + path).status_code == 409
        saved = client.patch(
            ROOT + "/config",
            json={"upstream_host": "mixed.example", "upstream_port": 1080},
        )
        assert saved.json()["config"]["enabled"] is False
        for password in ("first-private", "second-private"):
            response = client.put(ROOT + "/password", json={"password": password})
            assert response.json()["config"]["password_configured"] is True
            assert password not in response.text
            assert keyring.value == password
        tested = client.post(ROOT + "/test", json={"upstream_host": "unsaved.example"})
        assert tested.json()["test"]["upstream"] is True
        assert client.get(ROOT).json()["config"]["upstream_host"] == "mixed.example"
        assert platform.events[0] == ("bootstrap", "unsaved.example")
        assert not platform.processes and not platform.preflight_started.is_set()
        assert "restored" not in platform.events
        rejected = client.post(ROOT + "/enable")
        assert rejected.status_code == 422
        assert rejected.json()["error"]["code"] == "proxy_configuration_error"
        assert not platform.preflight_started.is_set()
        platform.preflight_release.clear()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                client.post, ROOT + "/enable", json={"confirm_global_route": True}
            )
            try:
                client.portal.call(platform.preflight_started.wait)
                assert client.post(ROOT + "/disable").status_code == 409
            finally:
                client.portal.call(platform.preflight_release.set)
            enabled = future.result(timeout=10)
        assert enabled.json()["snapshot"]["phase"] == "ready"
        assert (
            client.post(
                ROOT + "/enable", json={"confirm_global_route": True}
            ).status_code
            == 409
        )
        platform.faults["route"] = "proxy_route_failed"
        changed = client.patch(ROOT + "/config", json={"upstream_port": 1081})
        assert (
            changed.status_code == 503
            and changed.json()["error"]["code"] == "proxy_route_failed"
        )
        status = client.get(ROOT).json()
        assert status["config"]["enabled"] and status["config"]["upstream_port"] == 1081
        assert status["snapshot"]["phase"] == "suspended"
        platform.faults.clear()
        assert client.post(ROOT + "/retry").json()["snapshot"]["phase"] == "ready"
        assert client.post(ROOT + "/disable").json()["snapshot"]["phase"] == "disabled"
        assert not client.delete(ROOT + "/password").json()["config"][
            "password_configured"
        ]
        assert keyring.value is None


@pytest.mark.parametrize("native_id", [17, 2**64 - 1, 2**64, "private/path"])
def test_status_returns_only_bounded_numeric_tunnel_identity(tmp_path, native_id):
    from managed_proxy.fakes import Helper

    platform, tokens = Platform(), []

    class IdentifiedHelper(Helper):
        interface = native_id

    async def start(path, upstream_ips, claim, *, upstream_port, route_mutation):
        claim(IdentifiedHelper(platform.events))

    platform.start = start
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), tokens)
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        assert client.get(ROOT).json()["snapshot"]["interface_id"] is None
        client.patch(
            ROOT + "/config",
            json={"upstream_host": "mixed.example", "upstream_port": 1080},
        )
        result = client.post(ROOT + "/enable").json()["snapshot"]
        assert result["phase"] == "ready"
        expected = (
            str(native_id) if isinstance(native_id, int) and native_id < 2**64 else None
        )
        assert result["interface_id"] == expected
        assert client.post(ROOT + "/disable").json()["snapshot"]["interface_id"] is None


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/config", {"upstream_port": 1081}),
        ("PUT", "/password", {"password": "one-use"}),
        ("DELETE", "/password", {}),
    ],
)
def test_disabled_edits_preserve_existing_and_fresh_direct_work(
    tmp_path, method, path, body
):
    import asyncio

    platform, tokens = Platform(), []
    app = proxy_app(tmp_path, platform, Network(platform), Keyring(), tokens)
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        if method == "DELETE":
            assert client.put(
                ROOT + "/password", json={"password": "one-use"}
            ).is_success
        provider = app.state.agy_manager.locator.provider
        entered, finished = asyncio.Event(), asyncio.Event()

        async def child(lease):
            entered.set()
            await finished.wait()
            lease.check()
            with pytest.raises(ProxyError, match="^proxy_lost$"):
                async with lease.hold_authority():
                    pytest.fail("retained direct snapshot authorized another dispatch")
            return "completed"

        async def fresh(lease):
            async with lease.hold_authority():
                return lease.http_proxy_url

        running = client.portal.start_task_soon(provider.run, "models", child)
        try:
            client.portal.call(entered.wait)
            response = client.request(method, ROOT + path, json=body)
            assert response.is_success
            assert client.portal.call(provider.run, "models", fresh) is None
            assert client.get(ROOT).json()["snapshot"]["phase"] == "disabled"
            assert not running.done()
        finally:
            client.portal.call(finished.set)
        assert running.result(timeout=5) == "completed"


@pytest.mark.parametrize(
    "overrides, old_password, new_password",
    [
        ({}, "old-key", "new-key"),
        ({"upstream_port": 2000}, None, "new-key"),
        ({"upstream_port": 2000}, "old-key", None),
    ],
)
def test_upstream_test_captures_one_revision_and_releases_writers(
    tmp_path, monkeypatch, overrides, old_password, new_password
):
    import asyncio
    from urllib.parse import urlsplit

    platform, tokens = Platform(), []
    network = Network(platform)
    probing, finish_probe = asyncio.Event(), asyncio.Event()
    send = network.request

    async def request(url, *, target, proxy, timeout):
        await send(url, target=target, proxy=proxy, timeout=timeout)
        probing.set()
        await asyncio.wait_for(finish_probe.wait(), 5)

    network.request = request
    app = proxy_app(tmp_path, platform, network, Keyring(), tokens)
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        old = {
            "upstream_host": "old.example",
            "username": "old-user",
            "upstream_port": 1080,
        }
        new = {
            "upstream_host": "new.example",
            "username": "new-user",
            "upstream_port": 1081,
        }
        assert client.patch(ROOT + "/config", json=old).is_success
        if old_password is not None:
            assert client.put(
                ROOT + "/password", json={"password": old_password}
            ).is_success
        manager = app.state.managed_proxy
        test_upstream = manager.test_upstream
        at_boundary, finish_rotation = asyncio.Event(), asyncio.Event()

        async def during_rotation(*args, **kwargs):
            at_boundary.set()
            await asyncio.wait_for(finish_rotation.wait(), 5)
            return await test_upstream(*args, **kwargs)

        monkeypatch.setattr(manager, "test_upstream", during_rotation)
        with ThreadPoolExecutor(max_workers=1) as pool:
            testing = pool.submit(client.post, ROOT + "/test", json=overrides)
            try:
                client.portal.call(asyncio.wait_for, at_boundary.wait(), 5)
                assert client.patch(ROOT + "/config", json=new).is_success
                if new_password is None:
                    assert client.delete(ROOT + "/password").is_success
                else:
                    assert client.put(
                        ROOT + "/password", json={"password": new_password}
                    ).is_success
                client.portal.call(finish_rotation.set)
                client.portal.call(asyncio.wait_for, probing.wait(), 5)
                # The slow network peer must not retain the DB, manager or admin lock.
                assert client.patch(
                    ROOT + "/config", json={"upstream_host": "later.example"}
                ).is_success
                client.portal.call(asyncio.wait_for, manager.desired_config(), 5)
            finally:
                client.portal.call(finish_rotation.set)
                client.portal.call(finish_probe.set)
            assert testing.result(timeout=5).is_success
        host = next(event[1] for event in platform.events if event[0] == "bootstrap")
        proxy = urlsplit(
            next(event[2] for event in platform.events if event[0] == "https")
        )
        assert (host, proxy.username, proxy.password, proxy.port) in {
            (
                "old.example",
                "old-user",
                old_password,
                overrides.get("upstream_port", 1080),
            ),
            (
                "new.example",
                "new-user",
                new_password,
                overrides.get("upstream_port", 1081),
            ),
        }
        assert client.get(ROOT).json()["config"]["upstream_port"] == 1081
        assert not platform.preflight_started.is_set() and not platform.processes


@pytest.mark.parametrize("locked", [False, True], ids=["absent", "locked"])
def test_upgrade_status_requires_reentry_without_exposing_credentials(
    tmp_path, caplog, locked
):
    settings = Settings(data_dir=tmp_path)
    run_migrations(settings.database_url)
    database = AppPaths.from_settings(settings).database
    desired = ManagedProxyConfig(
        enabled=True,
        upstream_host="mixed.example",
        upstream_port=1080,
        password_secret_ref=PASSWORD_REF,
    )
    with closing(sqlite3.connect(database)) as db:
        db.execute(
            "INSERT INTO system_settings VALUES ('managed_proxy.config', ?)",
            (json.dumps(desired.stored_values()),),
        )
        db.execute(
            "UPDATE system_settings SET value=? WHERE key='managed_proxy.installation'",
            (json.dumps({"id": "d" * 32, "legacy_candidate": True}),),
        )
        db.commit()
    platform, keyring, tokens = Platform(), MemoryBackend(), []
    legacy = ("AntigravityProxy", PASSWORD_REF)
    old = "old-" + "projection-isolation-sentinel"
    new = "new-" + "projection-isolation-sentinel"
    keyring.items[legacy] = old
    keyring.locked = locked
    app = proxy_app(tmp_path, platform, Network(platform), keyring, tokens)

    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        status = client.get(ROOT)
        assert status.json()["config"]["password_configured"] is False
        assert status.json()["snapshot"]["phase"] == "suspended"
        assert status.json()["snapshot"]["error_code"] == "proxy_secret_unavailable"
        assert old not in status.text and PASSWORD_REF not in status.text
        assert not platform.preflight_started.is_set()
        if locked:
            failed = client.put(ROOT + "/password", json={"password": new})
            assert failed.status_code == 503
            assert failed.json()["error"]["code"] == "proxy_secret_unavailable"
            assert new not in failed.text
            keyring.locked = False
        submitted = client.put(ROOT + "/password", json={"password": new})
        assert submitted.json()["snapshot"]["phase"] == "ready"
        assert submitted.json()["config"]["password_configured"] is True
        assert old not in submitted.text and new not in submitted.text

    assert keyring.items[legacy] == old
    assert old not in caplog.text and new not in caplog.text
    assert "private backend details" not in caplog.text
    with closing(sqlite3.connect(database)) as db:
        raw = json.dumps(list(db.iterdump()))
    assert old not in raw and new not in raw
    assert "private backend details" not in raw
