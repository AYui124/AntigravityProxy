import asyncio
import logging
import sys
import threading
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psutil
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from antigravity_proxy.agy.login_process import open_terminal
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.types import AgyInstallation, AgyStatus
from antigravity_proxy.api.admin.auth import COOKIE
from antigravity_proxy.db import models
from antigravity_proxy.main import create_app
from antigravity_proxy.security.secrets import csrf_token, digest
from antigravity_proxy.settings import Settings

ENDPOINT = "wss://testserver/admin/api/agy/login"
ORIGIN = {"origin": "https://testserver"}
TOKEN = "test-only-admin-session"
CSRF = csrf_token(TOKEN)


@pytest.fixture
def web(tmp_path, monkeypatch):
    from antigravity_proxy.agy.manager import AgyManager
    from antigravity_proxy.agy.types import AgyStatus

    calls = []

    async def missing(self, lease):
        calls.append(True)
        return AgyStatus("missing", None)

    monkeypatch.setattr(AgyManager, "_status", missing)
    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)
    with TestClient(
        app, base_url="https://testserver", client=("127.0.0.1", 4777)
    ) as client:

        async def seed():
            async with app.state.session_factory.begin() as db:
                admin = models.Administrator(
                    username="fixture", password_hash="fixture"
                )
                db.add(admin)
                await db.flush()
                for token, state in (
                    (TOKEN, "ok"),
                    ("revoked", "revoked"),
                    ("expired", "expired"),
                ):
                    now = datetime.now(UTC).replace(tzinfo=None)
                    db.add(
                        models.AdminSession(
                            admin_id=admin.id,
                            token_hash=digest(token),
                            expires_at=now
                            + timedelta(days=-1 if state == "expired" else 1),
                            revoked_at=now if state == "revoked" else None,
                        )
                    )

        client.portal.call(seed)
        # Measure only discovery caused by the login socket. Lifespan already
        # completed its independent read-only account probe.
        calls.clear()
        yield client, calls


@pytest.mark.parametrize(
    ("token", "origin", "suffix", "code"),
    [
        ("", "https://testserver", "", 4401),
        ("revoked", "https://testserver", "", 4401),
        ("expired", "https://testserver", "", 4401),
        (TOKEN, "https://other.example", "", 4403),
        (TOKEN, "null", "", 4403),
        (TOKEN, "https://testserver:0", "", 4403),
        (TOKEN, "", "", 4403),
        (TOKEN, "https://testserver", "?sample=fixture", 4403),
    ],
)
@pytest.mark.parametrize(
    "endpoint", [ENDPOINT, ENDPOINT.replace("/login", "/lifecycle")]
)
def test_preaccept_denial(web, token, origin, suffix, code, endpoint):
    client, calls = web
    client.cookies.set(COOKIE, token)
    with pytest.raises(WebSocketDisconnect) as denied:
        with client.websocket_connect(endpoint + suffix, headers={"origin": origin}):
            pytest.fail("handshake unexpectedly accepted")
    assert denied.value.code == code
    assert not calls


@pytest.mark.parametrize(
    "frame", ["bad", "binary", "oversize", "wrong", "timeout", "revoked"]
)
@pytest.mark.parametrize(
    "endpoint", [ENDPOINT, ENDPOINT.replace("/login", "/lifecycle")]
)
def test_first_frame_proof_blocks_process(web, frame, endpoint):
    client, calls = web
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(endpoint, headers=ORIGIN.copy()) as ws:
        if frame == "binary":
            ws.send_bytes(b"{}")
        elif frame == "oversize":
            ws.send_text("x" * 9000)
        elif frame == "wrong":
            ws.send_json({"type": "csrf", "token": "another-session"})
        elif frame == "revoked":
            assert (
                client.post(
                    "/admin/api/auth/logout", headers={"X-CSRF-Token": CSRF}
                ).status_code
                == 204
            )
            ws.send_json({"type": "csrf", "token": CSRF})
        elif frame == "bad":
            ws.send_text("1")
        with pytest.raises(WebSocketDisconnect) as denied:
            ws.receive_json()
        assert denied.value.code == (4401 if frame == "revoked" else 4403)
    assert not calls


def test_valid_proof_starts_once_and_sends_terminal_status(web):
    client, calls = web
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(ENDPOINT, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        assert ws.receive_json() == {"type": "status", "value": "unavailable"}
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 1000
    assert len(calls) == 1


@pytest.mark.parametrize("trusted", [True, False])
def test_tls_terminating_proxy_uses_existing_trusted_proxy_rules(web, trusted):
    from antigravity_proxy.api.middleware import proxy_networks

    client, calls = web
    client.app.state.proxy_networks = proxy_networks(
        ["127.0.0.1/32"] if trusted else []
    )
    endpoint = ENDPOINT.replace("wss://", "ws://")
    # The TLS edge forwards the browser's cookie to the internal ws:// hop.
    headers = {**ORIGIN, "cookie": f"{COOKIE}={TOKEN}", "X-Forwarded-Proto": "https"}
    if trusted:
        with client.websocket_connect(endpoint, headers=headers) as ws:
            ws.send_json({"type": "csrf", "token": CSRF})
            assert ws.receive_json() == {"type": "status", "value": "unavailable"}
        assert len(calls) == 1
    else:
        with pytest.raises(WebSocketDisconnect) as denied:
            with client.websocket_connect(endpoint, headers=headers):
                pytest.fail("untrusted forwarded scheme accepted")
        assert denied.value.code == 4403 and not calls


PRIVATE = "4/fake-private-sample"
AUTH_URL = "https://accounts.google.com/o/oauth2/auth?state=fake-private-link"


@pytest.mark.parametrize(
    "action", ["submit", "cancel", "disconnect", "revoke", "idle_revoke", "bad"]
)
def test_authenticated_socket_controls_only_its_child(web, action, monkeypatch, capsys):
    client, _ = web
    slot = client.app.state.agy_login
    home = slot.manager.locator.paths.cli_home
    pid_file = home / "pid"
    exits = []
    exited = threading.Event()

    async def ready(_manager, lease):
        return AgyStatus("ready", AgyInstallation(Path(sys.executable), "fixture"))

    @asynccontextmanager
    async def launch(argv, *, env, cwd):
        assert argv[1:] == ("acp", "--login")
        program = f"""
import os, sys, time
from pathlib import Path
Path('pid').write_text(str(os.getpid()))
print({AUTH_URL!r})
print("Enter code:", flush=True)
code=input()
print("sensitive arbitrary terminal text", code)
sys.exit(0 if code == {PRIVATE!r} else 2)
"""
        try:
            async with open_terminal(
                (sys.executable, "-I", "-u", "-c", program), env=env, cwd=cwd
            ) as term:
                yield term
        finally:
            exits.append(True)
            exited.set()

    monkeypatch.setattr(AgyManager, "_status", ready)
    slot.opener = launch
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(ENDPOINT, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        assert ws.receive_json() == {"type": "url", "value": AUTH_URL}
        assert ws.receive_json() == {"type": "prompt", "value": "authorization_code"}
        process = psutil.Process(int(pid_file.read_text()))
        with client.websocket_connect(ENDPOINT, headers=ORIGIN.copy()) as other:
            other.send_json({"type": "csrf", "token": CSRF})
            assert other.receive_json() == {"type": "status", "value": "busy"}
        if action == "submit":
            ws.send_json({"type": "code", "code": PRIVATE})
            assert ws.receive_json() == {"type": "status", "value": "completed"}
        elif action == "cancel":
            ws.send_json({"type": "cancel"})
            assert ws.receive_json() == {"type": "status", "value": "cancelled"}
        elif action in {"revoke", "idle_revoke"}:
            assert (
                client.post(
                    "/admin/api/auth/logout", headers={"X-CSRF-Token": CSRF}
                ).status_code
                == 204
            )
            if action == "idle_revoke":
                assert exited.wait(6), "idle login child survived session revocation"
            else:
                ws.send_json({"type": "code", "code": PRIVATE})
            with pytest.raises(WebSocketDisconnect) as denied:
                ws.receive_json()
            assert denied.value.code == 4401
        elif action == "bad":
            ws.send_json({"type": "code", "code": "foo\nbar"})
            with pytest.raises(WebSocketDisconnect) as denied:
                ws.receive_json()
            assert denied.value.code == 4400

    # TestClient can cancel the ASGI handler as it closes. Observe the joined child.
    async def settled():
        async with asyncio.timeout(5):
            while slot.active is not None:
                await asyncio.sleep(0.01)

    client.portal.call(settled)
    assert exits == [True]
    with suppress(psutil.NoSuchProcess):
        assert process.status() == psutil.STATUS_ZOMBIE
    logs = str(capsys.readouterr())
    for sensitive in (
        PRIVATE,
        AUTH_URL,
        TOKEN,
        CSRF,
        "sensitive arbitrary terminal text",
    ):
        assert sensitive not in logs
        assert all(
            sensitive.encode() not in file.read_bytes()
            for file in home.parent.glob("*.sqlite3*")
        )


def test_lifespan_shutdown_cancels_inflight_login(tmp_path, monkeypatch):
    from antigravity_proxy.agy.login import AgyLoginSession

    started = asyncio.Event()
    stopped = asyncio.Event()

    async def discover(_manager, lease):
        started.set()
        try:
            await asyncio.Future()
        finally:
            stopped.set()

    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)
    with TestClient(app) as client:
        monkeypatch.setattr(AgyManager, "_status", discover)
        slot = app.state.agy_login
        session = AgyLoginSession(slot)
        assert client.portal.call(session.start)
        client.portal.call(started.wait)
    assert slot.closed and slot.active is None and stopped.is_set()


def test_protocol_trace_cannot_log_private_handshake_or_frames(
    tmp_path, monkeypatch, capsys
):
    # Uvicorn --log-level trace installs an unfiltered ASGI scope logger and
    # the websockets backend dumps request targets and frame data at DEBUG.
    server = logging.getLogger("uvicorn.error")
    asgi = logging.getLogger("uvicorn.asgi")
    monkeypatch.setattr(server, "level", 5)
    monkeypatch.setattr(asgi, "level", 5)
    create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)
    assert not asgi.isEnabledFor(5)
    server.debug("< GET %s HTTP/1.1", "/admin/api/agy/login?" + PRIVATE)
    assert PRIVATE not in capsys.readouterr().err


LIFECYCLE = ENDPOINT.replace("/login", "/lifecycle")


def test_status_reports_verified_installation_only(web, monkeypatch):
    client, _ = web
    assert client.get("/admin/api/agy/status").status_code == 401
    client.cookies.set(COOKIE, TOKEN)
    assert client.get("/admin/api/agy/status").json() == {
        "state": "missing",
        "path": None,
        "version": None,
        "acp": False,
    }

    async def status():
        return AgyStatus(
            "ready", AgyInstallation(Path(sys.executable), "1.2.3-private")
        )

    monkeypatch.setattr(client.app.state.agy_manager, "status", status)
    assert client.get("/admin/api/agy/status").json() == {
        "state": "ready",
        "path": sys.executable,
        "version": "1.2.3",
        "acp": True,
    }


@pytest.mark.parametrize(
    "frame",
    [
        {"type": "update"},
        {"type": "install", "confirm": "false"},
        {"type": "install", "confirm": "true", "path": "other"},
        {"type": "command", "confirm": "true"},
    ],
)
def test_lifecycle_requires_exact_confirmed_operation(web, monkeypatch, frame):
    client, _ = web

    async def forbidden(*args):
        pytest.fail("unconfirmed mutation")

    monkeypatch.setattr(client.app.state.agy_manager, "install", forbidden)
    monkeypatch.setattr(client.app.state.agy_manager, "update", forbidden)
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        ws.send_json(frame)
        with pytest.raises(WebSocketDisconnect) as denied:
            ws.receive_json()
        assert denied.value.code == 4400


@pytest.mark.parametrize(
    "action", ["disconnect", "cancel", "bad", "failure", "success"]
)
def test_lifecycle_one_owner_typed_progress_and_cleanup(web, monkeypatch, action):
    client, _ = web
    stopped = asyncio.Event()

    async def update(progress):
        try:
            progress("native-private")
            progress("updating")
            if action == "failure":
                raise OSError("native-private")
            if action == "success":
                return AgyStatus("ready", None)
            await asyncio.Future()
        finally:
            stopped.set()

    monkeypatch.setattr(client.app.state.agy_manager, "update", update)
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        ws.send_json({"type": "update", "confirm": "true"})
        assert ws.receive_json() == {"type": "progress", "value": "updating"}
        if action in {"success", "failure"}:
            assert ws.receive_json() == {
                "type": "status",
                "value": "completed" if action == "success" else "failed",
            }
        else:
            with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as other:
                other.send_json({"type": "csrf", "token": CSRF})
                other.send_json({"type": "install", "confirm": "true"})
                assert other.receive_json() == {"type": "status", "value": "busy"}
            if action == "cancel":
                ws.send_json({"type": "cancel"})
                assert ws.receive_json() == {"type": "status", "value": "cancelled"}
            elif action == "bad":
                ws.send_json({"type": "cancel", "extra": "bad"})
                with pytest.raises(WebSocketDisconnect) as denied:
                    ws.receive_json()
                assert denied.value.code == 4400
    client.portal.call(asyncio.wait_for, stopped.wait(), 3)


def test_ambiguous_confirmation_rejected_before_manager_call(web, monkeypatch):
    client, _ = web

    async def update(progress):
        return AgyStatus("ready", None)

    monkeypatch.setattr(client.app.state.agy_manager, "update", update)
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        ws.send_text('{"type":"update","confirm":"false","confirm":"true"}')
        with pytest.raises(WebSocketDisconnect) as denied:
            ws.receive_json()
        assert denied.value.code == 4400


def test_quiet_mutation_stops_on_revocation_without_browser_activity(web, monkeypatch):
    client, _ = web
    started, stopped = threading.Event(), threading.Event()
    starts = []

    async def install(progress):
        starts.append(True)
        started.set()
        try:
            await asyncio.Future()
        finally:
            stopped.set()

    monkeypatch.setattr(client.app.state.agy_manager, "install", install)
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        ws.send_json({"type": "install", "confirm": "true"})
        assert started.wait(3)
        client.post(
            "/admin/api/auth/logout", headers={"X-CSRF-Token": CSRF}
        ).raise_for_status()
        assert stopped.wait(6), "revoked session retained a quiet installer"
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4401
    assert starts == [True]
    assert not client.app.state.agy_mutation.locked()


@pytest.mark.parametrize("success", [True, False])
def test_cancel_during_terminal_validation_preserves_settled_result(
    web, monkeypatch, success
):
    from antigravity_proxy.api.admin import agy_lifecycle

    client, _ = web
    settled = asyncio.Event()
    release = asyncio.Event()
    checking, cancelled = threading.Event(), threading.Event()
    authenticate = agy_lifecycle.authenticate
    receive = agy_lifecycle.receive_frame

    async def update(progress):
        settled.set()
        if success:
            return AgyStatus("ready", None)
        raise OSError("private native failure")

    async def terminal_validation(ws, token):
        if settled.is_set() and not checking.is_set():
            checking.set()
            await asyncio.wait_for(release.wait(), 5)
        await authenticate(ws, token)

    async def observe_frame(ws):
        frame = await receive(ws)
        if frame == {"type": "cancel"}:
            cancelled.set()
        return frame

    monkeypatch.setattr(client.app.state.agy_manager, "update", update)
    monkeypatch.setattr(agy_lifecycle, "authenticate", terminal_validation)
    monkeypatch.setattr(agy_lifecycle, "receive_frame", observe_frame)
    client.cookies.set(COOKIE, TOKEN)
    with client.websocket_connect(LIFECYCLE, headers=ORIGIN.copy()) as ws:
        ws.send_json({"type": "csrf", "token": CSRF})
        ws.send_json({"type": "update", "confirm": "true"})
        assert checking.wait(3)
        ws.send_json({"type": "cancel"})
        assert cancelled.wait(3)
        client.portal.call(release.set)
        assert ws.receive_json() == {
            "type": "status",
            "value": "completed" if success else "failed",
        }
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 1000
