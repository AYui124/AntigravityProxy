import json
import logging

import pytest
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.settings import Settings


@pytest.mark.parametrize(
    ("key", "text"),
    [
        ("password", "password='N8vh2QKm with spaces'"),
        ("Authorization", "Authorization: Bearer N8vh2QKm"),
        ("X-API-Key", "x-api-key: N8vh2QKm"),
        ("totp_secret", "totp_secret=N8vh2QKm"),
        ("totp_code", "totp_code=N8vh2QKm"),
        ("recovery_codes", "recovery_codes=['N8vh2QKm', 'N8vh2QKm-two']"),
        ("Cookie", "Cookie: session=N8vh2QKm; other=N8vh2QKm-two"),
        ("authorization_code", "https://example.invalid/?code=N8vh2QKm"),
        ("reset_token", "reset_token=N8vh2QKm"),
        ("setup_token", "setup_token=N8vh2QKm"),
        ("raw_key", "key issued agp_1234567812345678.N8vh2QKm"),
    ],
)
def test_application_log_redaction(tmp_path, capsys, key, text):
    create_app(Settings(data_dir=tmp_path))
    logger = logging.getLogger("antigravity_proxy.test")
    details = {"nested": [{key: ["N8vh2QKm"], "count": 2}]}
    try:
        raise ValueError("N8vh2QKm")
    except ValueError:
        logger.exception("failed %s", text, extra={"details": details})
    captured = capsys.readouterr().err
    assert "N8vh2QKm" not in captured
    event = json.loads(captured)
    assert event["details"]["nested"][0]["count"] == 2
    assert details["nested"][0][key] == ["N8vh2QKm"]


def test_request_logs_omit_client_data(tmp_path, capsys):
    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)
    with TestClient(app) as client:
        client.post(
            "/secret-path?custom=secret-query",
            content=b"secret-body",
            headers={"X-Custom": "secret-header", "X-Request-ID": "trace-7"},
        )
    lines = capsys.readouterr().err.splitlines()
    assert all("secret-" not in line for line in lines)
    events = [json.loads(line) for line in lines if line.startswith("{")]
    events = [event for event in events if event.get("request_id") == "trace-7"]
    assert len(events) == 1
    assert events[0]["method"] == "POST" and events[0]["status"] == 404


def test_interpolated_secret_label_and_private_payload(tmp_path, capsys):
    create_app(Settings(data_dir=tmp_path))
    logger = logging.getLogger("antigravity_proxy.test")
    logger.warning("%s: %s", "Authorization", "Q8mSt4Nw")
    logger.warning("request_body=%s", "Q8mSt4Nw")
    logger.warning({"details": {"Bearer Q8mSt4Nw": 4}})
    events = capsys.readouterr().err.splitlines()
    assert len(events) == 3
    assert all("Q8mSt4Nw" not in line for line in events)


def test_server_exception_output_is_safe(tmp_path, capsys):
    create_app(Settings(data_dir=tmp_path))
    try:
        raise RuntimeError("Q8mSt4Nw")
    except RuntimeError:
        logging.getLogger("uvicorn.error").exception("Exception in ASGI application")
    event = capsys.readouterr().err
    assert "Q8mSt4Nw" not in event
    assert json.loads(event)["level"] == "ERROR"


def test_native_session_cookie_records(tmp_path, capsys):
    create_app(Settings(data_dir=tmp_path))
    logger = logging.getLogger("antigravity_proxy.test")
    cookie = {"__Host-admin_session": "f9K2bL35"}
    logger.warning({"items": [cookie], "count": 1})
    logger.warning("%s=%s", "__Host-admin_session", "f9K2bL35")
    logger.warning("value %(__Host-admin_session)s", cookie)
    captured = capsys.readouterr().err
    assert "f9K2bL35" not in captured
    assert len(captured.splitlines()) == 3
    assert json.loads(captured.splitlines()[0])["message"]["count"] == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("reply", "J3wks8aQ"),
        ("payload", {"patch": "J3wks8aQ"}),
        ("content", [{"type": "text", "text": "J3wks8aQ"}]),
        ("tool_calls", [{"function": {"arguments": "J3wks8aQ"}}]),
        ("arguments", "J3wks8aQ"),
        ("input", {"command": "J3wks8aQ"}),
        ("output", "J3wks8aQ"),
        ("output_text", "J3wks8aQ"),
    ],
)
def test_content_fields_do_not_enter_ordinary_logs(tmp_path, capsys, field, value):
    create_app(Settings(data_dir=tmp_path))
    logger = logging.getLogger("antigravity_proxy.test")
    data = {field: value}
    logger.warning("completed", extra={"details": [data], "count": 2})
    logger.warning("completed %s", [data])
    logger.warning("completed %(" + field + ")s", data)
    logger.warning("%s=%s", field, value)
    captured = capsys.readouterr().err
    assert "J3wks8aQ" not in captured
    assert len(captured.splitlines()) == 4
    assert json.loads(captured.splitlines()[0])["count"] == 2


@pytest.mark.parametrize(
    ("template", "status"),
    [
        ('%s - "WebSocket %s" [accepted]', 101),
        ('%s - "WebSocket %s" 403', 403),
        ('%s - "WebSocket %s" %d', 429),
    ],
)
def test_websocket_handshake_logs_hide_target(
    tmp_path, capsys, caplog, template, status
):
    create_app(Settings(data_dir=tmp_path))
    logger = logging.getLogger("uvicorn.error")
    args = ("127.0.0.1:54321", "/f9K2bL35?J3wks8aQ")
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        logger.info(template, *args, *((status,) if "%d" in template else ()))
        logger.error("Transport unavailable")
    captured = capsys.readouterr().err
    assert all(value not in captured for value in ("f9K2bL35", "J3wks8aQ"))
    handshake, error = map(json.loads, captured.splitlines())
    assert handshake == {
        "message": "WebSocket handshake",
        "status": status,
        "level": "INFO",
    }
    assert error["message"] == "Transport unavailable"


def test_managed_proxy_failure_canaries_stay_private(tmp_path, capsys, caplog):
    import sqlite3

    from api.test_admin_managed_proxy import ROOT, proxy_app, sign_in
    from fastapi.exceptions import RequestValidationError
    from managed_proxy.fakes import Keyring, Network, Platform

    from antigravity_proxy.api.errors import DomainError

    user, password, raw = "canary-username", "canary-password", "canary-probe-body"
    platform = Platform()
    network = Network(platform)
    network.failures.append(OSError(raw))
    app = proxy_app(tmp_path, platform, network, Keyring(), tokens := [])
    exceptions = []
    for kind in (DomainError, RequestValidationError):
        original = app.exception_handlers[kind]

        async def capture(request, error, handler=original):
            exceptions.append(repr(error))
            return await handler(request, error)

        app.add_exception_handler(kind, capture)
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["X-CSRF-Token"] = sign_in(client, tokens[0])
        responses = [
            client.patch(
                ROOT + "/config",
                json={
                    "upstream_host": "mixed.example",
                    "upstream_port": 1080,
                    "username": user,
                },
            ),
            client.put(ROOT + "/password", json={"password": password}),
            client.post(ROOT + "/test"),
            client.patch(
                ROOT + "/config",
                json={"probe_url": f"https://{user}:{password}@test.invalid/"},
            ),
            client.get(ROOT),
            client.put(ROOT + "/password", json={"password": {"invalid": password}}),
        ]
        assert [r.status_code for r in responses] == [200, 200, 503, 422, 200, 422]
        assert responses[2].json()["error"]["code"] == "proxy_upstream_unreachable"
        assert responses[4].json()["config"]["username_configured"]
        from pydantic import ValidationError

        from antigravity_proxy.managed_proxy.types import ManagedProxyConfig

        with pytest.raises(ValidationError) as caught:
            ManagedProxyConfig(probe_url=f"https://{user}:{password}@test.invalid/")
        with sqlite3.connect(app.state.paths.database) as db:
            audit = db.execute("select * from proxy_audit_events").fetchall()
        assert any("upstream_test" in row for row in audit)
        assert exceptions
        emitted = (
            "".join(r.text for r in responses)
            + repr(audit)
            + repr(caught.value)
            + repr(exceptions)
        )
    emitted += capsys.readouterr().err + caplog.text
    assert all(
        private not in emitted for private in (user, password, raw, "203.0.113.8")
    )
