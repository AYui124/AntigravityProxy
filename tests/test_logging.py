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
