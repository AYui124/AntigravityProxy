import json
import re

import pytest
from fastapi import HTTPException, Request, Response
from fastapi.testclient import TestClient

from antigravity_proxy.main import create_app
from antigravity_proxy.services.api_keys import ApiKeyService
from antigravity_proxy.services.system_settings import SystemSettingsService
from antigravity_proxy.settings import Settings


def test_request_ids(client):
    url = "/health/live"
    for token in ("request.42_X-1", "edge~trace+2", "a" * 128):
        response = client.get(url, headers={"X-Request-ID": token})
        assert response.headers.get_list("x-request-id") == [token]
    generated = set()
    for values in ([], [""], ["two words"], ["a,b"], ["x" * 129], ["one", "two"]):
        headers = [("X-Request-ID", value) for value in values]
        actual = client.get(url, headers=headers).headers.get("x-request-id", "")
        assert re.fullmatch(r"[a-zA-Z0-9_-]{20,128}", actual)
        assert actual not in values and actual not in generated
        generated.add(actual)


def context_app(settings):
    app = create_app(settings, output_sink=lambda _: None)

    @app.get("/context")
    async def context(request: Request):
        return [request.state.client_ip, request.state.scheme]

    return app


@pytest.mark.parametrize(
    ("peer", "chain", "proto", "expected"),
    [
        ("192.0.2.1", "203.0.113.3", "https", ["192.0.2.1", "http"]),
        (
            "10.0.1.2",
            "192.0.2.99, 203.0.113.3, 10.0.1.1",
            "https",
            ["203.0.113.3", "https"],
        ),
        ("::1", "2001:db8:1::3, 2001:db8::5", "https", ["2001:db8:1::3", "https"]),
        ("10.0.1.2", "192.0.2.99, invalid", "javascript", ["10.0.1.2", "http"]),
    ],
)
def test_proxy_trust(tmp_path, peer, chain, proto, expected):
    settings = Settings(
        data_dir=tmp_path, trusted_proxies=["10.0.0.0/8", "::1", "2001:db8::/64"]
    )
    with TestClient(context_app(settings), client=(peer, 54321)) as client:
        response = client.get(
            "/context",
            headers={
                "X-Forwarded-For": chain,
                "X-Forwarded-Proto": proto,
            },
        )
        assert response.json() == expected


def test_proxy_settings_snapshot(tmp_path):
    settings = Settings(data_dir=tmp_path)
    options = {"client": ("10.0.0.1", 1), "headers": {"X-Forwarded-For": "192.0.2.3"}}
    app = context_app(settings)
    with TestClient(app, **options) as client:
        service = SystemSettingsService(app.state.session_factory)
        client.portal.call(service.update, {"trusted_proxies": ["10.0.0.1"]})
        assert client.get("/context").json()[0] == "10.0.0.1"
    with TestClient(context_app(settings), **options) as restarted:
        assert restarted.get("/context").json()[0] == "192.0.2.3"


def test_handled_error_envelopes(tmp_path):
    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)

    @app.get("/http-error")
    async def http_error():
        raise HTTPException(400, "private-detail")

    with TestClient(app) as client:
        for status, response, code in (
            (400, client.get("/http-error"), "bad_request"),
            (404, client.get("/missing?code=secret-query"), "not_found"),
            (405, client.post("/health/live"), "method_not_allowed"),
            (
                422,
                client.post(
                    "/admin/api/auth/login", json={"password": ["secret-password"]}
                ),
                "invalid_parameter",
            ),
            (
                401,
                client.post("/admin/api/setup/totp", json={"token": "secret-token"}),
                "authentication_failed",
            ),
        ):
            assert response.status_code == status
            assert set(response.json()) == {"error"}
            error = response.json()["error"]
            assert set(error) == {"request_id", "code", "message"}
            assert error["request_id"] == response.headers["X-Request-ID"]
            assert error["code"] == code and error["message"]
            assert response.headers["cache-control"] == "no-store"
            assert all(s not in response.text for s in ("private-detail", "secret-"))
            if status == 405:
                assert "GET" in response.headers["Allow"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("length", "chunks", "status", "reads"),
    [
        ("9", [], 413, 0),
        (None, [b"1234", b"56789", b"unused"], 413, 2),
        ("1", [b"1234", b"56789"], 413, 2),
        (None, [b"1234", b"", b"5678"], 200, 3),
    ],
)
async def test_body_limit_on_asgi_messages(tmp_path, length, chunks, status, reads):
    app = create_app(Settings(data_dir=tmp_path, max_request_body_bytes=8))
    seen = []

    @app.post("/body")
    async def consume(request: Request):
        seen.append(await request.body())
        return Response(seen[-1])

    headers = [(b"x-request-id", b"body-test")]
    if length is not None:
        headers.append((b"content-length", length.encode()))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "method": "POST",
        "scheme": "http",
        "path": "/body",
        "query_string": b"",
        "headers": headers,
    }
    count = 0
    sent = []

    async def receive():
        nonlocal count
        assert count < len(chunks), "read beyond the available or allowed body"
        chunk = chunks[count]
        count += 1
        return {"type": "http.request", "body": chunk, "more_body": count < len(chunks)}

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    assert count == reads
    assert sent[0]["status"] == status
    assert dict(sent[0]["headers"])[b"x-request-id"] == b"body-test"
    body = sent[1]["body"]
    if status == 413:
        assert not seen
        assert json.loads(body)["error"]["code"] == "payload_too_large"
        assert json.loads(body)["error"]["request_id"] == "body-test"
    else:
        assert seen == [b"12345678"] and body == seen[0]


def test_mounted_admin_success_keeps_no_store(tmp_path):
    from fastapi import FastAPI

    tokens = []
    app = create_app(Settings(data_dir=tmp_path), output_sink=tokens.append)
    # The setup route needs the inner application's normal startup.
    outer = FastAPI()
    outer.mount("/service", app)
    with TestClient(app), TestClient(outer) as client:
        # Use a real successful admin request behind a mount prefix.
        response = client.post(
            "/service/admin/api/setup/totp", json={"token": tokens[0]}
        )
        assert response.status_code == 200
        assert response.headers.get("cache-control") == "no-store"


@pytest.mark.parametrize(
    "supplied",
    [
        "trace-9",
        "trace-sk-7",
        "sk-7",
        "token-refresh-7",
        "edge~trace+2",
        "trace-agp_0011223344556677.T8Qp9wrz",
        "agp_0011223344556677.T8Qp9wrz",
        pytest.param(None, id="issued-api-key"),
        pytest.param("wrapped-key", id="decorated-issued-api-key"),
    ],
)
def test_internal_error_is_correlated_and_safe(tmp_path, capsys, supplied):
    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)

    @app.get("/broken")
    async def broken():
        raise RuntimeError("G47kPm3r")

    with TestClient(app, raise_server_exceptions=False) as client:
        value = supplied
        secret_id = supplied in (None, "wrapped-key")
        if secret_id:
            service = ApiKeyService(app.state.session_factory)
            raw = client.portal.call(service.create, "correlation-test").raw_key
            value = raw if supplied is None else f"edge.{raw}.retry"
        response = client.get("/broken", headers={"X-Request-ID": value})
    assert response.status_code == 500
    effective = response.headers["X-Request-ID"]
    if secret_id:
        if raw in effective or raw in response.text:
            capsys.readouterr()
            pytest.fail("issued key exposed by correlation ID", pytrace=False)
    else:
        assert effective == supplied
    assert response.json()["error"]["request_id"] == effective
    assert response.json()["error"]["code"] == "internal_server_error"
    assert "G47kPm3r" not in response.text
    assert_failure_event(capsys, response, raw if secret_id else None)


def assert_failure_event(capsys, response, private_value=None):
    captured = capsys.readouterr().err
    if private_value and private_value in captured:
        pytest.fail("issued key exposed in request log", pytrace=False)
    assert "G47kPm3r" not in captured
    assert list(map(json.loads, captured.splitlines())) == [
        {
            "message": "request failed",
            "status": response.status_code,
            "method": "GET",
            "level": "ERROR",
            "request_id": response.headers["X-Request-ID"],
        }
    ]


def test_failure_after_response_start_logs_one_terminal_event(tmp_path, capsys):
    from starlette.background import BackgroundTask

    app = create_app(Settings(data_dir=tmp_path), output_sink=lambda _: None)

    async def fail():
        raise RuntimeError("G47kPm3r")

    @app.get("/late")
    async def late():
        return Response(status_code=202, background=BackgroundTask(fail))

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/late", headers={"X-Request-ID": "trace-11"})
    assert response.status_code == 202
    assert response.headers.get("x-request-id") == "trace-11"
    assert_failure_event(capsys, response)


@pytest.mark.parametrize(
    ("peer", "forwarded", "expected"),
    [
        ("192.0.2.1", "for=203.0.113.7;proto=https", ["192.0.2.1", "http"]),
        (
            "::1",
            'for="[2001:db8:1::7]:54321";proto="HTTPS";ext="left,right;tag", '
            "for=10.0.0.2;proto=http",
            ["2001:db8:1::7", "https"],
        ),
        (
            "::1",
            'for=192.0.2.99;proto=http, for="203.0.113.7:8443";proto=https',
            ["203.0.113.7", "https"],
        ),
        ("::1", "for=unknown;proto=https", ["::1", "http"]),
        ("::1", "for=_hidden;proto=https", ["::1", "http"]),
        ("::1", 'for="[2001:db8::1]:99999";proto=https', ["::1", "http"]),
        ("::1", "for=10.0.0.2;for=192.0.2.1", ["::1", "http"]),
        ("::1", 'for="203.0.113.7;proto=https', ["::1", "http"]),
        ("::1", "for=203.0.113.7;proto=file", ["::1", "http"]),
    ],
)
def test_forwarded_family_is_authoritative(tmp_path, peer, forwarded, expected):
    settings = Settings(data_dir=tmp_path, trusted_proxies=["::1", "10.0.0.0/8"])
    headers = {
        "Forwarded": forwarded,
        "X-Forwarded-For": "192.0.2.88",
        "X-Forwarded-Proto": "https",
    }
    with TestClient(context_app(settings), client=(peer, 8)) as client:
        assert client.get("/context", headers=headers).json() == expected
