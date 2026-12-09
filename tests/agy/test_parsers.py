import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parents[1] / "fixtures" / "agy"


def fixture(name):
    return (FIXTURES / name).read_text()


def test_models_retain_json_ignore_extensions_and_diagnose_partial_catalog():
    from antigravity_proxy.agy.parsers import parse_models

    raw = fixture("models.json")
    parsed = parse_models(raw)
    assert parsed.ids == ("gemini-3", "gemini")
    assert parsed.raw == json.loads(raw)
    assert not parsed.diagnostics
    assert parse_models("gemini-3\ngemini\n").ids == parsed.ids
    partial = parse_models('{"models":[{"id":"gemini-3"},{"name":"future"}]}')
    assert partial.ids == ("gemini-3",)
    assert partial.diagnostics[0].code == "invalid_model"
    assert parse_models("[]").ids == ()
    assert not parse_models("[]").diagnostics
    assert parse_models("{}").diagnostics
    assert parse_models("").diagnostics


def test_usage_retains_raw_and_reports_both_windows():
    from antigravity_proxy.agy.parsers import parse_usage

    raw = fixture("usage.json")
    usage = parse_usage(raw)
    assert usage.state == "available" and not usage.diagnostics
    assert usage.raw == json.loads(raw)
    assert usage.five_hour.remaining == 75 and usage.weekly.limit == 500
    assert usage.five_hour.reset_at == "2026-12-08T01:00:00Z"
    assert usage.weekly.reset_at == "2026-12-13T00:00:00Z"


def test_upstream_error_is_not_an_authoritative_empty_catalog():
    from antigravity_proxy.agy.parsers import parse_models

    failed = parse_models('{"error":{"status":"UNAUTHENTICATED"},"models":[]}')
    assert failed.diagnostics[0].code == "upstream_error"


def test_model_list_can_read_known_ids_from_partial_cli_text():
    from antigravity_proxy.agy.parsers import parse_models

    models = parse_models("Available models:\ngemini-3\nnot a valid model")
    assert models.ids == ("gemini-3",)
    assert models.diagnostics[0].code == "invalid_model"
    assert "not a valid model" not in models.model_dump_json()


def test_usage_extensions_cannot_expose_account_ids_or_credentials_as_keys():
    from antigravity_proxy.agy.parsers import parse_usage

    result = parse_usage(
        '{"extra":{"id":"private-account-identifier","AIzaPrivateExample":1}}'
    )
    assert "private-account-identifier" not in result.model_dump_json()
    assert "AIzaPrivateExample" not in result.model_dump_json()


@pytest.mark.parametrize(
    "error,expected",
    [
        ("QUOTA_EXHAUSTED", "exhausted"),
        ("LOGIN_REQUIRED", "auth_required"),
        ("UNKNOWN", "unknown"),
    ],
)
def test_nested_error_takes_priority_over_positive_windows(error, expected):
    from antigravity_proxy.agy.parsers import parse_usage

    usage = {
        "error": {"code": error},
        "weekly": {"remaining": 2},
        "five_hour": {"remaining": 1},
    }
    result = parse_usage(json.dumps({"usage": usage}))
    assert result.state == expected
    assert result.diagnostics[0].field == "usage.error"


@pytest.mark.parametrize("limit", [0, 3, -1, True, None, "4"])
def test_contradictory_window_cannot_establish_recovery(limit):
    from antigravity_proxy.agy.parsers import parse_usage

    raw = {"weekly": {"remaining": 4, "limit": limit}, "five_hour": {"remaining": 1}}
    result = parse_usage(json.dumps(raw))
    assert result.state == "unknown"
    assert any(d.field == "weekly.limit" for d in result.diagnostics)


@pytest.mark.parametrize(
    "token",
    [
        "ya29.SYNTHETIC-CANARY",
        "1//SYNTHETIC-CANARY",
        "AIzaSYNTHETIC-CANARY",
        "4/SYNTHETIC-CANARY",
    ],
)
def test_model_path_credential_segments_are_private(token):
    from antigravity_proxy.agy.parsers import parse_models

    models = parse_models(json.dumps({"models": [{"id": "org/models/" + token}]}))
    assert models.ids == () and models.diagnostics
    assert "SYNTHETIC-CANARY" not in models.model_dump_json()


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        ("exhausted.json", "exhausted"),
        ("restored.json", "available"),
        ("auth.json", "auth_required"),
        ("missing.json", "unknown"),
        ("malformed.txt", "unknown"),
    ],
)
def test_usage_evidence_and_safe_diagnostics(file, expected):
    from antigravity_proxy.agy.parsers import parse_usage

    result = parse_usage(fixture(file))
    assert result.state == expected
    if expected in {"auth_required", "unknown"}:
        assert result.diagnostics and "PRIVATE-CANARY" not in result.model_dump_json()
    if file == "missing.json":
        assert result.raw["future"] == {"revision": 3}
        assert {item.field for item in result.diagnostics} == {
            "five_hour.remaining",
            "weekly",
        }


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"five_hour":{"remaining":2}}', "unknown"),
        ('{"weekly":{"remaining":0}}', "exhausted"),
        ('{"error":{"code":"INSUFFICIENT_QUOTA"}}', "exhausted"),
        ('{"error":{"code":"UNAVAILABLE"}}', "network_error"),
        ('{"error":{"code":"ACCOUNT_DISABLED"}}', "account_error"),
        ('{"error":{"code":"UNKNOWN"},"weekly":{"remaining":0}}', "unknown"),
        ('{"five_hour":{"remaining":1e999},"weekly":{"remaining":5}}', "unknown"),
    ],
)
def test_partial_and_error_responses_cannot_prove_recovery(raw, expected):
    from antigravity_proxy.agy.parsers import parse_usage

    assert parse_usage(raw).state == expected
