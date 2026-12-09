"""Read-only CLI snapshots. Only structured, redacted evidence leaves this module."""

import hashlib
import json
import math
import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from antigravity_proxy.logging import redact_fields

_MODEL_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,127}")
_PRIVATE_VALUE = re.compile(r"(?:^|[/:])(?:ya29\.|1//|4/|AIza|eyJ|sk-|agp_)", re.I)
_REDACTED = "[REDACTED]"

type UsageState = Literal[
    "available",
    "exhausted",
    "auth_required",
    "account_error",
    "network_error",
    "unknown",
]
_ERRORS: dict[str, UsageState] = {
    "401": "auth_required",
    "UNAUTHENTICATED": "auth_required",
    "AUTH_REQUIRED": "auth_required",
    "LOGIN_REQUIRED": "auth_required",
    "403": "account_error",
    "PERMISSION_DENIED": "account_error",
    "ACCOUNT_DISABLED": "account_error",
    "INSUFFICIENT_QUOTA": "exhausted",
    "QUOTA_EXHAUSTED": "exhausted",
    "UNAVAILABLE": "network_error",
    "NETWORK_ERROR": "network_error",
    "DEADLINE_EXCEEDED": "network_error",
}


class Diagnostic(BaseModel):
    code: str
    field: str | None = None


class ModelsSnapshot(BaseModel):
    ids: tuple[str, ...] = ()
    raw: object = Field(default=None, repr=False)
    diagnostics: tuple[Diagnostic, ...] = ()


class QuotaWindow(BaseModel):
    remaining: int | float | None = None
    limit: int | float | None = None
    reset_at: str | None = None


class UsageSnapshot(BaseModel):
    state: UsageState = "unknown"
    five_hour: QuotaWindow | None = None
    weekly: QuotaWindow | None = None
    raw: object = Field(default=None, repr=False)
    diagnostics: tuple[Diagnostic, ...] = ()


def valid_model_id(value: object) -> bool:
    return bool(
        isinstance(value, str)
        and _MODEL_ID.fullmatch(value)
        and "://" not in value
        and not _PRIVATE_VALUE.search(value)
        and redact_fields(value) == value
    )


def _timestamp(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 40:
        try:
            stamp = datetime.fromisoformat(value)
        except ValueError:
            return None
        if stamp.tzinfo is not None:
            return value
    return None


def _evidence(
    value: object, path: tuple[str, ...] = (), *, models: bool = False
) -> object:
    # Unknown containers and numeric fields are useful for schema drift. Opaque
    # strings (including CLI messages and future credential fields) are private.
    if len(path) > 12:
        return _REDACTED
    if isinstance(value, dict):
        return {
            _REDACTED if _PRIVATE_VALUE.search(k) else k: _evidence(
                v, (*path, k), models=models
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_evidence(v, (*path, "[]"), models=models) for v in value]
    if isinstance(value, str):
        model_path = path[1:] if path[:1] == ("models",) else path
        if models and model_path in {("[]",), ("[]", "id")} and valid_model_id(value):
            return value
        if path[-1:] in {("reset_at",), ("resetAt",)} and _timestamp(value):
            return value
        if path[-1:] in {("status",), ("code",)} and value in _ERRORS:
            return value
        return _REDACTED
    if isinstance(value, float) and not math.isfinite(value):
        return _REDACTED
    return value


def _unparsed(raw: str) -> dict[str, object]:
    data = raw.encode("utf-8", errors="replace")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def parse_models(raw: str) -> ModelsSnapshot:
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        lines = [line.strip() for line in raw.strip().splitlines()]
        if raw.lstrip().startswith(("{", "[")) or not any(map(valid_model_id, lines)):
            return ModelsSnapshot(
                raw=_unparsed(raw), diagnostics=(Diagnostic(code="malformed_models"),)
            )
        payload = lines
    evidence = _evidence(redact_fields(payload), models=True)
    if isinstance(payload, dict) and payload.get("error") is not None:
        return ModelsSnapshot(
            raw=evidence,
            diagnostics=(Diagnostic(code="upstream_error", field="error"),),
        )
    rows = payload.get("models") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        return ModelsSnapshot(
            raw=evidence,
            diagnostics=(Diagnostic(code="missing_models", field="models"),),
        )
    ids: dict[str, None] = {}
    partial = False
    for row in rows:
        model = row.get("id") if isinstance(row, dict) else row
        if isinstance(model, str) and valid_model_id(model):
            ids[model] = None
        else:
            partial = True
    return ModelsSnapshot(
        ids=tuple(ids),
        raw=evidence,
        diagnostics=(Diagnostic(code="invalid_model", field="models"),)
        if partial
        else (),
    )


def _quantity(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (float, int)) or value < 0:
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _window(
    payload: dict[str, object], name: str, diagnostics: list[Diagnostic]
) -> QuotaWindow | None:
    value = payload.get(name)
    if not isinstance(value, dict):
        diagnostics.append(Diagnostic(code="missing_window", field=name))
        return None
    remaining = _quantity(value.get("remaining"))
    if remaining is None:
        diagnostics.append(
            Diagnostic(code="invalid_remaining", field=f"{name}.remaining")
        )
    limit = _quantity(value.get("limit"))
    reset = _timestamp(value.get("reset_at", value.get("resetAt")))
    if "limit" in value and (
        limit is None or (remaining is not None and remaining > limit)
    ):
        diagnostics.append(Diagnostic(code="invalid_limit", field=f"{name}.limit"))
    if ("reset_at" in value or "resetAt" in value) and reset is None:
        diagnostics.append(Diagnostic(code="invalid_reset", field=f"{name}.reset_at"))
    return QuotaWindow(remaining=remaining, limit=limit, reset_at=reset)


def parse_usage(raw: str) -> UsageSnapshot:
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        return UsageSnapshot(
            raw=_unparsed(raw), diagnostics=(Diagnostic(code="malformed_usage"),)
        )
    evidence = _evidence(redact_fields(payload))
    if not isinstance(payload, dict):
        return UsageSnapshot(
            raw=evidence, diagnostics=(Diagnostic(code="invalid_usage"),)
        )
    windows = payload.get("usage", payload)
    error = payload.get("error")
    field = "error"
    if error is None and isinstance(windows, dict) and windows is not payload:
        error, field = windows.get("error"), "usage.error"
    if error is not None:
        codes = (
            (error.get("status"), error.get("code"))
            if isinstance(error, dict)
            else (error,)
        )
        for code in codes:
            if isinstance(code, (int, str)) and (
                state := _ERRORS.get(str(code).upper())
            ):
                return UsageSnapshot(
                    state=state,
                    raw=evidence,
                    diagnostics=(Diagnostic(code=state, field=field),),
                )
        return UsageSnapshot(
            raw=evidence,
            diagnostics=(Diagnostic(code="upstream_error", field=field),),
        )
    if not isinstance(windows, dict):
        return UsageSnapshot(
            raw=evidence, diagnostics=(Diagnostic(code="invalid_usage"),)
        )
    diagnostics: list[Diagnostic] = []
    five = _window(windows, "five_hour", diagnostics)
    week = _window(windows, "weekly", diagnostics)
    remaining = [w.remaining if w else None for w in (five, week)]
    state = (
        "exhausted"
        if 0 in remaining
        else "available"
        if None not in remaining and not diagnostics
        else "unknown"
    )
    return UsageSnapshot(
        state=state,
        five_hour=five,
        weekly=week,
        raw=evidence,
        diagnostics=tuple(diagnostics),
    )
