"""Structured application logs. Never interpolate request bodies or headers."""

import json
import logging
import re
from collections.abc import Mapping
from contextvars import ContextVar
from copy import copy

from antigravity_proxy.services.system_settings import PublicSettings
from antigravity_proxy.settings import Settings

current_request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
_REDACTED = "[REDACTED]"
# Suppress the whole free-form field when it introduces credentials. Values may
# contain spaces, quoting, multiple cookies, newlines, or embedded delimiters.
_CREDENTIAL = re.compile(
    r"password|passwd|bearer\b|authorization|api[-_ ]?key|raw[-_ ]?key|"
    r"cookie|totp|recovery[-_ ]?codes?|token|secret|credential|pending[-_ ]?id|"
    r"provisioning[-_ ]?uri|(?:\b|_)code\b|agp_[0-9a-f]{16}\.|"
    r"\bsk-[a-z0-9_-]+|[?&][^\s=&?]+=",
    re.IGNORECASE,
)
_PRIVATE_FIELDS = {
    "body",
    "raw_body",
    "request_body",
    "response_body",
    "headers",
    "request_headers",
    "response_headers",
    "query",
    "query_string",
    "prompt",
    "messages",
    "tool_content",
}
_PRIVATE_TEXT = re.compile(
    r"(?:body|headers|query(?:_string)?|prompt|messages|tool_content)[\s'\"\]]*[:=]",
    re.IGNORECASE,
)
_BUILTINS = set(logging.makeLogRecord({}).__dict__)


def _safe_text(text: str) -> str:
    if _CREDENTIAL.search(text) or _PRIVATE_TEXT.search(text):
        return _REDACTED
    return text


def _field_name(key: str) -> str:
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,127}", key):
        return _REDACTED
    return _REDACTED if key.lower().startswith("sk-") else key


def _clean(value: object, depth: int = 0) -> object:
    if depth >= 12:
        return _REDACTED
    if isinstance(value, Mapping):
        return {
            _field_name(key): _REDACTED if _private(key) else _clean(item, depth + 1)
            for key, item in value.items()
            if isinstance(key, str)
        }
    if isinstance(value, (tuple, list)):
        return tuple(_clean(item, depth + 1) for item in value)
    if isinstance(value, str):
        return _safe_text(value)
    if value is None or isinstance(value, (int, float, bool)):
        return value
    # Bytes and arbitrary objects may contain credentials in their representations.
    return _REDACTED


def _private(key: str) -> bool:
    return bool(
        _CREDENTIAL.search(key) or key.lower().replace("-", "_") in _PRIVATE_FIELDS
    )


def _format_arg(value: object) -> object:
    return value if isinstance(value, str) else _clean(value)


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> logging.LogRecord:
        safe = copy(record)
        for key, value in vars(record).items():
            if key not in _BUILTINS:
                del safe.__dict__[key]
                safe.__dict__[_field_name(key)] = (
                    _REDACTED if _private(key) else _clean(value)
                )
        if isinstance(record.msg, str):
            # Keep string labels through interpolation (e.g. "%s: %s" with
            # "Authorization" as the first argument), then redact the result.
            if isinstance(record.args, tuple):
                safe.args = tuple(_format_arg(v) for v in record.args)
            elif isinstance(record.args, Mapping):
                safe.args = {
                    k: _REDACTED if _private(str(k)) else _format_arg(v)
                    for k, v in record.args.items()
                }
            try:
                safe.msg = _safe_text(safe.getMessage())
            except (TypeError, ValueError, KeyError):
                safe.msg = _REDACTED
        else:
            safe.msg = _clean(record.msg)
        safe.args = ()
        # Tracebacks can expose source lines and unlabeled exception arguments.
        if record.exc_info:
            safe.exception = "Exception raised"
        safe.exc_info = safe.exc_text = safe.stack_info = None
        if (request_id := current_request_id.get()) is not None:
            safe.request_id = _safe_text(request_id)
        return safe


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        fields = {k: v for k, v in vars(record).items() if k not in _BUILTINS}
        fields.update(level=record.levelname, message=record.msg)
        return json.dumps(fields, ensure_ascii=True)


def configure_logging(settings: Settings | PublicSettings) -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactionFilter())
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("antigravity_proxy")
    # ServerErrorMiddleware re-raises after sending its sanitized response.
    # Uvicorn reports that exception through this separate logger.
    server = logging.getLogger("uvicorn.error")
    server.handlers = [handler]
    server.propagate = False
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(
        settings.log_level if isinstance(settings, PublicSettings) else logging.INFO
    )
    # Uvicorn's default access line includes the full raw path and query string.
    logging.getLogger("uvicorn.access").disabled = True
