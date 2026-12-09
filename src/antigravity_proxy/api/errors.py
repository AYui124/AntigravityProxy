"""Public error vocabulary shared by the services and HTTP boundary."""

from http import HTTPStatus
from typing import get_args

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from antigravity_proxy.managed_proxy.types import ProxyErrorCode

_MESSAGES = {
    **{code: "Managed proxy unavailable." for code in get_args(ProxyErrorCode)},
    "authentication_failed": "Authentication failed.",
    "authentication_required": "Authentication required.",
    "invalid_csrf": "Invalid CSRF token.",
    "invalid_api_key": "Invalid API key.",
    "invalid_parameter": "Invalid request parameter.",
    "invalid_effort": "Invalid effort.",
    "invalid_settings": "Invalid settings.",
    "model_unavailable": "Model unavailable.",
    "workspace_denied": "Workspace access denied.",
    "resource_not_found": "Resource not found.",
    "resource_conflict": "Resource conflict.",
    "payload_too_large": "Request body too large.",
    "bad_request": "Bad request.",
}


class DomainError(Exception):
    def __init__(self, code: str, status_code: int):
        self.code = code if code in _MESSAGES else "request_failed"
        self.status_code = status_code
        super().__init__(self.code)


def error_response(
    status: int, code: str, message: str, request_id: str
) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": message, "request_id": request_id}},
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


def domain_response(exc: DomainError, request_id: str) -> JSONResponse:
    return error_response(
        exc.status_code,
        exc.code,
        _MESSAGES.get(exc.code, "Request failed."),
        request_id,
    )


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(Exception)
    async def internal(request: Request, exc: Exception) -> JSONResponse:
        # Starlette sends this response outside the user middleware stack.
        request_id = request.state.request_id
        response = error_response(
            500, "internal_server_error", "Internal server error.", request_id
        )
        response.headers["X-Request-ID"] = request_id
        return response

    @app.exception_handler(DomainError)
    async def domain(request: Request, exc: DomainError) -> JSONResponse:
        return domain_response(exc, request.state.request_id)

    @app.exception_handler(RequestValidationError)
    async def validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        return domain_response(
            DomainError("invalid_parameter", 422), request.state.request_id
        )

    @app.exception_handler(HTTPException)
    async def http(request: Request, exc: HTTPException) -> JSONResponse:
        try:
            status = HTTPStatus(exc.status_code)
            code, message = status.name.lower(), status.phrase
        except ValueError:
            code, message = "http_error", "Request failed."
        response = error_response(
            exc.status_code, code, message, request.state.request_id
        )
        if exc.status_code == 405 and exc.headers:
            # Only known methods may leave the exception boundary.
            allow = exc.headers.get("Allow", "").split(", ")
            if all(
                m
                in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}
                for m in allow
            ):
                response.headers["Allow"] = ", ".join(allow)
        return response
