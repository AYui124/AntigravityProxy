from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, SecretStr

from antigravity_proxy.db import models
from antigravity_proxy.security.secrets import valid_csrf
from antigravity_proxy.services.admin_auth import (
    SESSION_SECONDS,
    AdminAuthService,
    AdminSession,
    AuthError,
)

COOKIE = "__Host-admin_session"


class AuthRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                response = await handler(request)
            except RequestValidationError:
                # FastAPI validation errors can echo secret-bearing inputs.
                raise HTTPException(422, "Invalid authentication request") from None
            except AuthError as exc:
                raise HTTPException(exc.status_code, "Authentication failed") from None
            response.headers["Cache-Control"] = "no-store"
            return response

        return handle


router = APIRouter(prefix="/admin/api", route_class=AuthRoute)


class SetupToken(BaseModel):
    token: SecretStr


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: SecretStr = Field(min_length=1, max_length=1024)


class Bootstrap(SetupToken, Credentials):
    totp_code: SecretStr


class Factor(BaseModel):
    pending_id: SecretStr
    code: SecretStr


def auth_service(request: Request) -> AdminAuthService:
    return request.app.state.admin_auth


Service = Annotated[AdminAuthService, Depends(auth_service)]


async def require_admin(request: Request, service: Service) -> models.AdminSession:
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "Authentication required")
    try:
        session = await service.authenticate(token)
    except AuthError:
        raise HTTPException(401, "Authentication required") from None
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        supplied = request.headers.get("X-CSRF-Token", "")
        if not valid_csrf(token, supplied):
            raise HTTPException(403, "Invalid CSRF token")
    return session


@router.post("/setup/totp")
async def begin_totp(payload: SetupToken, service: Service) -> dict[str, str]:
    enrollment = await service.begin_totp(payload.token.get_secret_value())
    return {
        "secret": enrollment.secret,
        "provisioning_uri": enrollment.provisioning_uri,
    }


@router.post("/setup/complete")
async def bootstrap(payload: Bootstrap, service: Service) -> dict[str, list[str]]:
    codes = await service.bootstrap(
        payload.token.get_secret_value(),
        payload.username,
        payload.password.get_secret_value(),
        payload.totp_code.get_secret_value(),
    )
    return {"recovery_codes": codes}


@router.post("/auth/login")
async def login(payload: Credentials, service: Service) -> dict[str, str]:
    pending = await service.login_password(
        payload.username, payload.password.get_secret_value()
    )
    return {"pending_id": pending.pending_id}


def _set_session(response: Response, session: AdminSession) -> dict[str, str]:
    response.set_cookie(
        COOKIE,
        session.token,
        max_age=SESSION_SECONDS,
        secure=True,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return {"csrf_token": session.csrf_token}


@router.post("/auth/totp")
async def totp(
    payload: Factor, service: Service, request: Request, response: Response
) -> dict[str, str]:
    session = await service.complete_totp(
        payload.pending_id.get_secret_value(),
        payload.code.get_secret_value(),
        previous_token=request.cookies.get(COOKIE),
        supplied_csrf=request.headers.get("X-CSRF-Token", ""),
    )
    return _set_session(response, session)


@router.post("/auth/recovery")
async def recovery(
    payload: Factor, service: Service, request: Request, response: Response
) -> dict[str, str]:
    session = await service.consume_recovery_code(
        payload.pending_id.get_secret_value(),
        payload.code.get_secret_value(),
        previous_token=request.cookies.get(COOKIE),
        supplied_csrf=request.headers.get("X-CSRF-Token", ""),
    )
    return _set_session(response, session)


@router.post("/auth/logout", status_code=204, dependencies=[Depends(require_admin)])
async def logout(request: Request, service: Service, response: Response) -> None:
    await service.logout(request.cookies[COOKIE])
    response.delete_cookie(
        COOKIE, path="/", secure=True, httponly=True, samesite="strict"
    )
