from collections.abc import Callable, Coroutine
from typing import Any, ClassVar

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, ValidationInfo, field_validator

from antigravity_proxy.api.admin.auth import require_admin
from antigravity_proxy.services.resources import ResourceError


class ResourceRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                response = await handler(request)
            except ResourceError as exc:
                raise HTTPException(exc.status_code, exc.code) from None
            except RequestValidationError:
                # Validation details can include the full submitted input.
                raise HTTPException(422, "invalid_parameter") from None
            response.headers["Cache-Control"] = "no-store"
            return response

        return handle


def resource_router() -> APIRouter:
    return APIRouter(
        prefix="/admin/api",
        route_class=ResourceRoute,
        dependencies=[Depends(require_admin)],
    )


class ResourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    nullable: ClassVar[frozenset[str]] = frozenset()

    @field_validator("*", mode="before")
    @classmethod
    def validate_supplied_value(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None and info.field_name not in cls.nullable:
            raise ValueError("An explicitly supplied value is required")
        return value
