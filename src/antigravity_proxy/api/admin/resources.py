from typing import Any, ClassVar

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, ValidationInfo, field_validator

from antigravity_proxy.api.admin.auth import require_admin


def resource_router() -> APIRouter:
    return APIRouter(
        prefix="/admin/api",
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
