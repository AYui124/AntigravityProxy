from collections.abc import Callable, Collection
from dataclasses import dataclass
from types import EllipsisType
from typing import Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db.models import ModelAlias
from antigravity_proxy.services.resources import (
    ResourceError,
    ResourceService,
    require_row,
    required_text,
)


@dataclass(frozen=True)
class ResolvedModel:
    alias: str
    target_model: str
    effort: str | None


def _effort(value: str | None) -> str | None:
    if value is not None and value not in {
        "none",
        "minimal",
        "low",
        "medium",
        "high",
        "xhigh",
    }:
        raise ResourceError("invalid_effort", 422)
    return value


class ModelAliasService(ResourceService):
    def __init__(
        self,
        factory: async_sessionmaker[AsyncSession],
        available_models: Collection[str] | Callable[[], Collection[str] | None] = (),
    ):
        super().__init__(factory)
        self.available_models = available_models

    def target_status(self, target: str) -> Literal["unknown", "available", "abnormal"]:
        catalog = (
            self.available_models()
            if callable(self.available_models)
            else self.available_models
        )
        if catalog is None:
            return "unknown"
        return "available" if target in catalog else "abnormal"

    def _target(self, target_model: str) -> str:
        target = required_text(target_model)
        if self.target_status(target) != "available":
            raise ResourceError("model_unavailable", 404)
        return target

    async def create(
        self,
        alias: str,
        target_model: str,
        default_effort: str | None = None,
        enabled: bool = True,
    ) -> ModelAlias:
        async with self.writer() as db:
            row = ModelAlias(
                alias=required_text(alias),
                target_model=self._target(target_model),
                default_effort=_effort(default_effort),
                enabled=enabled,
            )
            db.add(row)
            await db.flush()
            return row

    async def list(self) -> list[ModelAlias]:
        async with self.factory() as db:
            return list(await db.scalars(select(ModelAlias).order_by(ModelAlias.alias)))

    async def get(self, alias_id: str) -> ModelAlias:
        async with self.factory() as db:
            return await require_row(db, ModelAlias, alias_id)

    async def update(
        self,
        alias_id: str,
        *,
        alias: str | None = None,
        target_model: str | None = None,
        default_effort: str | None | EllipsisType = ...,
        enabled: bool | None = None,
    ) -> ModelAlias:
        async with self.writer() as db:
            row = await require_row(db, ModelAlias, alias_id)
            if alias is not None:
                row.alias = required_text(alias)
            if target_model is not None:
                row.target_model = self._target(target_model)
            elif enabled is True:
                self._target(row.target_model)
            if default_effort is not ...:
                row.default_effort = _effort(default_effort)
            if enabled is not None:
                row.enabled = enabled
            return row

    async def delete(self, alias_id: str) -> None:
        async with self.writer() as db:
            await db.delete(await require_row(db, ModelAlias, alias_id))

    async def resolve(self, alias: str, effort: str | None = None) -> ResolvedModel:
        async with self.factory() as db:
            row = await db.scalar(
                select(ModelAlias).where(
                    ModelAlias.alias == alias, ModelAlias.enabled.is_(True)
                )
            )
            if row is None:
                raise ResourceError("model_unavailable", 404)
            return ResolvedModel(
                row.alias,
                self._target(row.target_model),
                _effort(effort if effort is not None else row.default_effort),
            )
