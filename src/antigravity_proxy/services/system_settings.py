from collections.abc import Mapping, Sequence
from ipaddress import ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db.models import SystemSetting
from antigravity_proxy.services.resources import ResourceError, ResourceService


class PublicSettings(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    global_concurrency: int = Field(default=3, gt=0)
    queue_timeout_seconds: int = Field(default=600, gt=0)
    probe_interval_seconds: int = Field(default=900, gt=0)
    retention_days: int = Field(default=30, gt=0)
    trusted_proxies: list[str] = Field(default_factory=list)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @field_validator("trusted_proxies")
    @classmethod
    def validate_proxies(cls, values: list[str]) -> list[str]:
        for value in values:
            ip_network(value)
        return values


class SystemSettingsService(ResourceService):
    def __init__(
        self,
        factory: async_sessionmaker[AsyncSession],
        trusted_proxies: Sequence[str] = (),
    ):
        super().__init__(factory)
        self.trusted_proxies = list(trusted_proxies)

    async def _stored(self, db: AsyncSession) -> dict[str, object]:
        rows = await db.scalars(
            select(SystemSetting).where(
                SystemSetting.key.in_(PublicSettings.model_fields)
            )
        )
        return {row.key: row.value for row in rows}

    def _validate(self, values: dict[str, object]) -> PublicSettings:
        try:
            return PublicSettings.model_validate(
                {"trusted_proxies": self.trusted_proxies} | values
            )
        except ValidationError:
            raise ResourceError("invalid_settings", 422) from None

    async def get(self) -> PublicSettings:
        async with self.factory() as db:
            stored = await self._stored(db)
        if stored.keys() == PublicSettings.model_fields.keys():
            return self._validate(stored)
        # First access (or a new public setting) materializes the missing defaults.
        return await self.update({})

    async def update(self, patch: Mapping[str, object]) -> PublicSettings:
        if set(patch).difference(PublicSettings.model_fields):
            raise ResourceError("invalid_settings", 422)
        async with self.writer() as db:
            stored = await self._stored(db)
            settings = self._validate(stored | dict(patch))
            for key in (
                PublicSettings.model_fields.keys() - stored.keys()
            ) | patch.keys():
                stmt = insert(SystemSetting).values(
                    key=key, value=getattr(settings, key)
                )
                await db.execute(
                    stmt.on_conflict_do_update(
                        index_elements=[SystemSetting.key],
                        set_={"value": stmt.excluded.value},
                    )
                )
            return settings
