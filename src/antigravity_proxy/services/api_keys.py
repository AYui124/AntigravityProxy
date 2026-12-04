import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from antigravity_proxy.db.models import ApiKey, KeyWorkspaceBinding, Request, Response
from antigravity_proxy.security.secrets import new_token
from antigravity_proxy.services.resources import (
    ResourceError,
    ResourceService,
    require_row,
    required_text,
)


class ApiKeyInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    prefix: str
    enabled: bool
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None


class IssuedApiKey(ApiKeyInfo):
    raw_key: str = Field(repr=False)


@dataclass(frozen=True)
class ApiKeyPrincipal:
    id: str
    name: str


def live_key() -> ColumnElement[bool]:
    now = datetime.now(UTC).replace(tzinfo=None)
    return (
        ApiKey.deleted_at.is_(None)
        & ApiKey.enabled.is_(True)
        & or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > now)
    )


async def require_key(db: AsyncSession, key_id: str) -> ApiKey:
    key = await require_row(db, ApiKey, key_id)
    if key.deleted_at is not None:
        raise ResourceError("resource_not_found", 404)
    return key


def _key_digest(salt: str, raw: str) -> str:
    # The secret is a machine-generated 256-bit token.
    return hashlib.sha256((salt + raw).encode()).hexdigest()


class ApiKeyService(ResourceService):
    async def create(self, name: str) -> IssuedApiKey:
        prefix = "agp_" + secrets.token_hex(8)
        raw = prefix + "." + new_token()
        salt = secrets.token_hex(16)
        async with self.writer() as db:
            # Old databases can contain duplicate prefixes. Reserve new ones
            # against every identity, including tombstones, under the writer lock.
            existing = select(ApiKey.id).where(ApiKey.prefix == prefix).limit(1)
            if await db.scalar(existing) is not None:
                raise ResourceError("resource_conflict", 409)
            key = ApiKey(
                name=required_text(name),
                prefix=prefix,
                key_hash=salt + ":" + _key_digest(salt, raw),
            )
            db.add(key)
            await db.flush()
            return IssuedApiKey(
                **ApiKeyInfo.model_validate(key).model_dump(), raw_key=raw
            )

    async def authenticate(self, raw_key: str) -> ApiKeyPrincipal:
        prefix = raw_key.partition(".")[0]
        async with self.writer() as db:
            candidates = await db.scalars(
                select(ApiKey).where(ApiKey.prefix == prefix, live_key())
            )
            for key in candidates:
                salt, _, expected = key.key_hash.partition(":")
                if secrets.compare_digest(expected, _key_digest(salt, raw_key)):
                    key.last_used_at = datetime.now(UTC).replace(tzinfo=None)
                    return ApiKeyPrincipal(key.id, key.name)
        raise ResourceError("invalid_api_key", 401)

    async def list(self) -> list[ApiKeyInfo]:
        async with self.factory() as db:
            rows = await db.scalars(
                select(ApiKey)
                .where(ApiKey.deleted_at.is_(None))
                .order_by(ApiKey.name, ApiKey.id)
            )
            return [ApiKeyInfo.model_validate(row) for row in rows]

    async def get(self, key_id: str) -> ApiKeyInfo:
        async with self.factory() as db:
            return ApiKeyInfo.model_validate(await require_key(db, key_id))

    async def update(
        self, key_id: str, *, name: str | None = None, enabled: bool | None = None
    ) -> ApiKeyInfo:
        async with self.writer() as db:
            row = await require_key(db, key_id)
            if name is not None:
                row.name = required_text(name)
            if enabled is not None:
                row.enabled = enabled
            return ApiKeyInfo.model_validate(row)

    async def set_enabled(self, key_id: str, enabled: bool) -> ApiKeyInfo:
        return await self.update(key_id, enabled=enabled)

    async def delete(self, key_id: str) -> None:
        async with self.writer() as db:
            row = await require_key(db, key_id)
            await db.execute(
                delete(KeyWorkspaceBinding).where(
                    KeyWorkspaceBinding.api_key_id == key_id
                )
            )
            row.deleted_at = datetime.now(UTC).replace(tzinfo=None)
            row.enabled = False
            # A unique, non-verifying sentinel replaces the original salted hash.
            row.key_hash = "!deleted/" + row.id

    async def owned_response(
        self, principal: ApiKeyPrincipal, response_id: str
    ) -> Response:
        async with self.factory() as db:
            response = await db.scalar(
                select(Response)
                .join(Request, Request.id == Response.request_id)
                .join(ApiKey, ApiKey.id == Request.api_key_id)
                .where(
                    Response.id == response_id, ApiKey.id == principal.id, live_key()
                )
            )
            if response is None:
                raise ResourceError("resource_not_found", 404)
            return response
