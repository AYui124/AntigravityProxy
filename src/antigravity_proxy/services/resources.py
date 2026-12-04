"""Common transaction and error conventions for administrative resources."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db.base import Base


class ResourceError(Exception):
    def __init__(self, code: str, status_code: int):
        self.code = code
        self.status_code = status_code
        super().__init__(code)


def required_text(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ResourceError("invalid_parameter", 422)
    return value.strip()


async def require_row[T: Base](db: AsyncSession, kind: type[T], identity: str) -> T:
    row = await db.get(kind, identity)
    if row is None:
        raise ResourceError("resource_not_found", 404)
    return row


class ResourceService:
    def __init__(self, factory: async_sessionmaker[AsyncSession]):
        self.factory = factory

    @asynccontextmanager
    async def writer(self) -> AsyncIterator[AsyncSession]:
        try:
            async with self.factory.begin() as db:
                # Serialize read/modify/write decisions across SQLite connections.
                await db.execute(text("BEGIN IMMEDIATE"))
                yield db
        except IntegrityError:
            raise ResourceError("resource_conflict", 409) from None
