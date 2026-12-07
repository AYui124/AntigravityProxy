from typing import get_args

from sqlalchemy.ext.asyncio import AsyncSession

from antigravity_proxy.db.models import ProxyAuditEvent
from antigravity_proxy.managed_proxy.types import (
    CONFIG_FIELDS,
    ProxyAuditAction,
    ProxyAuditOutcome,
    ProxyErrorCode,
)
from antigravity_proxy.services.resources import ResourceService


def add_event(
    db: AsyncSession,
    action: ProxyAuditAction,
    outcome: ProxyAuditOutcome,
    changed_fields: tuple[str, ...] = (),
    error_code: ProxyErrorCode | None = None,
) -> None:
    if (
        action not in get_args(ProxyAuditAction)
        or outcome not in get_args(ProxyAuditOutcome)
        or (error_code is not None and error_code not in get_args(ProxyErrorCode))
        or not isinstance(changed_fields, tuple)
        or any(field not in CONFIG_FIELDS for field in changed_fields)
    ):
        raise ValueError("Invalid proxy audit event")
    db.add(
        ProxyAuditEvent(
            action=action,
            outcome=outcome,
            changed_fields=sorted(set(changed_fields)),
            error_code=error_code,
        )
    )


class ProxyAudit(ResourceService):
    async def record(
        self,
        action: ProxyAuditAction,
        outcome: ProxyAuditOutcome,
        changed_fields: tuple[str, ...] = (),
        error_code: ProxyErrorCode | None = None,
    ) -> None:
        async with self.writer() as db:
            add_event(db, action, outcome, changed_fields, error_code)
