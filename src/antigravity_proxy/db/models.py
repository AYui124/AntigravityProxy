from datetime import datetime
from typing import Any, get_args
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Enum,
    ForeignKey,
    Index,
    UniqueConstraint,
    false,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from antigravity_proxy.db.base import Base
from antigravity_proxy.managed_proxy.types import (
    ProxyAuditAction,
    ProxyAuditOutcome,
    ProxyErrorCode,
)


class Identified:
    id: Mapped[str] = mapped_column(primary_key=True, default=lambda: str(uuid4()))


class Timestamped:
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )


class Administrator(Identified, Timestamped, Base):
    __tablename__ = "administrators"

    username: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str | None]


class TotpEnrollment(Base):
    __tablename__ = "totp_enrollments"

    admin_id: Mapped[str] = mapped_column(
        ForeignKey("administrators.id"), primary_key=True
    )
    secret_ciphertext: Mapped[bytes]
    confirmed_at: Mapped[datetime | None]
    last_used_step: Mapped[int | None]


class RecoveryCode(Identified, Base):
    __tablename__ = "recovery_codes"

    admin_id: Mapped[str] = mapped_column(ForeignKey("administrators.id"), index=True)
    code_hash: Mapped[str]
    used_at: Mapped[datetime | None]


class AdminSession(Identified, Timestamped, Base):
    __tablename__ = "admin_sessions"

    admin_id: Mapped[str] = mapped_column(ForeignKey("administrators.id"), index=True)
    token_hash: Mapped[str] = mapped_column(unique=True)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]


class AuthAuditEvent(Timestamped, Base):
    __tablename__ = "auth_audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    action: Mapped[str]
    outcome: Mapped[str]


class ProxyAuditEvent(Timestamped, Base):
    __tablename__ = "proxy_audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    action: Mapped[str] = mapped_column(
        Enum(*get_args(ProxyAuditAction), name="proxy_action", create_constraint=True)
    )
    outcome: Mapped[str] = mapped_column(
        Enum(*get_args(ProxyAuditOutcome), name="proxy_outcome", create_constraint=True)
    )
    changed_fields: Mapped[list[str]] = mapped_column(JSON)
    error_code: Mapped[str | None] = mapped_column(
        Enum(*get_args(ProxyErrorCode), name="proxy_error_code", create_constraint=True)
    )


class ApiKey(Identified, Timestamped, Base):
    __tablename__ = "api_keys"

    name: Mapped[str]
    prefix: Mapped[str] = mapped_column(index=True)
    key_hash: Mapped[str] = mapped_column(unique=True)
    deleted_at: Mapped[datetime | None]
    enabled: Mapped[bool] = mapped_column(default=True)
    expires_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]


class Workspace(Identified, Timestamped, Base):
    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(unique=True)
    path: Mapped[str] = mapped_column(unique=True)
    enabled: Mapped[bool] = mapped_column(default=True)


class KeyWorkspaceBinding(Base):
    __tablename__ = "key_workspace_bindings"
    __table_args__ = (
        Index(
            "uq_key_workspace_default",
            "api_key_id",
            unique=True,
            sqlite_where=text("is_default"),
        ),
    )

    api_key_id: Mapped[str] = mapped_column(ForeignKey("api_keys.id"), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id"), primary_key=True
    )
    is_default: Mapped[bool] = mapped_column(server_default=false())


class ModelAlias(Identified, Base):
    __tablename__ = "model_aliases"

    alias: Mapped[str] = mapped_column(unique=True)
    target_model: Mapped[str]
    default_effort: Mapped[str | None]
    enabled: Mapped[bool] = mapped_column(default=True)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)


class Request(Identified, Timestamped, Base):
    __tablename__ = "requests"

    api_key_id: Mapped[str | None] = mapped_column(
        ForeignKey("api_keys.id"), index=True
    )
    workspace_id: Mapped[str | None] = mapped_column(ForeignKey("workspaces.id"))
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    protocol: Mapped[str]
    model: Mapped[str | None]
    status: Mapped[str]
    error: Mapped[str | None]
    completed_at: Mapped[datetime | None]


class Task(Identified, Timestamped, Base):
    __tablename__ = "tasks"

    request_id: Mapped[str] = mapped_column(ForeignKey("requests.id"), index=True)
    status: Mapped[str]
    background: Mapped[bool] = mapped_column(server_default=false())
    terminal_event: Mapped[dict[str, Any] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    error: Mapped[str | None]


class Response(Identified, Timestamped, Base):
    __tablename__ = "responses"

    request_id: Mapped[str] = mapped_column(ForeignKey("requests.id"), index=True)
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("responses.id"), index=True
    )
    status: Mapped[str]
    model: Mapped[str]


class ContentItem(Identified, Base):
    __tablename__ = "content_items"
    __table_args__ = (UniqueConstraint("response_id", "position"),)

    response_id: Mapped[str] = mapped_column(ForeignKey("responses.id"))
    position: Mapped[int]
    kind: Mapped[str]
    role: Mapped[str | None]
    content: Mapped[Any] = mapped_column(JSON, nullable=False)


class ToolEvent(Identified, Timestamped, Base):
    __tablename__ = "tool_events"

    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    call_id: Mapped[str | None]
    tool_name: Mapped[str]
    kind: Mapped[str]
    payload: Mapped[Any] = mapped_column(JSON, nullable=False)


class Attachment(Identified, Timestamped, Base):
    __tablename__ = "attachments"

    request_id: Mapped[str] = mapped_column(ForeignKey("requests.id"), index=True)
    content_item_id: Mapped[str | None] = mapped_column(ForeignKey("content_items.id"))
    filename: Mapped[str]
    media_type: Mapped[str]
    path: Mapped[str]
    size_bytes: Mapped[int]


class TokenUsage(Base):
    __tablename__ = "token_usage"

    request_id: Mapped[str] = mapped_column(ForeignKey("requests.id"), primary_key=True)
    input_tokens: Mapped[int]
    output_tokens: Mapped[int]
    thinking_tokens: Mapped[int | None]
    cache_read_tokens: Mapped[int | None]
    total_tokens: Mapped[int | None]
    latency_ms: Mapped[int | None]
    upstream_usage: Mapped[dict[str, Any] | None] = mapped_column(
        JSON(none_as_null=True)
    )


class UsageRollup(Identified, Base):
    __tablename__ = "usage_rollups"
    __table_args__ = (
        UniqueConstraint(
            "period", "bucket_start", "api_key_id", "protocol", "model", "status"
        ),
    )

    period: Mapped[str]
    bucket_start: Mapped[datetime]
    api_key_id: Mapped[str] = mapped_column(ForeignKey("api_keys.id"))
    protocol: Mapped[str]
    model: Mapped[str]
    status: Mapped[str]
    request_count: Mapped[int]
    input_tokens: Mapped[int]
    output_tokens: Mapped[int]
    thinking_tokens: Mapped[int] = mapped_column(server_default="0")
    cache_read_tokens: Mapped[int] = mapped_column(server_default="0")
    total_tokens: Mapped[int] = mapped_column(server_default="0")
    total_latency_ms: Mapped[int] = mapped_column(server_default="0")
    latency_sample_count: Mapped[int] = mapped_column(server_default="0")


class CliInstallation(Identified, Timestamped, Base):
    __tablename__ = "cli_installations"

    executable_path: Mapped[str | None]
    entrypoint_path: Mapped[str | None]
    version: Mapped[str | None]
    status: Mapped[str]


class CliHealthSnapshot(Identified, Timestamped, Base):
    __tablename__ = "cli_health_snapshots"

    installation_id: Mapped[str] = mapped_column(ForeignKey("cli_installations.id"))
    status: Mapped[str]
    details: Mapped[Any] = mapped_column(JSON, nullable=False)


class CliQuotaSnapshot(Identified, Timestamped, Base):
    __tablename__ = "cli_quota_snapshots"

    installation_id: Mapped[str] = mapped_column(ForeignKey("cli_installations.id"))
    details: Mapped[Any] = mapped_column(JSON, nullable=False)
