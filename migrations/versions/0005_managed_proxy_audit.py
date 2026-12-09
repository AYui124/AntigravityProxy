"""Store fixed-field managed proxy audit events."""

import sqlalchemy as sa
from alembic import op

revision = "0005_managed_proxy_audit"
down_revision = "0004_cli_entrypoint"
branch_labels = None
depends_on = None


def upgrade() -> None:
    action = sa.Enum(
        "config_update",
        "password_set",
        "password_cleared",
        "upstream_test",
        "enable",
        "disable",
        "retry",
        "auto_restore",
        "fail_closed",
        name="proxy_action",
        create_constraint=True,
    )
    outcome = sa.Enum(
        "success", "failure", name="proxy_outcome", create_constraint=True
    )
    code = sa.Enum(
        "proxy_disabled",
        "proxy_configuration_error",
        "proxy_secret_unavailable",
        "proxy_privilege_required",
        "proxy_helper_invalid",
        "proxy_upstream_unreachable",
        "proxy_tun_failed",
        "proxy_route_failed",
        "proxy_dns_failed",
        "proxy_google_probe_failed",
        "proxy_lost",
        name="proxy_error_code",
        create_constraint=True,
    )
    op.create_table(
        "proxy_audit_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("action", action, nullable=False),
        sa.Column("outcome", outcome, nullable=False),
        sa.Column("changed_fields", sa.JSON(), nullable=False),
        sa.Column("error_code", code),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    # SQLite CHECK constraints cannot query json_each to validate array elements.
    for operation in ("INSERT", "UPDATE"):
        op.execute(f"""
            CREATE TRIGGER proxy_audit_fields_{operation.lower()}
            BEFORE {operation} ON proxy_audit_events
            WHEN NOT json_valid(NEW.changed_fields)
                OR json_type(NEW.changed_fields) <> 'array'
                OR EXISTS (
                    SELECT 1 FROM json_each(NEW.changed_fields)
                    WHERE type <> 'text' OR value NOT IN (
                        'enabled', 'upstream_host', 'upstream_port', 'username',
                        'remote_dns_url', 'probe_url', 'probe_interval_seconds',
                        'connect_timeout_seconds', 'probe_timeout_seconds'
                    )
                )
            BEGIN
                SELECT RAISE(ABORT, 'Invalid proxy audit fields');
            END
        """)


def downgrade() -> None:
    op.drop_table("proxy_audit_events")
