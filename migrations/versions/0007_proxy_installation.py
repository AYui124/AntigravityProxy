"""Assign an opaque credential binding to this data directory."""

import sqlalchemy as sa
from alembic import op

from antigravity_proxy.db.session import sqlite_database_identity
from antigravity_proxy.managed_proxy.credentials import (
    CredentialBinding,
    data_dir_fingerprint,
)

revision = "0007_proxy_installation"
down_revision = "0006_task_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Offline SQL has no physical destination yet. Runtime initialization will
    # create the binding when the application opens the migrated database.
    if op.get_context().as_sql:
        return
    connection = op.get_bind()
    database = connection.engine.url.database
    if database is None or database == ":memory:":
        return
    identity = sqlite_database_identity(connection)
    binding = CredentialBinding.new(data_dir_fingerprint(identity.path.parent))
    inserted = connection.execute(
        sa.text("""
        INSERT INTO system_settings (key, value)
        VALUES ('managed_proxy.installation', :binding)
        ON CONFLICT (key) DO NOTHING
        """).bindparams(binding=binding.model_dump_json())
    )
    if inserted.rowcount:
        op.execute(
            sa.text("""
        INSERT INTO system_settings (key, value)
        SELECT 'managed_proxy.credential_repair_required', 'true'
        WHERE EXISTS (
            SELECT 1 FROM system_settings
            WHERE key = 'managed_proxy.pending_password'
            OR (
                key = 'managed_proxy.transition'
                AND json_extract(CASE WHEN json_valid(value) THEN value END,
                                 '$.password_action') IN ('set', 'clear')
            )
            OR (
                key = 'managed_proxy.config'
                AND json_extract(CASE WHEN json_valid(value) THEN value END,
                                 '$.password_secret_ref') = 'managed-proxy-upstream'
            )
        )
        ON CONFLICT (key) DO NOTHING
        """)
        )


def downgrade() -> None:
    # 0006 ignores this opaque SystemSetting. Retain the binding so re-upgrade
    # can continue using the same native keyring item in the same directory.
    pass
