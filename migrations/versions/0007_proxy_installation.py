"""Assign a stable credential namespace and record legacy eligibility."""

from uuid import uuid4

import sqlalchemy as sa
from alembic import op

revision = "0007_proxy_installation"
down_revision = "0006_task_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        sa.text("""
        INSERT INTO system_settings (key, value)
        VALUES ('managed_proxy.installation', json_object('id', :identity,
            'legacy_candidate', json(CASE WHEN EXISTS (
                SELECT 1 FROM system_settings
                WHERE key = 'managed_proxy.pending_password' OR (
                    key = 'managed_proxy.config' AND
                    json_extract(CASE WHEN json_valid(value) THEN value END,
                                 '$.password_secret_ref') = 'managed-proxy-upstream'
                )
            ) THEN 'true' ELSE 'false' END)))
        ON CONFLICT (key) DO NOTHING
    """).bindparams(identity=uuid4().hex)
    )


def downgrade() -> None:
    op.execute("DELETE FROM system_settings WHERE key = 'managed_proxy.installation'")
