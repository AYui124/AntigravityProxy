"""Assign an opaque credential binding to this data directory."""

from pathlib import Path

import sqlalchemy as sa
from alembic import op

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
    database = op.get_bind().engine.url.database
    if database is None or database == ":memory:":
        return
    binding = CredentialBinding.new(data_dir_fingerprint(Path(database).parent))
    op.execute(
        sa.text("""
        INSERT INTO system_settings (key, value)
        VALUES ('managed_proxy.installation', :binding)
        ON CONFLICT (key) DO NOTHING
        """).bindparams(binding=binding.model_dump_json())
    )


def downgrade() -> None:
    # 0006 ignores this opaque SystemSetting. Retain the binding so re-upgrade
    # can continue using the same native keyring item in the same directory.
    pass
