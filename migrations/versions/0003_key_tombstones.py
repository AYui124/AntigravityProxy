"""Preserve deleted API key identities for request and rollup attribution."""

import sqlalchemy as sa
from alembic import op

revision = "0003_key_tombstones"
down_revision = "0002_auth_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("api_keys", sa.Column("deleted_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("api_keys", "deleted_at")
