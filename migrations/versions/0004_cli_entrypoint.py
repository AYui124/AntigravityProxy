"""Retain the selected CLI entry point alongside the resolved executable."""

import sqlalchemy as sa
from alembic import op

revision = "0004_cli_entrypoint"
down_revision = "0003_key_tombstones"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cli_installations", sa.Column("entrypoint_path", sa.String(), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("cli_installations", "entrypoint_path")
