"""Keep the disconnect policy for queued and running tasks."""

import sqlalchemy as sa
from alembic import op

revision = "0006_task_lifecycle"
down_revision = "0005_managed_proxy_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column(
            "background", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.add_column("tasks", sa.Column("terminal_event", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("tasks", "terminal_event")
    op.drop_column("tasks", "background")
