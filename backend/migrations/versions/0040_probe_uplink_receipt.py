"""Store device receipts atomically with disposition writeback.

Revision ID: 0040_probe_uplink_receipt
Revises: 0039_graph_resume_intent
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0040_probe_uplink_receipt"
down_revision = "0039_graph_resume_intent"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_uplink_receipt",
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("delivery_id", sa.String(length=64), primary_key=True),
        sa.Column("command_id", sa.String(), nullable=False),
        sa.Column("receipt", JSONB(), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("probe_uplink_receipt")
