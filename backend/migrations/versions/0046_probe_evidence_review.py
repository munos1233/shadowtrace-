"""Append-only evidence review snapshots for manual probe investigations."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0046_probe_evidence_review"
down_revision = "0045_probe_evidence_status_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_evidence_review",
        sa.Column(
            "event_id", sa.String(), sa.ForeignKey("security_event.event_id"), primary_key=True
        ),
        sa.Column("revision", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("principal", sa.String(), nullable=False),
        sa.Column("snapshot", JSONB(), nullable=False),
        sa.Column("assessment", JSONB(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )


def downgrade() -> None:
    op.drop_table("probe_evidence_review")
