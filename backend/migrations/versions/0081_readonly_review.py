"""增加高风险弱归因事件的只读复核计划表。"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0081_readonly_review"
down_revision = "0080_file_activity_evidence"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "probe_readonly_review",
        sa.Column("review_id", sa.String(), primary_key=True),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column(
            "event_id",
            sa.String(),
            sa.ForeignKey("security_event.event_id"),
            nullable=False,
        ),
        sa.Column("object_key", sa.String(), nullable=False),
        sa.Column("purpose", sa.String(), nullable=False),
        sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("snapshot", JSONB(), nullable=False),
        sa.Column("assessment", JSONB(), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.UniqueConstraint(
            "source_tenant_id",
            "device_id",
            "object_key",
            "purpose",
            "evidence_fingerprint",
            name="uq_probe_readonly_review_work",
        ),
    )
    op.create_index(
        "ix_probe_readonly_review_event",
        "probe_readonly_review",
        ["event_id", "version"],
    )


def downgrade():
    op.drop_index("ix_probe_readonly_review_event", table_name="probe_readonly_review")
    op.drop_table("probe_readonly_review")
