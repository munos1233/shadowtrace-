"""补齐文件活动来源计数、历史补算进度，并保留旧案件行。"""

import sqlalchemy as sa
from alembic import op

revision = "0080_file_activity_evidence"
down_revision = "0079_shadow_coverage"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "probe_file_activity_case",
        sa.Column("source_object_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.execute(
        """
        UPDATE probe_file_activity_case
        SET source_object_count = COALESCE(jsonb_array_length(source_object_ids), 0)
        """
    )
    op.create_table(
        "probe_file_activity_backfill",
        sa.Column("source_tenant_id", sa.String(), primary_key=True),
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("algorithm_version", sa.String(length=64), primary_key=True),
        sa.Column("cursor_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor_observation_id", sa.String(), nullable=True),
        sa.Column("processed_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "state",
            sa.String(length=32),
            server_default=sa.text("'running'"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )


def downgrade():
    op.drop_table("probe_file_activity_backfill")
    op.drop_column("probe_file_activity_case", "source_object_count")
