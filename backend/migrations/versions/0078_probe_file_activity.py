"""持久化不依赖可信 PID 的文件活动案件。"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0078_probe_file_activity"
down_revision = "0077_privilege_proof"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "probe_file_activity_case",
        sa.Column("activity_id", sa.String(), primary_key=True),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("boot_id", sa.String(), nullable=True),
        sa.Column("directory", sa.String(length=512), nullable=False),
        sa.Column("identity_key", sa.String(length=64), nullable=False),
        sa.Column("publication_version", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observation_count", sa.Integer(), nullable=False),
        sa.Column("object_count", sa.Integer(), nullable=False),
        sa.Column("object_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("observation_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("source_object_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("writer", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("assessment", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("evidence_truncated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("state", sa.String(length=32), nullable=False, server_default=sa.text("'active'")),
        sa.Column("withdrawal_reason", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("identity_key", name="uq_probe_file_activity_identity"),
    )
    op.create_index(
        "ix_probe_file_activity_scope",
        "probe_file_activity_case",
        ["source_tenant_id", "device_id", "last_seen"],
    )
    op.create_index(
        "ix_probe_file_activity_directory",
        "probe_file_activity_case",
        ["source_tenant_id", "device_id", "directory"],
    )


def downgrade():
    op.drop_index("ix_probe_file_activity_directory", table_name="probe_file_activity_case")
    op.drop_index("ix_probe_file_activity_scope", table_name="probe_file_activity_case")
    op.drop_table("probe_file_activity_case")

