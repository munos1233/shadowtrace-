"""调查义务合并与只读研判领取字段。"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0084_investigation_closure"
down_revision = "0083_telemetry_board_columns"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("probe_readonly_review", sa.Column("claim_owner", sa.String(), nullable=True))
    op.add_column(
        "probe_readonly_review",
        sa.Column("claim_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "probe_investigation_group",
        sa.Column("group_id", sa.String(), primary_key=True),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("boot_id", sa.String(), nullable=False),
        sa.Column("batch_key", sa.String(), nullable=False),
        sa.Column("primary_event_id", sa.String(), nullable=False),
        sa.Column("member_event_ids", JSONB(), nullable=False),
        sa.Column("object_ids", JSONB(), nullable=False),
        sa.Column("split", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_probe_investigation_group_scope",
        "probe_investigation_group",
        ["source_tenant_id", "device_id", "boot_id"],
    )
    op.create_index(
        "ix_probe_investigation_group_primary",
        "probe_investigation_group",
        ["primary_event_id"],
    )


def downgrade():
    op.drop_index("ix_probe_investigation_group_primary", table_name="probe_investigation_group")
    op.drop_index("ix_probe_investigation_group_scope", table_name="probe_investigation_group")
    op.drop_table("probe_investigation_group")
    op.drop_column("probe_readonly_review", "claim_expires_at")
    op.drop_column("probe_readonly_review", "claim_owner")
