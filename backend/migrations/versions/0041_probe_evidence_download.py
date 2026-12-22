"""Index probe receipts and audit authorized artifact downloads."""

import sqlalchemy as sa
from alembic import op

revision = "0041_probe_evidence_download"
down_revision = "0040_probe_uplink_receipt"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_probe_receipt_device_command_time", "probe_uplink_receipt",
                    ["device_id", "command_id", "committed_at"])
    op.create_index("ix_probe_receipt_device_time", "probe_uplink_receipt", ["device_id", "committed_at"])
    op.create_table(
        "probe_evidence_download_audit",
        sa.Column("download_id", sa.String(32), primary_key=True),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("command_id", sa.String(), nullable=False),
        sa.Column("artifact_id", sa.String(64), nullable=False),
        sa.Column("principal", sa.String(), nullable=False),
        sa.Column("status", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("probe_evidence_download_audit")
    op.drop_index("ix_probe_receipt_device_time", table_name="probe_uplink_receipt")
    op.drop_index("ix_probe_receipt_device_command_time", table_name="probe_uplink_receipt")
