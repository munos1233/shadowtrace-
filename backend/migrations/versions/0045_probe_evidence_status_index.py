"""Index evidence download history by device and command."""

from alembic import op

revision = "0045_probe_evidence_status_index"
down_revision = "0044_probe_timeline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_probe_evidence_audit_device_command",
        "probe_evidence_download_audit",
        ["device_id", "command_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_probe_evidence_audit_device_command",
        table_name="probe_evidence_download_audit",
    )
