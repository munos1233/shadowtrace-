"""Drop probe-only tables, columns, and indexes from the core schema.

Revision ID: 0070_drop_probe_adaptation
Revises: 0069_investigation_queue
"""

from __future__ import annotations

from alembic import op

revision = "0070_drop_probe_adaptation"
down_revision = "0069_investigation_queue"
branch_labels = None
depends_on = None

_TABLES = (
    "probe_incident_review",
    "probe_pending_correlation",
    "probe_incident",
    "probe_delivery_health",
    "probe_signature_archive",
    "probe_evidence_review",
    "probe_observation",
    "probe_evidence_download_audit",
    "probe_uplink_receipt",
)

_INDEXES = (
    "ix_probe_collector_gaps",
    "ix_probe_ransomware_window",
    "ix_probe_command_pair",
    "ix_probe_ready_age",
    "uq_disposition_outbox_probe_command",
    "ix_disposition_outbox_probe_queue",
    "ix_disposition_outbox_probe_timeout",
    "ix_probe_mapping_source",
    "ix_probe_fact_link",
    "ix_probe_file_path",
)

_OUTBOX_COLUMNS = (
    "probe_command_id",
    "probe_device_id",
    "probe_dispatch_state",
    "probe_command_body",
    "probe_claimed_at",
)


def upgrade() -> None:
    for name in _INDEXES:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    for column in _OUTBOX_COLUMNS:
        op.execute(f"ALTER TABLE disposition_outbox DROP COLUMN IF EXISTS {column}")
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")


def downgrade() -> None:
    raise RuntimeError("0070_drop_probe_adaptation cannot restore probe tables")
