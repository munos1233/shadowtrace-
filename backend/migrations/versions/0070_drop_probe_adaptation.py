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
    # 旧版含设备证据的库必须先单独归档和转换。检查与移除同事务持锁，避免并发插入。
    tables = ", ".join((*_TABLES, "disposition_outbox"))
    op.execute(f"LOCK TABLE {tables} IN ACCESS EXCLUSIVE MODE")
    occupied = [f"EXISTS (SELECT FROM {table})" for table in _TABLES]
    fields = " OR ".join(f"{col} IS NOT NULL" for col in _OUTBOX_COLUMNS)
    occupied.append(f"EXISTS (SELECT FROM disposition_outbox WHERE {fields})")
    op.execute(f"""
        DO $$ BEGIN
          IF {" OR ".join(occupied)} THEN
            RAISE EXCEPTION 'CORE_LEGACY_EVIDENCE: archive and convert legacy device data before migration';
          END IF;
        END $$;
    """)
    for name in _INDEXES:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    for column in _OUTBOX_COLUMNS:
        op.execute(f"ALTER TABLE disposition_outbox DROP COLUMN IF EXISTS {column}")
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table}")


def downgrade() -> None:
    raise RuntimeError("0070_drop_probe_adaptation cannot restore probe tables")
