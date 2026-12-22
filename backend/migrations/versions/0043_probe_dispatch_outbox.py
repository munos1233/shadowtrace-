"""Persist approved probe command claims on disposition outboxes."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0043_probe_dispatch_outbox"
down_revision = "0042_probe_observation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "disposition_outbox"
    op.add_column(table, sa.Column("probe_command_id", sa.String(128)))
    op.add_column(table, sa.Column("probe_device_id", sa.String()))
    op.add_column(table, sa.Column("probe_dispatch_state", sa.String(16)))
    op.add_column(table, sa.Column("probe_command_body", JSONB()))
    op.add_column(table, sa.Column("probe_claimed_at", sa.DateTime(timezone=True)))
    # 旧接收回执已经记录下发时的 commandId。迁入查询索引，切换后仍能接迟到回执。
    op.execute("""
        WITH sent AS (
            SELECT DISTINCT ON (writeback_id) writeback_id, provider_record_id, submitted_at,
                raw_result->>'device_id' AS device_id, raw_result->'command' AS body
            FROM disposition_receipt
            WHERE status = 'accepted' AND provider_code = 'accepted'
                AND raw_result->'command'->>'msgType' = 'COMMAND'
                AND raw_result->'command'->>'commandId' = provider_record_id
                AND nullif(raw_result->>'device_id', '') IS NOT NULL
            ORDER BY writeback_id, sequence DESC
        ), unique_sent AS (
            SELECT DISTINCT ON (provider_record_id) * FROM sent
            ORDER BY provider_record_id, submitted_at DESC NULLS LAST, writeback_id
        )
        UPDATE disposition_outbox AS o SET
            probe_command_id = s.provider_record_id,
            probe_device_id = s.device_id,
            probe_command_body = s.body - 'mac' - 'timestampMs',
            probe_claimed_at = coalesce(s.submitted_at, o.delivered_at, o.created_at),
            probe_dispatch_state = CASE
                WHEN o.latest_writeback_status = 'accepted'
                    AND a.status IN ('approved', 'executing', 'unknown') THEN 'in_flight'
                WHEN o.latest_writeback_status = 'unknown' THEN 'unknown'
                ELSE 'settled' END
        FROM unique_sent s, action a
        WHERE o.writeback_id = s.writeback_id AND o.action_id = a.action_id
    """)
    op.create_index("uq_disposition_outbox_probe_command", table, ["probe_command_id"], unique=True,
                    postgresql_where=sa.text("probe_command_id IS NOT NULL"))
    op.create_index("ix_disposition_outbox_probe_queue", table, ["probe_device_id", "created_at"],
                    postgresql_where=sa.text("probe_dispatch_state = 'queued'"))
    op.create_index("ix_disposition_outbox_probe_timeout", table, ["probe_claimed_at"],
                    postgresql_where=sa.text("probe_dispatch_state = 'in_flight'"))


def downgrade() -> None:
    table = "disposition_outbox"
    op.drop_index("ix_disposition_outbox_probe_timeout", table_name=table)
    op.drop_index("ix_disposition_outbox_probe_queue", table_name=table)
    op.drop_index("uq_disposition_outbox_probe_command", table_name=table)
    for column in ("probe_claimed_at", "probe_command_body", "probe_dispatch_state",
                   "probe_device_id", "probe_command_id"):
        op.drop_column(table, column)
