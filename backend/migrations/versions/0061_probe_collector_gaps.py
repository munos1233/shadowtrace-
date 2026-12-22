"""按设备与来源有界读取采集缺口。"""

from alembic import op

revision = "0061_probe_collector_gaps"
down_revision = "0060_probe_delivery_health"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_probe_collector_gaps ON source_object
        (source_tenant_id, connector_id, (raw_payload#>>'{source,layer}'),
         ingested_at, source_record_id)
        WHERE source_kind='alert' AND source_product IN ('ohos_edr_probe','ohos_probe')
          AND raw_payload#>>'{source,eventName}'='COLLECTOR_GAP'
          AND raw_payload#>>'{source,layer}' IN ('KERNEL_AUDIT','KERNEL_INOTIFY')
    """)


def downgrade():
    op.drop_index("ix_probe_collector_gaps", table_name="source_object")
