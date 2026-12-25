"""按签发任务范围、读取窗口和文件版本重新调查，保留原始观察和历史。"""

from alembic import op

revision = "0073_behavior_coverage"
down_revision = "0072_case_continuity"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        UPDATE sequence_shadow_cursor SET consumed_ingested_at=NULL, consumed_observation_id=NULL,
            event_watermark=NULL, late_watermark=NULL
    """)
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT min(observation_id), source_tenant_id, now(), 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND (normalized_attributes->>'audit_issuer' IS NULL OR observed_at <= now())
          AND normalized_attributes->>'account_id' IS NOT NULL
          AND normalized_attributes->>'session_id' IS NOT NULL
        GROUP BY source_tenant_id, normalized_attributes->>'account_id',
                 normalized_attributes->>'session_id'
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now(), attempts=0
    """)
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT observation_id, source_tenant_id, observed_at, 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND normalized_attributes->>'audit_issuer' IS NOT NULL AND observed_at > now()
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=excluded.ready_at, attempts=0
    """)


def downgrade():
    pass
