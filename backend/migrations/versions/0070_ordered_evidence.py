"""按选证策略 v3 重建业务命中、会话实例基线和影子候选。"""

from alembic import op

revision = "0070_ordered_evidence"
down_revision = "0069_investigation_queue"
branch_labels = None
depends_on = None


def upgrade():
    # 迁移期间保留当前已发布的候选供消费者归档。已有修订绝不按新策略改写。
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

    # 在允许的时钟偏差内，旧程序可能已消费将来的事实。按各自发生时刻单独唤醒。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT observation_id, source_tenant_id, observed_at, 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND normalized_attributes->>'audit_issuer' IS NOT NULL AND observed_at > now()
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=excluded.ready_at, attempts=0
    """)


def downgrade():
    # 待处理项可能与新事实合并，不能删除或恢复旧水位。
    pass
