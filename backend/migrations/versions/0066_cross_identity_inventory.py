"""按受信审计身份分区重算历史案件，并保留多用户清单的待处理边界。"""

from alembic import op

revision = "0066_cross_identity_inventory"
down_revision = "0065_probe_chain_verdict"
branch_labels = None
depends_on = None


def upgrade():
    # 一个账号/会话的任一历史观察即可唤醒完整会话重算。消费者随后读取全部
    # active 观察，由 session_instance、签发域和设备分区生成新的案件身份，
    # 并在同一事务内撤回旧身份。不会重放处置，也不会制造新的上行记录。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT min(b.observation_id), b.source_tenant_id, now(), 0
        FROM behavior_observation b
        WHERE b.source_product IN ('account_audit','business_audit','upload_audit')
          AND b.normalized_attributes->>'account_id' IS NOT NULL
          AND b.normalized_attributes->>'session_id' IS NOT NULL
        GROUP BY b.source_tenant_id,
                 b.normalized_attributes->>'account_id',
                 b.normalized_attributes->>'session_id'
        ON CONFLICT (observation_id) DO UPDATE
          SET ready_at=now(), attempts=0
    """)


def downgrade():
    # 队列行可能已被消费者使用，不能安全区分迁移产生的任务与后续任务。
    pass
