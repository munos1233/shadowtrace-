"""在原有持久队列中按历史案件的执行引用重算，不触发处置、不重放原始告警。"""

from alembic import op

revision = "0065_probe_chain_verdict"
down_revision = "0064_cross_session"
branch_labels = None
depends_on = None


def upgrade():
    # 包含已被更正的执行，消费者同时处理替代边与活跃证据。保留既有设备和会话索引。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at)
        SELECT DISTINCT b.observation_id, b.source_tenant_id, now()
        FROM probe_incident p
        CROSS JOIN LATERAL jsonb_array_elements_text(p.observation_ids) AS refs(id)
        JOIN behavior_observation b ON b.observation_id=refs.id
          AND b.source_tenant_id=p.source_tenant_id AND b.connector_id=p.device_id
        WHERE b.action='execute' OR b.normalized_attributes->>'source_event_name'='PROC_EXEC'
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now(), attempts=0
    """)


def downgrade():
    # 不能区分正常就绪项与升级期间新增的就绪项，保留任务和已归档的历史版本。
    pass
