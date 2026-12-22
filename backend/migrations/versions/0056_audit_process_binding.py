"""通过已签发绑定找出本批端侧进程对应的账号。"""

from alembic import op

revision = "0056_audit_process_binding"
down_revision = "0055_cross_context_window"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_audit_process_binding ON behavior_observation
        (source_tenant_id, (normalized_attributes->>'binding_key'), observed_at)
        WHERE normalized_attributes->>'binding_key' IS NOT NULL
    """)

    # 只唤醒已发布的账号和连接。沿用持久队列，升级事务内不改历史和观察。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at)
        SELECT min(o.observation_id), c.source_tenant_id, now()
        FROM cross_domain_incident c
        CROSS JOIN LATERAL jsonb_array_elements_text(c.observation_ids) AS ref(id)
        JOIN behavior_observation o ON o.observation_id = ref.id
         AND o.source_tenant_id = c.source_tenant_id AND o.source_product = 'account_audit'
         AND o.normalized_attributes->>'account_id' = c.account_id
        GROUP BY c.source_tenant_id, c.account_id
        ON CONFLICT (observation_id) DO UPDATE SET ready_at = now()
        WHERE correlation_entry.ready_at IS NULL
    """)
    op.execute("""
        UPDATE correlation_entry e SET ready_at = now()
        FROM probe_incident c
        CROSS JOIN LATERAL jsonb_array_elements_text(c.observation_ids) AS ref(id)
        JOIN behavior_observation o ON o.observation_id = ref.id
        WHERE c.evidence_strength = 'connect_confirmed'
          AND e.observation_id = o.observation_id AND e.source_tenant_id = c.source_tenant_id
          AND e.ready_at IS NULL AND e.device_key IS NOT NULL
          AND (o.action = 'connect' OR o.normalized_attributes->>'source_event_name'
               IN ('NET_CONNECT', 'SOCKET_CONNECT', 'TCP_CONNECTION'))
    """)


def downgrade():
    op.drop_index("ix_audit_process_binding", table_name="behavior_observation")
