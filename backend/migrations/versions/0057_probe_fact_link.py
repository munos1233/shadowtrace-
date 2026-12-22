"""文件对象及连接实例的增量关联，唤醒既有迟到归属。"""

from alembic import op

revision = "0057_probe_fact_link"
down_revision = "0056_audit_process_binding"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_probe_fact_link ON behavior_observation
            (source_tenant_id, connector_id,
             (coalesce(nullif(normalized_attributes->>'boot_id',''),
                       normalized_attributes#>>'{attributes,boot_id}')),
             (left(coalesce(normalized_attributes#>>'{attributes,conn_id}',
                            normalized_attributes#>>'{attributes,fileObjectId}'),512)), observed_at)
        WHERE left(coalesce(normalized_attributes#>>'{attributes,conn_id}',
                            normalized_attributes#>>'{attributes,fileObjectId}'),512) IS NOT NULL
    """)
    op.execute("""
        UPDATE correlation_entry e SET ready_at=now()
        FROM behavior_observation b
        WHERE b.observation_id=e.observation_id AND e.ready_at IS NULL AND e.device_key IS NOT NULL
          AND b.normalized_attributes->>'source_event_name'='SOCKET_PID_RESOLVED'
          AND NOT EXISTS (SELECT 1 FROM behavior_observation n
                          WHERE n.supersedes_observation_id=b.observation_id)
    """)


def downgrade():
    op.drop_index("ix_probe_fact_link", table_name="behavior_observation")
