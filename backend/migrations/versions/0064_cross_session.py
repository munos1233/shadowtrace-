"""按受信设备和会话重建业务案件，保留原始观察与历史修订。"""

import sqlalchemy as sa
from alembic import op

revision = "0064_cross_session"
down_revision = "0063_probe_file_path"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "audit_session_baseline",
        *(
            sa.Column(name, sa.String(), primary_key=True)
            for name in ("source_tenant_id", "account_id", "session_id", "kind", "fingerprint")
        ),
        sa.Column("observation_count", sa.BigInteger(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )
    op.execute("""
        CREATE INDEX ix_audit_session_window ON behavior_observation
        (source_tenant_id, (normalized_attributes->>'account_id'),
         (coalesce(normalized_attributes->>'session_id','')), observed_at)
    """)
    # 每个历史会话仅入队一个引用。包含已被替换的旧主体，防止修正后旧案残留。
    # 发布端在同一事务内创建子案、归档旧版、清理失效候选、确认队列。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at)
        SELECT min(observation_id), source_tenant_id, now()
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND normalized_attributes->>'account_id' IS NOT NULL
        GROUP BY source_tenant_id, normalized_attributes->>'account_id',
                 coalesce(normalized_attributes->>'session_id','')
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now()
    """)


def downgrade():
    op.drop_index("ix_audit_session_window", table_name="behavior_observation")
    op.drop_table("audit_session_baseline")
