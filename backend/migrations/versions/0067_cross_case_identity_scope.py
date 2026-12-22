"""为跨设备案件冻结身份分区并触发一次安全重算。"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0067_cross_case_identity_scope"
down_revision = "0066_cross_identity_inventory"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "cross_domain_incident",
        sa.Column(
            "identity_scope",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    # 旧案件没有设备分区。只唤醒已有审计会话，由相关消费者按当前事实重算，
    # 不重发处置，也不制造新的端侧记录。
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
    op.drop_column("cross_domain_incident", "identity_scope")
