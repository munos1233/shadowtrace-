"""版本化人工调查记录，复核历史审计和影子候选。"""

import sqlalchemy as sa
from alembic import op

revision = "0069_investigation_queue"
down_revision = "0068_cross_case_risk_projection"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "incident_work_log",
        sa.Column("source_tenant_id", sa.String(), primary_key=True),
        sa.Column("incident_id", sa.String(), primary_key=True),
        sa.Column("publication_version", sa.BigInteger(), primary_key=True),
        sa.Column("revision", sa.Integer(), primary_key=True),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("owner", sa.String()),
        sa.Column("operation", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.execute("""
        CREATE INDEX ix_audit_read_history ON behavior_observation
        (source_tenant_id, (normalized_attributes->>'account_id'),
         (normalized_attributes->>'trusted_device_fingerprint'),
         observed_at DESC, observation_id DESC)
        WHERE source_product='business_audit'
    """)
    for clock in ("observed_at", "ingested_at"):
        op.execute(f"""
            CREATE INDEX ix_audit_health_{clock} ON behavior_observation
            (source_tenant_id, source_product, connector_id,
             (normalized_attributes->>'trusted_device_fingerprint'), {clock})
            WHERE source_object_type='trusted-audit-v1' AND source_kind='log'
        """)
    # 用旧游标已越过的合法证据修复历史漏报。保留候选、包和既有去重键。
    op.execute("""
        UPDATE sequence_shadow_cursor SET consumed_ingested_at=NULL, consumed_observation_id=NULL
        WHERE consumed_ingested_at IS NOT NULL
    """)
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT min(observation_id), source_tenant_id, now(), 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND normalized_attributes->>'account_id' IS NOT NULL
          AND normalized_attributes->>'session_id' IS NOT NULL
        GROUP BY source_tenant_id, normalized_attributes->>'account_id',
                 normalized_attributes->>'session_id'
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now(), attempts=0
    """)


def downgrade():
    for clock in ("observed_at", "ingested_at"):
        op.drop_index(f"ix_audit_health_{clock}", table_name="behavior_observation")
    op.drop_index("ix_audit_read_history", table_name="behavior_observation")
    op.drop_table("incident_work_log")
