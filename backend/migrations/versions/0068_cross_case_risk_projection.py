"""为跨设备案件补齐可解释优先级和基线状态，并触发历史重算。"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0068_cross_case_risk_projection"
down_revision = "0067_cross_case_identity_scope"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "cross_domain_incident",
        sa.Column("risk_score", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column(
        "cross_domain_incident",
        sa.Column("risk_level", sa.String(), server_default="low", nullable=False),
    )
    op.add_column(
        "cross_domain_incident",
        sa.Column(
            "risk_reasons",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "cross_domain_incident",
        sa.Column(
            "baseline_state",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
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
    op.drop_column("cross_domain_incident", "baseline_state")
    op.drop_column("cross_domain_incident", "risk_reasons")
    op.drop_column("cross_domain_incident", "risk_level")
    op.drop_column("cross_domain_incident", "risk_score")
