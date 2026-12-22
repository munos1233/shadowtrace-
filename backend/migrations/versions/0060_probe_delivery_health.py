"""记录实际处置调度轮次，限制健康检查的扫描范围。"""

import sqlalchemy as sa
from alembic import op

revision = "0060_probe_delivery_health"
down_revision = "0059_probe_activity"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "probe_delivery_health",
        sa.Column("consumer", sa.String(), primary_key=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_claim_at", sa.DateTime(timezone=True)),
        sa.Column("claimed", sa.Integer(), nullable=False),
    )
    op.create_index(
        "ix_probe_ready_age",
        "disposition_outbox",
        ["created_at"],
        postgresql_where=sa.text(
            "delivery_status='ready' AND intent_kind='entity_action_submit' "
            "AND probe_command_id IS NULL AND superseded_by_disposition_id IS NULL"
        ),
    )
    op.create_index(
        "ix_probe_mapping_source",
        "behavior_observation",
        [sa.text("(provenance->>'source_record_id')")],
        postgresql_where=sa.text("action='mapping_signal'"),
    )
    op.create_index(
        "ix_trusted_audit_health",
        "source_object",
        ["source_tenant_id", "source_product", "ingested_at"],
        postgresql_where=sa.text("source_object_type='trusted-audit-v1' AND source_kind='log'"),
    )


def downgrade():
    op.drop_index("ix_probe_mapping_source", table_name="behavior_observation")
    op.drop_index("ix_trusted_audit_health", table_name="source_object")
    op.drop_index("ix_probe_ready_age", table_name="disposition_outbox")
    op.drop_table("probe_delivery_health")
