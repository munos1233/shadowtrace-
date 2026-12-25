"""复审收口：调查分组脏水位与关联来源跟踪表，消除无关遥测引发的全量重算。"""

import sqlalchemy as sa
from alembic import op

from app.db.investigation_group_schema import (
    INVESTIGATION_GROUP_DROP_DDL,
    INVESTIGATION_GROUP_TRIGGER_FUNCTIONS,
    INVESTIGATION_GROUP_TRIGGERS,
)

revision = "0087_audit_closure"
down_revision = "0086_review_closure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_investigation_group_state",
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("dirty_seq", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("synced_seq", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("source_tenant_id", "device_id"),
    )
    op.create_index(
        "ix_probe_investigation_group_state_dirty",
        "probe_investigation_group_state",
        ["source_tenant_id", "device_id"],
        postgresql_where=sa.text("dirty_seq > synced_seq"),
    )
    op.create_table(
        "probe_investigation_group_ref",
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("source_object_id", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("source_tenant_id", "device_id", "source_object_id"),
    )
    for statement in (*INVESTIGATION_GROUP_TRIGGER_FUNCTIONS, *INVESTIGATION_GROUP_TRIGGERS):
        op.execute(statement)
    op.execute(
        """
        INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
        SELECT DISTINCT tenant_id, device_id, 1, 0, now()
        FROM (
            SELECT
                creation_source_ref->>'source_tenant_id' AS tenant_id,
                creation_source_ref->>'connector_id' AS device_id
            FROM security_event
            WHERE creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe')
              AND severity IN ('critical', 'high')
            UNION
            SELECT source_tenant_id AS tenant_id, device_id
            FROM probe_investigation_group
        ) existing
        WHERE COALESCE(tenant_id, '') <> '' AND COALESCE(device_id, '') <> ''
        ON CONFLICT (source_tenant_id, device_id) DO NOTHING
        """
    )


def downgrade() -> None:
    for statement in INVESTIGATION_GROUP_DROP_DDL:
        op.execute(statement)
    op.drop_table("probe_investigation_group_ref")
    op.drop_index(
        "ix_probe_investigation_group_state_dirty",
        table_name="probe_investigation_group_state",
    )
    op.drop_table("probe_investigation_group_state")
