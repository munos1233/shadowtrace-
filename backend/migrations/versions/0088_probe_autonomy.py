"""Persist bounded-work indexes and tenant-scoped circuit state."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0088_probe_autonomy"
down_revision = "0087_audit_closure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "fleet_state",
        sa.Column("tenant", sa.String(), primary_key=True),
        sa.Column("generation", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("reason", sa.String(), nullable=False, server_default=""),
        sa.Column(
            "changed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_table(
        "fleet_audit",
        sa.Column("key", sa.String(), primary_key=True),
        *(
            sa.Column(name, sa.String(), nullable=False)
            for name in ("tenant", "kind", "device", "actor", "detail")
        ),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column(
            "stamp",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
    )
    op.create_index("ix_fleet_window", "fleet_audit", ["tenant", "generation", "kind", "stamp"])
    op.create_table(
        "autonomy_work",
        sa.Column("key", sa.String(), primary_key=True),
        *(sa.Column(name, sa.String(), nullable=False) for name in ("event_id", "kind", "state")),
        sa.Column("data", JSONB(), nullable=False),
        sa.Column("due", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_autonomy_ready", "autonomy_work", ["state", "due"])
    op.create_index("ix_autonomy_event", "autonomy_work", ["event_id"])


def downgrade() -> None:
    for name in ("autonomy_work", "fleet_audit", "fleet_state"):
        op.drop_table(name)
