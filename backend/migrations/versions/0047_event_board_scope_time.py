"""Support scoped board queries and time-bounded member lookups."""

import sqlalchemy as sa
from alembic import op

revision = "0047_event_board_scope_time"
down_revision = "0046_probe_evidence_review"
branch_labels = None
depends_on = None

INDEX_NAME = "ix_event_board_scope_time"


def upgrade() -> None:
    op.create_index(
        INDEX_NAME,
        "security_event",
        [
            sa.text("(creation_source_ref ->> 'source_tenant_id')"),
            sa.text("(creation_source_ref ->> 'connector_id')"),
            sa.text("(COALESCE(occurred_at, created_at))"),
        ],
    )


def downgrade() -> None:
    op.drop_index(INDEX_NAME, table_name="security_event")
