"""Persist acknowledged fleet observations and bounded inventory assembly."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0042_probe_observation"
down_revision = "0041_probe_evidence_download"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_observation",
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("kind", sa.String(32), primary_key=True),
        sa.Column("state", postgresql.JSONB(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("probe_observation")
