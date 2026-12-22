"""Store model readings of strong cases without changing the case or the event."""

import sqlalchemy as sa
from alembic import op

revision = "0050_probe_incident_review"
down_revision = "0049_probe_incident"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_incident_review",
        sa.Column("review_id", sa.String(), nullable=False),
        sa.Column("incident_id", sa.String(), nullable=False),
        sa.Column("case_version", sa.String(length=64), nullable=False),
        sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("model_name", sa.String(), nullable=False),
        sa.Column("conclusion", sa.String(), nullable=False),
        sa.Column("step_references", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("principal", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("review_id"),
        sa.UniqueConstraint(
            "incident_id",
            "evidence_fingerprint",
            name="uq_probe_incident_review_fingerprint",
        ),
    )


def downgrade() -> None:
    op.drop_table("probe_incident_review")
