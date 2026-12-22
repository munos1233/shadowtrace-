"""Store investigation cases that reference probe evidence without copying it."""

import sqlalchemy as sa
from alembic import op

revision = "0049_probe_incident"
down_revision = "0048_sequence_shadow_cursor"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_incident",
        sa.Column("incident_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("boot_id", sa.String(), nullable=False),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("pid", sa.Integer(), nullable=False),
        sa.Column("start_ticks", sa.BigInteger(), nullable=False),
        sa.Column("exec_gen", sa.Integer(), nullable=False),
        sa.Column("identity_key", sa.String(), nullable=False),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("evidence_strength", sa.String(), nullable=False),
        sa.Column("missing_steps", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("timeline", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("observation_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("source_object_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("security_event_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("candidate_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("incident_id"),
        sa.UniqueConstraint("identity_key", name="uq_probe_incident_identity"),
    )
    op.create_table(
        "probe_pending_correlation",
        sa.Column("note_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("device_id", sa.String(), nullable=False),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("observation_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("idempotency_key", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("note_id"),
        sa.UniqueConstraint("idempotency_key", name="uq_probe_pending_correlation_key"),
    )


def downgrade() -> None:
    op.drop_table("probe_pending_correlation")
    op.drop_table("probe_incident")
