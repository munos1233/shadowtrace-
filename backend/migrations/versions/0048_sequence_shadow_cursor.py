"""Store sequence shadow cursors and weak host context separately from candidates."""

import sqlalchemy as sa
from alembic import op

revision = "0048_sequence_shadow_cursor"
down_revision = "0047_event_board_scope_time"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sequence_shadow_cursor",
        sa.Column("cursor_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("detection_scope_id", sa.String(), nullable=False),
        sa.Column("rule_id", sa.String(), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("sequence_hash", sa.String(), nullable=False),
        sa.Column("consumed_ingested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_observation_id", sa.String(), nullable=True),
        sa.Column("event_watermark", sa.DateTime(timezone=True), nullable=True),
        sa.Column("late_watermark", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("cursor_id"),
        sa.UniqueConstraint(
            "source_tenant_id",
            "detection_scope_id",
            "rule_id",
            "rule_version",
            "sequence_hash",
            name="uq_sequence_shadow_cursor",
        ),
    )
    op.create_table(
        "sequence_weak_context",
        sa.Column("note_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("detection_scope_id", sa.String(), nullable=False),
        sa.Column("rule_id", sa.String(), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("sequence_hash", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("subject_strength", sa.String(), nullable=False),
        sa.Column("observation_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("idempotency_key", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("note_id"),
        sa.UniqueConstraint("idempotency_key", name="uq_sequence_weak_context_key"),
    )


def downgrade() -> None:
    op.drop_table("sequence_weak_context")
    op.drop_table("sequence_shadow_cursor")
