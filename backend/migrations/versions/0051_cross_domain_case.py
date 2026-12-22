"""Store account baselines and cross-domain cases without copying raw audit content."""

import sqlalchemy as sa
from alembic import op

revision = "0051_cross_domain_case"
down_revision = "0050_probe_incident_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_account_baseline",
        sa.Column("baseline_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("account_id", sa.String(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("observation_count", sa.Integer(), nullable=False),
        sa.Column("established", sa.Boolean(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("baseline_id"),
        sa.UniqueConstraint(
            "source_tenant_id",
            "account_id",
            "kind",
            "fingerprint",
            name="uq_audit_account_baseline_fingerprint",
        ),
    )
    op.create_table(
        "audit_baseline_note",
        sa.Column("note_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("account_id", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("note_id"),
        sa.UniqueConstraint(
            "source_tenant_id",
            "account_id",
            "status",
            "fingerprint",
            name="uq_audit_baseline_note",
        ),
    )
    op.create_table(
        "cross_domain_incident",
        sa.Column("incident_id", sa.String(), nullable=False),
        sa.Column("source_tenant_id", sa.String(), nullable=False),
        sa.Column("account_id", sa.String(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("identity_key", sa.String(), nullable=False),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("timeline", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("weak_context", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("sequence_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("sequence_hashes", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("observation_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("source_object_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("candidate_ids", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("incident_id"),
        sa.UniqueConstraint("identity_key", name="uq_cross_domain_incident_identity"),
    )


def downgrade() -> None:
    op.drop_table("cross_domain_incident")
    op.drop_table("audit_baseline_note")
    op.drop_table("audit_account_baseline")
