"""按来源与修订归档探针异步补证，不需要回填或改写原始来源表。"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0058_probe_signature_archive"
down_revision = "0057_probe_fact_link"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        "ix_probe_signature_waiting",
        "probe_observation",
        ["device_id"],
        postgresql_where=sa.text("kind = 'SIGNATURE_PENDING' AND state->'waiting' <> '{}'::jsonb"),
    )
    op.create_table(
        "probe_signature_archive",
        sa.Column(
            "source_record_id",
            sa.String(),
            sa.ForeignKey("source_object.source_record_id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("source_revision", sa.Integer(), primary_key=True),
        sa.Column("evidence", JSONB(), nullable=False),
    )


def downgrade():
    op.drop_table("probe_signature_archive")
    op.drop_index("ix_probe_signature_waiting", table_name="probe_observation")
