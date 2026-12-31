"""自动调查绑定准入证据，临时告警按最久未复查顺序轮转。"""

from alembic import op

revision = "0081_auto_admission"
down_revision = "0080_case_model_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE investigation_intent ADD COLUMN admission_fingerprint varchar(64)")
    op.execute("ALTER TABLE source_event_link ADD COLUMN auto_checked_at timestamptz")
    op.execute("""
        CREATE INDEX ix_provisional_auto_due ON source_event_link
        (auto_checked_at NULLS FIRST, created_at, id) WHERE role='provisional'
    """)


def downgrade() -> None:
    op.execute("LOCK TABLE investigation_intent IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM investigation_intent WHERE admission_fingerprint IS NOT NULL) THEN
            RAISE EXCEPTION 'investigation_intent contains admission history';
          END IF;
        END $$
    """)
    op.drop_index("ix_provisional_auto_due", table_name="source_event_link")
    op.drop_column("source_event_link", "auto_checked_at")
    op.drop_column("investigation_intent", "admission_fingerprint")
