"""记录待消费观察已参与的会话发布轮次。回退后仅需按原路径重算。"""

from alembic import op

revision = "0083_session_coverage"
down_revision = "0082_investigation_progress"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE correlation_entry ADD COLUMN covered_revision bigint")
    op.execute("""
        CREATE INDEX ix_investigation_inline_due ON investigation_intent (updated_at, intent_id)
        WHERE task_mode = 'background' AND intent_kind = 'http_investigate'
          AND status IN ('pending', 'retry', 'started')
    """)


def downgrade() -> None:
    op.drop_index("ix_investigation_inline_due", table_name="investigation_intent")
    op.drop_column("correlation_entry", "covered_revision")
