"""记录待消费观察已参与的会话发布轮次。回退后仅需按原路径重算。"""

from alembic import op

revision = "0090_session_coverage"
down_revision = "0089_event_publication"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE correlation_entry ADD COLUMN covered_revision bigint")


def downgrade() -> None:
    op.drop_column("correlation_entry", "covered_revision")
