"""复审收口：脏桶保留首次 dirty_at，避免持续更新把最老积压年龄冲掉。"""

from alembic import op

from app.db.telemetry_schema import TELEMETRY_TRIGGER_FUNCTIONS

revision = "0086_review_closure"
down_revision = "0085_query_performance_batch4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for statement in TELEMETRY_TRIGGER_FUNCTIONS:
        op.execute(statement)


def downgrade() -> None:
    for statement in TELEMETRY_TRIGGER_FUNCTIONS:
        op.execute(statement)
