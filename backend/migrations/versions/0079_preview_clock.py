"""全部等级的调查预览共用证据时钟，不追溯改写历史版本。"""

from alembic import op

from app.db.investigation_schema import EVIDENCE_CLOCK, EVIDENCE_CLOCK_0075

revision = "0079_preview_clock"
down_revision = "0078_shadow_coverage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(EVIDENCE_CLOCK)


def downgrade() -> None:
    op.execute(EVIDENCE_CLOCK_0075)
