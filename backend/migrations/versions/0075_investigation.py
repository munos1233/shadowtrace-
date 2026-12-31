"""独立告警证据版本。普通行版本变化不自动改写调查依据。"""

from alembic import op

from app.db.investigation_schema import EVIDENCE_CLOCK_0075, EVIDENCE_TRIGGER

revision = "0075_investigation"
down_revision = "0074_soc_operations"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE security_event ADD investigation_version bigint NOT NULL DEFAULT 1")
    op.execute(EVIDENCE_CLOCK_0075)
    op.execute(EVIDENCE_TRIGGER)


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS soc_evidence_version ON security_event")
    op.execute("DROP FUNCTION IF EXISTS soc_evidence_clock()")
    op.execute("ALTER TABLE security_event DROP COLUMN investigation_version")
