"""Bind a saved model reading to the evidence version, not only the projection fingerprint."""

from alembic import op

revision = "0052_incident_review_version"
down_revision = "0051_cross_domain_case"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 从只按投影去重的旧表升级；ORM 直接建表时没有那条旧约束。
    op.execute(
        "ALTER TABLE probe_incident_review "
        "DROP CONSTRAINT IF EXISTS uq_probe_incident_review_fingerprint"
    )
    op.execute(
        "ALTER TABLE probe_incident_review "
        "DROP CONSTRAINT IF EXISTS uq_probe_incident_review_version"
    )
    op.create_unique_constraint(
        "uq_probe_incident_review_version",
        "probe_incident_review",
        ["incident_id", "case_version"],
    )


def downgrade() -> None:
    # 同一投影的两个证据版本都保留。没有冲突时恢复 0050 的旧唯一约束。
    op.execute(
        "ALTER TABLE probe_incident_review "
        "DROP CONSTRAINT IF EXISTS uq_probe_incident_review_version"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM probe_incident_review
                GROUP BY incident_id, evidence_fingerprint
                HAVING count(*) > 1
            ) THEN
                ALTER TABLE probe_incident_review
                    ADD CONSTRAINT uq_probe_incident_review_fingerprint
                    UNIQUE (incident_id, evidence_fingerprint);
            ELSE
                ALTER TABLE probe_incident_review
                    ADD CONSTRAINT uq_probe_incident_review_fingerprint
                    UNIQUE (incident_id, evidence_fingerprint, case_version);
            END IF;
        END $$;
        """
    )
