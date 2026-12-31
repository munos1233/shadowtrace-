"""跨域案件人工只读研判。成功与进行中的同一委托只允许一条。"""

from alembic import op

revision = "0080_case_model_review"
down_revision = "0079_preview_clock"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE incident_model_review (
            review_id varchar(32) PRIMARY KEY,
            source_tenant_id varchar NOT NULL,
            incident_id varchar NOT NULL,
            publication_version bigint NOT NULL,
            evidence_fingerprint varchar(64) NOT NULL,
            dedupe_key varchar(64) NOT NULL,
            actor varchar NOT NULL,
            reason varchar(500) NOT NULL,
            evidence jsonb NOT NULL,
            simulated boolean NOT NULL,
            state text NOT NULL,
            error_code varchar(64),
            result jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            lease_until timestamptz NOT NULL,
            finished_at timestamptz,
            CONSTRAINT ck_review_state CHECK (state IN ('running','completed','failed')),
            CONSTRAINT ck_review_basis CHECK (publication_version > 0 AND length(btrim(reason)) > 0),
            CONSTRAINT ck_review_result CHECK ((state = 'completed') = (result IS NOT NULL)
                AND (state = 'running') = (finished_at IS NULL))
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX uq_incident_review_active
        ON incident_model_review (dedupe_key) WHERE state <> 'failed'
    """)
    op.execute("""
        CREATE INDEX ix_incident_review_history
        ON incident_model_review (source_tenant_id,incident_id,publication_version)
    """)


def downgrade() -> None:
    # 已委托的记录包含审阅理由与证据，不能随代码回退删除。
    op.execute("LOCK TABLE incident_model_review IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM incident_model_review) THEN
            RAISE EXCEPTION 'incident_model_review contains audit history';
          END IF;
        END $$
    """)
    op.drop_table("incident_model_review")
