"""按证据版本保留交接依据，区分待处理、重建与影子补算。"""

from alembic import op

revision = "0074_soc_operations"
down_revision = "0073_behavior_coverage"
branch_labels = None
depends_on = None

INDEXES = {
    "source_object": "source_tenant_id, created_at",
    "behavior_observation": "source_tenant_id, created_at",
    "cross_domain_incident": "source_tenant_id, updated_at",
}


def upgrade():
    op.execute(
        "ALTER TABLE incident_work_log ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb"
    )
    op.execute(
        "ALTER TABLE correlation_entry ADD COLUMN queued_at timestamptz NOT NULL DEFAULT now(),"
        " ADD COLUMN rebuild boolean NOT NULL DEFAULT true"
    )
    op.execute("ALTER TABLE correlation_entry ALTER COLUMN rebuild SET DEFAULT false")
    op.execute("""
        CREATE TABLE correlation_progress (
            source_tenant_id varchar PRIMARY KEY, completed_at timestamptz,
            sampled_at timestamptz NOT NULL,
            stats jsonb NOT NULL DEFAULT '{}'::jsonb
        )
    """)
    op.execute("""
        CREATE TABLE shadow_retry (
            observation_id varchar PRIMARY KEY
                REFERENCES behavior_observation(observation_id) ON DELETE CASCADE,
            source_tenant_id varchar NOT NULL, queued_at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX ix_shadow_retry_queue ON shadow_retry (queued_at, observation_id)")
    for name, fields in INDEXES.items():
        op.execute(f"CREATE INDEX ix_ops_{name} ON {name} ({fields})")


def downgrade():
    for name in INDEXES:
        op.execute(f"DROP INDEX ix_ops_{name}")
    op.execute("DROP TABLE shadow_retry, correlation_progress")
    op.execute("ALTER TABLE correlation_entry DROP COLUMN queued_at, DROP COLUMN rebuild")
    op.execute("ALTER TABLE incident_work_log DROP COLUMN details")
