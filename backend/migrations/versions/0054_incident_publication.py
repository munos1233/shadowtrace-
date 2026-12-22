"""案件发布序号、失效版本及按证据撤回索引。"""

from alembic import op

revision = "0054_incident_publication"
down_revision = "0053_correlation_queue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS incident_publication (
            family varchar NOT NULL, source_tenant_id varchar NOT NULL, scope_key varchar NOT NULL,
            revision bigint NOT NULL, PRIMARY KEY (family, source_tenant_id, scope_key)
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS incident_revision (
            source_tenant_id varchar NOT NULL, incident_id varchar NOT NULL,
            revision bigint NOT NULL,
            family varchar NOT NULL, scope_key varchar NOT NULL, retired_by bigint NOT NULL,
            reason varchar NOT NULL, case_version varchar(64), snapshot jsonb NOT NULL,
            retired_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (source_tenant_id, incident_id, revision)
        )
    """)
    for table in ("probe_incident", "cross_domain_incident"):
        op.execute(
            f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS "
            "publication_version bigint NOT NULL DEFAULT 1"
        )
    # 不重放历史观察，也不修改已确认的研判摘要。
    op.execute("""
        INSERT INTO incident_publication(family, source_tenant_id, scope_key, revision)
        SELECT 'probe', source_tenant_id, device_id, 1 FROM probe_incident
        UNION SELECT 'probe', source_tenant_id, device_id, 1 FROM probe_pending_correlation
        UNION SELECT 'cross', source_tenant_id, account_id, 1 FROM cross_domain_incident
        UNION SELECT 'cross', source_tenant_id, account_id, 1 FROM audit_account_baseline
        UNION SELECT 'cross', source_tenant_id, group_key->>'entity_id', 1
              FROM candidate_detection WHERE package_id='cross-domain-shadow'
              AND group_key->>'entity_id' IS NOT NULL
        ON CONFLICT DO NOTHING
    """)
    op.create_index(
        "ix_probe_incident_facts", "probe_incident", ["observation_ids"], postgresql_using="gin"
    )
    op.create_index(
        "ix_probe_pending_facts",
        "probe_pending_correlation",
        ["observation_ids"],
        postgresql_using="gin",
    )
    op.create_index(
        "ix_cross_incident_account", "cross_domain_incident", ["source_tenant_id", "account_id"]
    )

    # 升级时仅唤醒仍被当前案件或待核项引用的失效事实对应的更正，复用 0053 的消费队列。
    op.execute("""
        WITH cited AS (
            SELECT jsonb_array_elements_text(observation_ids) AS id FROM probe_incident
            UNION SELECT jsonb_array_elements_text(observation_ids) FROM probe_pending_correlation
            UNION SELECT jsonb_array_elements_text(observation_ids) FROM cross_domain_incident
            UNION SELECT step->>'source_id' FROM cross_domain_incident,
                LATERAL jsonb_array_elements(weak_context) AS step
        ), changed AS (
            SELECT b.observation_id, b.source_tenant_id,
                CASE WHEN b.source_product IN ('ohos_edr_probe','ohos_probe') THEN
                    nullif(btrim(coalesce(nullif(b.normalized_attributes->>'device_id', ''),
                                         b.normalized_attributes->>'hostname')), '') END AS device
            FROM cited JOIN behavior_observation b ON b.supersedes_observation_id=cited.id
        )
        INSERT INTO correlation_entry(observation_id, source_tenant_id, device_key, ready_at)
        SELECT observation_id, source_tenant_id,
               encode(sha256(convert_to(device, 'UTF8')), 'hex'), now()
        FROM changed
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now()
        WHERE correlation_entry.ready_at IS NULL
    """)


def downgrade() -> None:
    op.drop_index("ix_cross_incident_account", table_name="cross_domain_incident")
    op.drop_index("ix_probe_pending_facts", table_name="probe_pending_correlation")
    op.drop_index("ix_probe_incident_facts", table_name="probe_incident")
    # 已开始发布后不能丢弃序号、人工研判对应的历史，旧程序可忽略有默认值的新增列。
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM incident_publication)
               AND NOT EXISTS (SELECT 1 FROM incident_revision) THEN
                ALTER TABLE probe_incident DROP COLUMN publication_version;
                ALTER TABLE cross_domain_incident DROP COLUMN publication_version;
                DROP TABLE incident_revision;
                DROP TABLE incident_publication;
            END IF;
        END $$
    """)
