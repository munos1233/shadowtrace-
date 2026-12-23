"""案件分派、背景引用和短期调查顺序。"""

from alembic import op

revision = "0071_case_continuity"
down_revision = "0070_ordered_evidence"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("probe_incident", "cross_domain_incident"):
        op.execute(f"""ALTER TABLE {table} ADD work_owner varchar,
            ADD work_due_at timestamptz, ADD work_floor integer NOT NULL DEFAULT 0""")
        # 恢复同一身份旧版已领取的分派。明确退回、升级、撤权后的重新分派不被覆盖。
        scope = (
            "r.snapshot->>'device_id'=c.device_id"
            if table == "probe_incident"
            else "r.snapshot->'identity_scope'=c.identity_scope"
        )
        op.execute(f"""
          UPDATE {table} c SET work_owner=(
            SELECT l.owner FROM incident_work_log l
            JOIN incident_revision r ON r.incident_id=l.incident_id
             AND r.source_tenant_id=l.source_tenant_id AND r.revision=l.publication_version
            WHERE l.source_tenant_id=c.source_tenant_id AND l.incident_id=c.incident_id
             AND l.publication_version<c.publication_version
             AND r.snapshot->>'identity_key'=c.identity_key AND {scope}
            ORDER BY l.publication_version DESC, l.revision DESC LIMIT 1)
          WHERE EXISTS (SELECT 1 FROM incident_work_log w WHERE w.incident_id=c.incident_id
             AND w.source_tenant_id=c.source_tenant_id)
            AND NOT EXISTS (SELECT 1 FROM incident_work_log w WHERE w.incident_id=c.incident_id
             AND w.source_tenant_id=c.source_tenant_id
             AND w.publication_version=c.publication_version)
        """)
    op.execute("""ALTER TABLE cross_domain_incident
       ADD context_version bigint NOT NULL DEFAULT 1,
       ADD context_hash varchar NOT NULL DEFAULT ''""")
    op.execute("""CREATE TABLE incident_background (
        incident_id varchar REFERENCES cross_domain_incident ON DELETE CASCADE,
        observation_id varchar REFERENCES behavior_observation ON DELETE CASCADE,
        PRIMARY KEY (incident_id, observation_id))""")
    op.execute("""CREATE TABLE queue_snapshot (
        token varchar PRIMARY KEY, actor varchar NOT NULL, scope varchar NOT NULL,
        expires_at timestamptz NOT NULL, ordered_ids varchar[] NOT NULL,
        family_counts integer[] NOT NULL, signature varchar NOT NULL)""")
    op.execute("CREATE INDEX ix_queue_snapshot_actor ON queue_snapshot(actor)")
    op.execute("CREATE INDEX ix_queue_snapshot_expires_at ON queue_snapshot(expires_at)")
    # 背景拆分沿用现有重算入口，不重置选证水位。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT min(observation_id), source_tenant_id, now(), 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND (normalized_attributes->>'audit_issuer' IS NULL OR observed_at <= now())
          AND normalized_attributes->>'account_id' IS NOT NULL
          AND normalized_attributes->>'session_id' IS NOT NULL
        GROUP BY source_tenant_id, normalized_attributes->>'account_id',
                 normalized_attributes->>'session_id'
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=now(), attempts=0
    """)

    # 在允许的时钟偏差内，旧程序可能已消费将来的事实。按各自发生时刻单独唤醒。
    op.execute("""
        INSERT INTO correlation_entry (observation_id, source_tenant_id, ready_at, attempts)
        SELECT observation_id, source_tenant_id, observed_at, 0
        FROM behavior_observation
        WHERE source_product IN ('account_audit','business_audit','upload_audit')
          AND normalized_attributes->>'audit_issuer' IS NOT NULL AND observed_at > now()
        ON CONFLICT (observation_id) DO UPDATE SET ready_at=excluded.ready_at, attempts=0
    """)


def downgrade():
    op.drop_table("queue_snapshot")
    op.drop_table("incident_background")
    op.execute("ALTER TABLE cross_domain_incident DROP context_version, DROP context_hash")
    for table in ("probe_incident", "cross_domain_incident"):
        op.execute(f"ALTER TABLE {table} DROP work_owner, DROP work_due_at, DROP work_floor")
