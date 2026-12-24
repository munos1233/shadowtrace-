"""独立告警证据版本、跨案件处置义务、主机续算标志。"""

from alembic import op

from app.db.investigation_schema import EVIDENCE_CLOCK, EVIDENCE_TRIGGER

revision = "0075_investigation"
down_revision = "0074_receipt_consensus"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE security_event ADD investigation_version bigint NOT NULL DEFAULT 1")
    op.execute("""
        UPDATE security_event SET investigation_version = row_version
        WHERE row_version > 1
          AND creation_source_ref->>'source_product' IN ('ohos_probe','ohos_edr_probe')
    """)
    op.execute(EVIDENCE_CLOCK)
    op.execute(EVIDENCE_TRIGGER)
    op.execute("ALTER TABLE probe_incident ADD recheck_pending boolean NOT NULL DEFAULT false")
    op.execute("""
        CREATE TABLE incident_obligation (
            source_tenant_id varchar NOT NULL, command_id varchar NOT NULL,
            event_id varchar NOT NULL, incident_ids varchar[] NOT NULL,
            binding jsonb NOT NULL, actor varchar NOT NULL, pending boolean NOT NULL DEFAULT true,
            PRIMARY KEY (source_tenant_id,command_id))
    """)
    op.execute(
        "CREATE INDEX ix_obligation_event ON incident_obligation "
        "(source_tenant_id,event_id,pending)"
    )
    op.execute("CREATE INDEX ix_obligation_cases ON incident_obligation USING gin (incident_ids)")
    op.execute("""CREATE INDEX ix_work_other_responses
                  ON incident_work_log USING gin (details jsonb_path_ops)
                  WHERE state = 'resolved'""")
    # 只从明确要求处置的原始复核恢复绑定。后续文字复核、换人、无处置办结不履行义务。
    op.execute("""
        WITH requests AS (
          SELECT source_tenant_id AS tenant, incident_id AS cid, publication_version AS v,
                 revision AS n, actor, details->'response' AS proof
          FROM incident_work_log WHERE operation='review'
            AND details->>'outcome'='response_required'
        ), latest AS (
          SELECT DISTINCT ON (tenant,cid,proof->>'event_id',proof->>'device_id',
                              proof->'operations',proof->>'watch_digest') *
          FROM requests WHERE proof->>'command_id' IS NOT NULL AND proof->>'event_id' IS NOT NULL
          ORDER BY tenant,cid,proof->>'event_id',proof->>'device_id',proof->'operations',
                   proof->>'watch_digest',v DESC,n DESC
        ), checked AS (
          SELECT latest.*, NOT EXISTS (
            SELECT 1 FROM incident_work_log l
            WHERE l.source_tenant_id=tenant AND l.incident_id=cid
            AND (l.publication_version,l.revision)>(v,n) AND l.state='resolved'
            AND l.details->>'outcome'='response_required'
            AND l.details#>'{response,effective}'='true'::jsonb
            AND l.details#>>'{response,command_id}'=proof->>'command_id'
            AND l.details#>>'{response,event_id}'=proof->>'event_id'
            AND l.details#>>'{response,device_id}'=proof->>'device_id'
            AND l.details#>>'{response,action_id}'=proof->>'action_id'
            AND l.details#>'{response,operations}'=proof->'operations'
            AND l.details#>>'{response,watch_digest}' IS NOT DISTINCT FROM proof->>'watch_digest'
            AND l.details#>>'{response,target_digest}'=proof->>'target_digest'
            AND l.details#>>'{response,approval_id}'=proof->>'approval_id'
            AND l.details#>'{response,approval_cycle}'=proof->'approval_cycle'
            AND NOT EXISTS (SELECT 1 FROM incident_work_log r
               WHERE r.source_tenant_id=tenant AND r.incident_id=cid
               AND (r.publication_version,r.revision)>(l.publication_version,l.revision)
               AND r.details->>'response_required'='true')
          ) AS pending
          FROM latest
        ), grouped AS (
          SELECT tenant, proof->>'command_id' AS cmd, array_agg(DISTINCT cid) AS cases,
                 (array_agg(actor ORDER BY pending DESC, cid))[1] AS actor,
                 (array_agg(proof ORDER BY pending DESC, cid))[1] AS proof,
                 bool_or(pending) AS pending
          FROM checked GROUP BY tenant,proof->>'command_id'
        )
        INSERT INTO incident_obligation
            (source_tenant_id,command_id,event_id,incident_ids,binding,actor,pending)
        SELECT tenant, cmd, proof->>'event_id',
               array_append(cases, 'alert-' || (proof->>'event_id'))::varchar[],
               jsonb_build_object('command_id', proof->'command_id','device_id', proof->'device_id',
                 'event_id', proof->'event_id','action_id',proof->'action_id',
                 'approval_id', proof->'approval_id','approval_cycle',proof->'approval_cycle',
                 'operations',proof->'operations','watch_digest',proof->'watch_digest',
                 'target_digest',proof->'target_digest'), actor, pending
        FROM grouped
    """)
    # 已经并案的告警也必须立即受保护，避免历史重算完成前出现办结窗口。
    op.execute("""
        WITH links AS (
            SELECT d.source_tenant_id, d.command_id, c.incident_id
            FROM incident_obligation d
            JOIN security_event e ON e.event_id=d.event_id
            JOIN behavior_observation o ON o.source_tenant_id=d.source_tenant_id
             AND o.source_tenant_id=e.creation_source_ref->>'source_tenant_id'
             AND o.connector_id=e.creation_source_ref->>'connector_id'
             AND o.source_product=e.creation_source_ref->>'source_product'
             AND o.source_kind=e.creation_source_ref->>'source_kind'
             AND o.source_object_id=e.creation_source_ref->>'source_object_id'
            JOIN (SELECT source_tenant_id, incident_id, observation_ids FROM probe_incident
                  UNION ALL SELECT source_tenant_id, incident_id, observation_ids
                  FROM cross_domain_incident) c
             ON c.source_tenant_id=d.source_tenant_id AND c.observation_ids ? o.observation_id
        )
        UPDATE incident_obligation d SET incident_ids = ARRAY(
            SELECT DISTINCT unnest(d.incident_ids) UNION
            SELECT incident_id FROM links l WHERE l.source_tenant_id=d.source_tenant_id
                                             AND l.command_id=d.command_id)
    """)


def downgrade():
    op.execute("DROP INDEX ix_work_other_responses")
    op.drop_table("incident_obligation")
    op.execute("ALTER TABLE probe_incident DROP recheck_pending")
    op.execute("DROP TRIGGER soc_evidence_version ON security_event")
    op.execute("DROP FUNCTION soc_evidence_clock()")
    op.execute("ALTER TABLE security_event DROP investigation_version")
