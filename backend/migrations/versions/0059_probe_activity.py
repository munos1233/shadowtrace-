"""按目录折叠现存待核索引。保留行为观察、证据版本与来源。"""

import sqlalchemy as sa
from alembic import op

revision = "0059_probe_activity"
down_revision = "0058_probe_signature_archive"
branch_labels = None
depends_on = None


def upgrade():
    table = "probe_pending_correlation"
    op.add_column(table, sa.Column("batch_id", sa.String(64)))
    # 老版本一条记录只引用一项。孤立和不符合旧格式的记录各自保留，禁止按同名路径猜测关联。
    op.execute("""
        WITH old AS (
            SELECT n.note_id, n.source_tenant_id, n.device_id, n.file_path, n.reason,
                   o.source_product, o.observation_id, o.observed_at, o.action,
                   coalesce(nullif(o.normalized_attributes->>'boot_id',''),
                       o.normalized_attributes#>>'{attributes,boot_id}') boot,
                   o.normalized_attributes->>'source_event_name' name
            FROM probe_pending_correlation n
            LEFT JOIN behavior_observation o ON o.observation_id=n.observation_ids->>0
                AND jsonb_array_length(n.observation_ids)=1
                AND o.source_tenant_id=n.source_tenant_id AND o.connector_id=n.device_id
        )
        UPDATE probe_pending_correlation n SET batch_id=encode(sha256(convert_to(
            CASE WHEN o.observation_id IS NULL THEN o.note_id
            ELSE array_to_json(ARRAY[o.source_tenant_id, o.source_product, o.device_id,
                CASE WHEN o.boot ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                    THEN o.boot ELSE '?' || o.observation_id END,
                CASE WHEN o.name='PROC_EXEC' OR o.action='execute' THEN 'exec' ELSE 'write' END,
                regexp_replace(o.file_path, '/[^/]*$', ''),
                floor(extract(epoch from o.observed_at)/10)::bigint::text])::text
            END, 'UTF8')), 'hex') FROM old o WHERE o.note_id=n.note_id
    """)
    op.execute("""
        CREATE TEMP TABLE pending_compaction ON COMMIT DROP AS
        SELECT note_id, first_value(note_id) OVER (
            PARTITION BY batch_id, reason, block ORDER BY note_id) AS leader, oid
        FROM (SELECT note_id, batch_id, reason, observation_ids->>0 AS oid,
              (row_number() OVER(PARTITION BY batch_id, reason ORDER BY note_id)-1)/64 AS block
              FROM probe_pending_correlation WHERE jsonb_array_length(observation_ids)=1) n
    """)
    op.execute("""
        UPDATE probe_pending_correlation n SET observation_ids=s.ids FROM
            (SELECT leader,jsonb_agg(oid ORDER BY note_id) ids
             FROM pending_compaction GROUP BY leader) s
        WHERE n.note_id=s.leader
    """)
    op.execute("""
        DELETE FROM probe_pending_correlation n USING pending_compaction c
        WHERE c.note_id<>c.leader AND n.note_id=c.note_id
    """)
    op.alter_column(table, "batch_id", nullable=False)
    op.create_index("ix_probe_pending_batch", table, ["source_tenant_id", "device_id", "batch_id"])
    op.create_index(
        "ix_probe_pending_tail",
        table,
        ["batch_id"],
        postgresql_where=sa.text("jsonb_array_length(observation_ids) < 64"),
    )
    op.execute("""
        CREATE INDEX ix_probe_ransomware_window ON source_object
        (source_tenant_id, source_product, connector_id, (left(raw_payload->>'bootId', 37)),
         (md5(raw_payload#>>'{payload,directory}')), source_updated_at)
        WHERE source_kind='alert' AND raw_payload#>>'{source,eventName}'='RANSOMWARE_ACTIVITY'
    """)


def downgrade():
    # 回退时展开每一个观察，按旧身份重建幂等键。来源过期时保留原索引的路径和观察 ID。
    op.execute("""
        CREATE TEMP TABLE pending_expanded ON COMMIT DROP AS
        SELECT n.*, item.oid,
            coalesce(nullif(o.normalized_attributes->>'file_path',''),
                nullif(o.normalized_attributes#>>'{attributes,file_path}',''),
                nullif(o.normalized_attributes->>'exe_path',''),
                nullif(o.normalized_attributes#>>'{attributes,exe_path}',''), n.file_path) original
        FROM probe_pending_correlation n
        CROSS JOIN LATERAL jsonb_array_elements_text(n.observation_ids) item(oid)
        LEFT JOIN behavior_observation o ON o.observation_id=item.oid
          AND o.source_tenant_id=n.source_tenant_id AND o.connector_id=n.device_id
        WHERE jsonb_array_length(n.observation_ids)>1
    """)
    op.execute("DELETE FROM probe_pending_correlation WHERE jsonb_array_length(observation_ids)>1")
    op.execute("""
        INSERT INTO probe_pending_correlation
          (note_id,source_tenant_id,device_id,file_path,reason,observation_ids,idempotency_key,
           created_at,batch_id)
        SELECT 'ppend-'||left(k,16),source_tenant_id,device_id,original,reason,
               jsonb_build_array(oid),k,
               created_at,batch_id FROM (
            SELECT *,encode(sha256(convert_to(concat_ws('|',source_tenant_id,device_id,
                                        original,reason,oid),
                'UTF8')),'hex') k FROM pending_expanded
        ) e
    """)
    op.drop_index("ix_probe_ransomware_window", table_name="source_object")
    op.drop_index("ix_probe_pending_tail", table_name="probe_pending_correlation")
    op.drop_index("ix_probe_pending_batch", table_name="probe_pending_correlation")
    op.drop_column("probe_pending_correlation", "batch_id")
