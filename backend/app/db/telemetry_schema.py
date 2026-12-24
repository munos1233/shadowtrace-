"""0085 遥测增量聚合脏桶触发器定义。已有库升级与隔离库共用同一规则。"""

SOURCE_DIRTY_INSERT_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_source_ins() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT source_tenant_id, connector_id, board_bucket, 1, now()
    FROM new_rows
    WHERE board_bucket IS NOT NULL
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

SOURCE_DIRTY_UPDATE_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_source_upd() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT tenant_id, device_id, bucket, 1, now()
    FROM (
        SELECT o.source_tenant_id AS tenant_id, o.connector_id AS device_id, o.board_bucket AS bucket
        FROM old_rows o
        JOIN new_rows n ON n.source_record_id = o.source_record_id
        WHERE o.board_bucket IS NOT NULL
          AND (
              n.source_tenant_id IS DISTINCT FROM o.source_tenant_id
              OR n.connector_id IS DISTINCT FROM o.connector_id
              OR n.source_product IS DISTINCT FROM o.source_product
              OR n.board_bucket IS DISTINCT FROM o.board_bucket
              OR n.board_seen_at IS DISTINCT FROM o.board_seen_at
              OR n.board_last_at IS DISTINCT FROM o.board_last_at
              OR n.board_weight IS DISTINCT FROM o.board_weight
              OR n.board_event_name IS DISTINCT FROM o.board_event_name
              OR n.board_event_type IS DISTINCT FROM o.board_event_type
              OR n.board_severity IS DISTINCT FROM o.board_severity
              OR n.board_bundle IS DISTINCT FROM o.board_bundle
              OR n.board_process IS DISTINCT FROM o.board_process
              OR n.board_pid IS DISTINCT FROM o.board_pid
              OR n.board_uid IS DISTINCT FROM o.board_uid
              OR n.board_probe_key IS DISTINCT FROM o.board_probe_key
              OR n.board_chain_rule IS DISTINCT FROM o.board_chain_rule
              OR n.board_ioc_rule IS DISTINCT FROM o.board_ioc_rule
              OR n.board_window_valid IS DISTINCT FROM o.board_window_valid
              OR n.board_clock_segment IS DISTINCT FROM o.board_clock_segment
              OR n.board_rule_revision IS DISTINCT FROM o.board_rule_revision
              OR n.board_gap_reason IS DISTINCT FROM o.board_gap_reason
          )
        UNION
        SELECT n.source_tenant_id AS tenant_id, n.connector_id AS device_id, n.board_bucket AS bucket
        FROM old_rows o
        JOIN new_rows n ON n.source_record_id = o.source_record_id
        WHERE n.board_bucket IS NOT NULL
          AND (
              n.source_tenant_id IS DISTINCT FROM o.source_tenant_id
              OR n.connector_id IS DISTINCT FROM o.connector_id
              OR n.source_product IS DISTINCT FROM o.source_product
              OR n.board_bucket IS DISTINCT FROM o.board_bucket
              OR n.board_seen_at IS DISTINCT FROM o.board_seen_at
              OR n.board_last_at IS DISTINCT FROM o.board_last_at
              OR n.board_weight IS DISTINCT FROM o.board_weight
              OR n.board_event_name IS DISTINCT FROM o.board_event_name
              OR n.board_event_type IS DISTINCT FROM o.board_event_type
              OR n.board_severity IS DISTINCT FROM o.board_severity
              OR n.board_bundle IS DISTINCT FROM o.board_bundle
              OR n.board_process IS DISTINCT FROM o.board_process
              OR n.board_pid IS DISTINCT FROM o.board_pid
              OR n.board_uid IS DISTINCT FROM o.board_uid
              OR n.board_probe_key IS DISTINCT FROM o.board_probe_key
              OR n.board_chain_rule IS DISTINCT FROM o.board_chain_rule
              OR n.board_ioc_rule IS DISTINCT FROM o.board_ioc_rule
              OR n.board_window_valid IS DISTINCT FROM o.board_window_valid
              OR n.board_clock_segment IS DISTINCT FROM o.board_clock_segment
              OR n.board_rule_revision IS DISTINCT FROM o.board_rule_revision
              OR n.board_gap_reason IS DISTINCT FROM o.board_gap_reason
          )
    ) touched
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

SOURCE_DIRTY_DELETE_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_source_del() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT source_tenant_id, connector_id, board_bucket, 1, now()
    FROM old_rows
    WHERE board_bucket IS NOT NULL
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

LINK_DIRTY_INSERT_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_link_ins() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT s.source_tenant_id, s.connector_id, s.board_bucket, 1, now()
    FROM new_rows l
    JOIN source_object s ON s.source_record_id = l.source_record_id
    WHERE s.board_bucket IS NOT NULL
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

LINK_DIRTY_UPDATE_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_link_upd() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT s.source_tenant_id, s.connector_id, s.board_bucket, 1, now()
    FROM (
        SELECT source_record_id FROM old_rows
        UNION
        SELECT source_record_id FROM new_rows
    ) l
    JOIN source_object s ON s.source_record_id = l.source_record_id
    WHERE s.board_bucket IS NOT NULL
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

LINK_DIRTY_DELETE_FN = """
CREATE OR REPLACE FUNCTION soc_telemetry_dirty_link_del() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_telemetry_dirty (tenant_id, device_id, bucket, dirty_seq, dirty_at)
    SELECT DISTINCT s.source_tenant_id, s.connector_id, s.board_bucket, 1, now()
    FROM old_rows l
    JOIN source_object s ON s.source_record_id = l.source_record_id
    WHERE s.board_bucket IS NOT NULL
    ORDER BY 1, 2, 3
    ON CONFLICT (tenant_id, device_id, bucket)
    DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1, dirty_at = now();
    RETURN NULL;
END
$$
"""

TELEMETRY_TRIGGER_FUNCTIONS = (
    SOURCE_DIRTY_INSERT_FN,
    SOURCE_DIRTY_UPDATE_FN,
    SOURCE_DIRTY_DELETE_FN,
    LINK_DIRTY_INSERT_FN,
    LINK_DIRTY_UPDATE_FN,
    LINK_DIRTY_DELETE_FN,
)

TELEMETRY_TRIGGERS = (
    """
    CREATE TRIGGER soc_telemetry_dirty_source_ins
    AFTER INSERT ON source_object
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_source_ins()
    """,
    """
    CREATE TRIGGER soc_telemetry_dirty_source_upd
    AFTER UPDATE ON source_object
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_source_upd()
    """,
    """
    CREATE TRIGGER soc_telemetry_dirty_source_del
    AFTER DELETE ON source_object
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_source_del()
    """,
    """
    CREATE TRIGGER soc_telemetry_dirty_link_ins
    AFTER INSERT ON source_event_link
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_link_ins()
    """,
    """
    CREATE TRIGGER soc_telemetry_dirty_link_upd
    AFTER UPDATE ON source_event_link
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_link_upd()
    """,
    """
    CREATE TRIGGER soc_telemetry_dirty_link_del
    AFTER DELETE ON source_event_link
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_telemetry_dirty_link_del()
    """,
)

TELEMETRY_DROP_DDL = (
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_source_ins ON source_object",
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_source_upd ON source_object",
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_source_del ON source_object",
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_link_ins ON source_event_link",
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_link_upd ON source_event_link",
    "DROP TRIGGER IF EXISTS soc_telemetry_dirty_link_del ON source_event_link",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_source_ins()",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_source_upd()",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_source_del()",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_link_ins()",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_link_upd()",
    "DROP FUNCTION IF EXISTS soc_telemetry_dirty_link_del()",
)

TELEMETRY_TRIGGER_NAMES = (
    ("source_object", "soc_telemetry_dirty_source_ins"),
    ("source_object", "soc_telemetry_dirty_source_upd"),
    ("source_object", "soc_telemetry_dirty_source_del"),
    ("source_event_link", "soc_telemetry_dirty_link_ins"),
    ("source_event_link", "soc_telemetry_dirty_link_upd"),
    ("source_event_link", "soc_telemetry_dirty_link_del"),
)
