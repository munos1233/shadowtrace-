"""0087 调查分组脏状态触发器定义。已有库升级与隔离库共用同一规则。"""

IG_DIRTY_EVENT_INSERT_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_event_ins() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT
        creation_source_ref->>'source_tenant_id',
        creation_source_ref->>'connector_id',
        1,
        0,
        now()
    FROM new_rows
    WHERE creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe')
      AND severity IN ('critical', 'high')
      AND COALESCE(creation_source_ref->>'source_tenant_id', '') <> ''
      AND COALESCE(creation_source_ref->>'connector_id', '') <> ''
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

IG_DIRTY_EVENT_UPDATE_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_event_upd() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT tenant_id, device_id, 1, 0, now()
    FROM (
        SELECT
            o.creation_source_ref->>'source_tenant_id' AS tenant_id,
            o.creation_source_ref->>'connector_id' AS device_id
        FROM old_rows o
        JOIN new_rows n ON n.event_id = o.event_id
        WHERE o.creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe')
          AND o.severity IN ('critical', 'high')
          AND (
              n.severity IS DISTINCT FROM o.severity
              OR n.status IS DISTINCT FROM o.status
              OR n.closed_at IS DISTINCT FROM o.closed_at
              OR n.current_primary_source_record_id IS DISTINCT FROM o.current_primary_source_record_id
              OR n.creation_source_ref IS DISTINCT FROM o.creation_source_ref
              OR n.raw_alert_snapshot IS DISTINCT FROM o.raw_alert_snapshot
          )
        UNION
        SELECT
            n.creation_source_ref->>'source_tenant_id' AS tenant_id,
            n.creation_source_ref->>'connector_id' AS device_id
        FROM old_rows o
        JOIN new_rows n ON n.event_id = o.event_id
        WHERE n.creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe')
          AND n.severity IN ('critical', 'high')
          AND (
              n.severity IS DISTINCT FROM o.severity
              OR n.status IS DISTINCT FROM o.status
              OR n.closed_at IS DISTINCT FROM o.closed_at
              OR n.current_primary_source_record_id IS DISTINCT FROM o.current_primary_source_record_id
              OR n.creation_source_ref IS DISTINCT FROM o.creation_source_ref
              OR n.raw_alert_snapshot IS DISTINCT FROM o.raw_alert_snapshot
          )
    ) touched
    WHERE COALESCE(tenant_id, '') <> '' AND COALESCE(device_id, '') <> ''
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

IG_DIRTY_EVENT_DELETE_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_event_del() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT
        creation_source_ref->>'source_tenant_id',
        creation_source_ref->>'connector_id',
        1,
        0,
        now()
    FROM old_rows
    WHERE creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe')
      AND severity IN ('critical', 'high')
      AND COALESCE(creation_source_ref->>'source_tenant_id', '') <> ''
      AND COALESCE(creation_source_ref->>'connector_id', '') <> ''
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

IG_DIRTY_SOURCE_INSERT_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_source_ins() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT n.source_tenant_id, n.connector_id, 1, 0, now()
    FROM new_rows n
    WHERE n.source_product IN ('ohos_edr_probe', 'ohos_probe')
      AND (
          n.raw_payload#>>'{source,eventName}' = 'RANSOMWARE_ACTIVITY'
          OR EXISTS (
              SELECT 1 FROM probe_investigation_group_ref r
              WHERE r.source_tenant_id = n.source_tenant_id
                AND r.device_id = n.connector_id
                AND r.source_object_id = n.source_object_id
          )
      )
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

IG_DIRTY_SOURCE_UPDATE_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_source_upd() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT tenant_id, device_id, 1, 0, now()
    FROM (
        SELECT o.source_tenant_id AS tenant_id, o.connector_id AS device_id
        FROM old_rows o
        JOIN new_rows n ON n.source_record_id = o.source_record_id
        WHERE o.source_product IN ('ohos_edr_probe', 'ohos_probe')
          AND (
              n.source_tenant_id IS DISTINCT FROM o.source_tenant_id
              OR n.connector_id IS DISTINCT FROM o.connector_id
              OR n.source_product IS DISTINCT FROM o.source_product
              OR n.source_object_id IS DISTINCT FROM o.source_object_id
              OR n.current_state_version IS DISTINCT FROM o.current_state_version
              OR (n.normalized->>'withdrawn') IS DISTINCT FROM (o.normalized->>'withdrawn')
              OR (n.raw_payload->>'bootId') IS DISTINCT FROM (o.raw_payload->>'bootId')
              OR (n.raw_payload#>>'{source,eventName}') IS DISTINCT FROM (o.raw_payload#>>'{source,eventName}')
              OR (n.raw_payload#>>'{payload,fileObjectId}') IS DISTINCT FROM (o.raw_payload#>>'{payload,fileObjectId}')
              OR (n.raw_payload#>>'{payload,representativeIds}') IS DISTINCT FROM (o.raw_payload#>>'{payload,representativeIds}')
          )
          AND (
              o.raw_payload#>>'{source,eventName}' = 'RANSOMWARE_ACTIVITY'
              OR EXISTS (
                  SELECT 1 FROM probe_investigation_group_ref r
                  WHERE r.source_tenant_id = o.source_tenant_id
                    AND r.device_id = o.connector_id
                    AND r.source_object_id = o.source_object_id
              )
          )
        UNION
        SELECT n.source_tenant_id AS tenant_id, n.connector_id AS device_id
        FROM old_rows o
        JOIN new_rows n ON n.source_record_id = o.source_record_id
        WHERE n.source_product IN ('ohos_edr_probe', 'ohos_probe')
          AND (
              n.source_tenant_id IS DISTINCT FROM o.source_tenant_id
              OR n.connector_id IS DISTINCT FROM o.connector_id
              OR n.source_product IS DISTINCT FROM o.source_product
              OR n.source_object_id IS DISTINCT FROM o.source_object_id
              OR n.current_state_version IS DISTINCT FROM o.current_state_version
              OR (n.normalized->>'withdrawn') IS DISTINCT FROM (o.normalized->>'withdrawn')
              OR (n.raw_payload->>'bootId') IS DISTINCT FROM (o.raw_payload->>'bootId')
              OR (n.raw_payload#>>'{source,eventName}') IS DISTINCT FROM (o.raw_payload#>>'{source,eventName}')
              OR (n.raw_payload#>>'{payload,fileObjectId}') IS DISTINCT FROM (o.raw_payload#>>'{payload,fileObjectId}')
              OR (n.raw_payload#>>'{payload,representativeIds}') IS DISTINCT FROM (o.raw_payload#>>'{payload,representativeIds}')
          )
          AND (
              n.raw_payload#>>'{source,eventName}' = 'RANSOMWARE_ACTIVITY'
              OR EXISTS (
                  SELECT 1 FROM probe_investigation_group_ref r
                  WHERE r.source_tenant_id = n.source_tenant_id
                    AND r.device_id = n.connector_id
                    AND r.source_object_id = n.source_object_id
              )
          )
    ) touched
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

IG_DIRTY_SOURCE_DELETE_FN = """
CREATE OR REPLACE FUNCTION soc_ig_dirty_source_del() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe_investigation_group_state (source_tenant_id, device_id, dirty_seq, synced_seq, updated_at)
    SELECT DISTINCT o.source_tenant_id, o.connector_id, 1, 0, now()
    FROM old_rows o
    WHERE o.source_product IN ('ohos_edr_probe', 'ohos_probe')
      AND (
          o.raw_payload#>>'{source,eventName}' = 'RANSOMWARE_ACTIVITY'
          OR EXISTS (
              SELECT 1 FROM probe_investigation_group_ref r
              WHERE r.source_tenant_id = o.source_tenant_id
                AND r.device_id = o.connector_id
                AND r.source_object_id = o.source_object_id
          )
      )
    ORDER BY 1, 2
    ON CONFLICT (source_tenant_id, device_id)
    DO UPDATE SET dirty_seq = probe_investigation_group_state.dirty_seq + 1, updated_at = now();
    RETURN NULL;
END
$$
"""

INVESTIGATION_GROUP_TRIGGER_FUNCTIONS = (
    IG_DIRTY_EVENT_INSERT_FN,
    IG_DIRTY_EVENT_UPDATE_FN,
    IG_DIRTY_EVENT_DELETE_FN,
    IG_DIRTY_SOURCE_INSERT_FN,
    IG_DIRTY_SOURCE_UPDATE_FN,
    IG_DIRTY_SOURCE_DELETE_FN,
)

INVESTIGATION_GROUP_TRIGGERS = (
    """
    CREATE TRIGGER soc_ig_dirty_event_ins
    AFTER INSERT ON security_event
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_event_ins()
    """,
    """
    CREATE TRIGGER soc_ig_dirty_event_upd
    AFTER UPDATE ON security_event
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_event_upd()
    """,
    """
    CREATE TRIGGER soc_ig_dirty_event_del
    AFTER DELETE ON security_event
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_event_del()
    """,
    """
    CREATE TRIGGER soc_ig_dirty_source_ins
    AFTER INSERT ON source_object
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_source_ins()
    """,
    """
    CREATE TRIGGER soc_ig_dirty_source_upd
    AFTER UPDATE ON source_object
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_source_upd()
    """,
    """
    CREATE TRIGGER soc_ig_dirty_source_del
    AFTER DELETE ON source_object
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION soc_ig_dirty_source_del()
    """,
)

INVESTIGATION_GROUP_DROP_DDL = (
    "DROP TRIGGER IF EXISTS soc_ig_dirty_event_ins ON security_event",
    "DROP TRIGGER IF EXISTS soc_ig_dirty_event_upd ON security_event",
    "DROP TRIGGER IF EXISTS soc_ig_dirty_event_del ON security_event",
    "DROP TRIGGER IF EXISTS soc_ig_dirty_source_ins ON source_object",
    "DROP TRIGGER IF EXISTS soc_ig_dirty_source_upd ON source_object",
    "DROP TRIGGER IF EXISTS soc_ig_dirty_source_del ON source_object",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_event_ins()",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_event_upd()",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_event_del()",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_source_ins()",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_source_upd()",
    "DROP FUNCTION IF EXISTS soc_ig_dirty_source_del()",
)

INVESTIGATION_GROUP_TRIGGER_NAMES = (
    ("security_event", "soc_ig_dirty_event_ins"),
    ("security_event", "soc_ig_dirty_event_upd"),
    ("security_event", "soc_ig_dirty_event_del"),
    ("source_object", "soc_ig_dirty_source_ins"),
    ("source_object", "soc_ig_dirty_source_upd"),
    ("source_object", "soc_ig_dirty_source_del"),
)
