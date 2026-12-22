-- 只注入发行门禁自己的临时旧库。保留真实的旧版列和约束。
INSERT INTO behavior_observation (
    observation_id, source_tenant_id, detection_scope_id, source_product, connector_id,
    source_kind, source_object_id, source_revision, source_ref, observed_at, ingested_at,
    entity_refs, normalized_attributes, schema_version, projection_schema_version,
    content_hash, observation_hash, idempotency_key, provenance
)
SELECT k, 'test', 'scope', 'business_audit', 'lab', 'log', k, 1, '{}', now(), now(),
       '[]', '{"account_id":"a","session_id":"s"}', '1', '1', k, k, k, '{}'
FROM (VALUES ('old-a'), ('old-b')) AS sample(k);

INSERT INTO sequence_shadow_cursor (
    cursor_id, source_tenant_id, detection_scope_id, rule_id, rule_version,
    sequence_hash, consumed_ingested_at, consumed_observation_id
) VALUES ('old', 'test', 'scope', 'rule', 1, 'hash', now(), 'old-b');

INSERT INTO probe_uplink_receipt (device_id, delivery_id, command_id, receipt)
VALUES ('lab', repeat('a',64), 'old-cmd', '{"evidence":"retained","rollbackSupported":false}');
