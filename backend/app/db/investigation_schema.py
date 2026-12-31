"""0075 的证据时钟定义。已有库升级与新建隔离库共用相同规则。"""

EVIDENCE_CLOCK_0075 = """
CREATE OR REPLACE FUNCTION soc_evidence_clock() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.investigation_version := OLD.investigation_version;
    IF (OLD.severity IN ('high','critical') OR OLD.investigation_version > 1)
       AND (NEW.severity IS DISTINCT FROM OLD.severity
       OR NEW.creation_source_ref IS DISTINCT FROM OLD.creation_source_ref
       OR NEW.entities IS DISTINCT FROM OLD.entities
       OR NEW.current_primary_source_record_id IS DISTINCT FROM OLD.current_primary_source_record_id
       OR NEW.raw_alert_snapshot IS DISTINCT FROM OLD.raw_alert_snapshot
       OR NEW.raw_alert_ids IS DISTINCT FROM OLD.raw_alert_ids
       OR NEW.final_verdict IS DISTINCT FROM OLD.final_verdict
       OR (OLD.status = 'closed' AND NEW.status <> 'closed')) THEN
        NEW.investigation_version := OLD.investigation_version + 1;
    END IF;
    RETURN NEW;
END
$$
"""

# 所有可调查事件都要使过期预览失效，包括初始为低等级的事件。
EVIDENCE_CLOCK = """
CREATE OR REPLACE FUNCTION soc_evidence_clock() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.investigation_version := OLD.investigation_version;
    IF (NEW.severity IS DISTINCT FROM OLD.severity
       OR NEW.event_type IS DISTINCT FROM OLD.event_type
       OR NEW.source_reference_snapshots IS DISTINCT FROM OLD.source_reference_snapshots
       OR NEW.disposition_policy IS DISTINCT FROM OLD.disposition_policy
       OR NEW.disposition_source_ref IS DISTINCT FROM OLD.disposition_source_ref
       OR NEW.creation_source_ref IS DISTINCT FROM OLD.creation_source_ref
       OR NEW.entities IS DISTINCT FROM OLD.entities
       OR NEW.current_primary_source_record_id IS DISTINCT FROM OLD.current_primary_source_record_id
       OR NEW.raw_alert_snapshot IS DISTINCT FROM OLD.raw_alert_snapshot
       OR NEW.raw_alert_ids IS DISTINCT FROM OLD.raw_alert_ids
       OR NEW.final_verdict IS DISTINCT FROM OLD.final_verdict
       OR (OLD.status = 'closed' AND NEW.status <> 'closed')) THEN
        NEW.investigation_version := OLD.investigation_version + 1;
    END IF;
    RETURN NEW;
END
$$
"""
# 保留旧迁移使用的函数体。轮询时间和游标变化不影响证据时钟。
EVIDENCE_CLOCK_0084 = EVIDENCE_CLOCK.replace(
    "IF (NEW.severity",
    """IF (NEW.evidence_digest IS DISTINCT FROM OLD.evidence_digest
       OR NEW.primary_conflict IS DISTINCT FROM OLD.primary_conflict
       OR NEW.severity""",
)
EVIDENCE_TRIGGER = """
CREATE TRIGGER soc_evidence_version BEFORE UPDATE ON security_event
FOR EACH ROW EXECUTE FUNCTION soc_evidence_clock()
"""
