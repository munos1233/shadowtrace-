"""0075 的证据时钟定义。已有库升级与新建隔离库共用相同规则。"""

EVIDENCE_CLOCK = """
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
EVIDENCE_TRIGGER = """
CREATE TRIGGER soc_evidence_version BEFORE UPDATE ON security_event
FOR EACH ROW EXECUTE FUNCTION soc_evidence_clock()
"""
