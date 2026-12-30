"""案件和可执行映射的只读互查。上下文不进证据集、模型输入、审批或处置。"""

import re

from sqlalchemy import case, select

from app.adapters.contracts import get_telemetry_evidence_port
from app.db.models import BehaviorObservation as Obs
from app.db.models import ProbeIncident as Case
from app.db.models import SecurityEvent as Alert
from app.db.models import SourceEventLink as Link
from app.db.models import SourceObject as Source
from app.services import probe_incident_assembler as assembler
from app.services.correlation_worker import _BOOT, _PID, _TICKS
from app.services.incident_publication import current_evidence

MAPPING = "MEM_SUSPICIOUS_EXEC_MAPPING"
PRODUCTS = ("ohos_edr_probe", "ohos_probe")
LIMIT = 32


def _scope(tenant, device):
    # 仅当前投影，旧来源和迟到的修订不参与关联。
    return (
        select(Obs, case(
            (Source.normalized["exec_revision"].astext.is_not(None),
             Source.normalized[("attributes", "raw_alert_snapshot")]),
            else_=Source.raw_payload,
        ))
        .join(Source, Source.source_record_id == Obs.provenance["source_record_id"].astext)
        .where(
            Obs.source_tenant_id == tenant,
            Obs.connector_id == device,
            Obs.source_kind == "alert",
            Obs.source_product.in_(PRODUCTS),
            Source.source_tenant_id == tenant,
            Source.connector_id == device,
            Source.source_product == Obs.source_product,
            Source.source_kind == Obs.source_kind,
            Source.source_object_id == Obs.source_object_id,
            Source.current_state_version == Obs.source_revision,
            ~assembler._replaced(),
        )
    )


def _generation(boot, pid, ticks):
    return (_BOOT == boot, _PID == str(pid), _TICKS == str(ticks))


def _mappings(tenant, device):
    ref = Alert.creation_source_ref
    return (
        _scope(tenant, device)
        .add_columns(Alert.event_id)
        .join(Link, Link.source_record_id == Source.source_record_id)
        .join(Alert, Alert.event_id == Link.event_id)
        .where(
            Obs.action == "mapping_signal",
            Obs.normalized_attributes["source_event_name"].astext == MAPPING,
            ref["source_tenant_id"].astext == tenant,
            ref["connector_id"].astext == device,
            ref["source_kind"].astext == "alert",
            ref["source_product"].astext == Source.source_product,
            ref["source_object_id"].astext == Source.source_object_id,
        )
    )


def _identity(row, raw, *, mapping):
    source, subject, payload = (raw.get(k) for k in ("source", "subject", "payload"))
    if not all(isinstance(x, dict) for x in (source, subject, payload)):
        return None
    if (
        raw.get("deviceId") != row.connector_id
        or get_telemetry_evidence_port().logical_id(raw) != row.source_object_id
        or get_telemetry_evidence_port().withdrawn(raw)
        or payload.get("subjectObservation") == "fd_candidate"
        or payload.get("processIdentityTiming") == "live_lookup"
    ):
        return None
    pid, ticks, gen = (subject.get(k) for k in ("pid", "startTicks", "execGen"))
    boot, observer, path = raw.get("bootId"), raw.get("processObserverId"), subject.get("exePath")
    if (
        not isinstance(boot, str)
        or not assembler._boot(boot)
        or not assembler._pid(pid)
        or not assembler._ticks(ticks)
        or not assembler._ticks(gen)
        or not isinstance(observer, str)
        or not re.fullmatch(r"[0-9]{1,10}-[0-9]{1,20}", observer)
        or not isinstance(path, str)
        or not path
        or assembler.normalize_file_path(path) != path
    ):
        return None
    identity = boot, pid, ticks, gen, observer
    if mapping:
        if (
            raw.get("category"),
            source.get("layer"),
            source.get("domain"),
            source.get("eventName"),
        ) != ("A4_MEM_INJECT", "KERNEL_PROCFS", "MEM", MAPPING) or payload.get("filePath") != path:
            return None
    else:
        fact = assembler._fact(row)
        if (
            source.get("eventName") != "PROC_EXEC"
            or raw.get("category") != "A1_PROCESS"
            or source.get("layer") not in ("KERNEL_NETLINK", "KERNEL_PROCFS", "KERNEL_AUDIT")
            or not fact
            or fact["kind"] != "exec"
            or fact["path"] != path
            or assembler._trusted(fact) != identity
        ):
            return None
    return (*identity, path, row.source_product)


def _case_matches(case, identity):
    return (case.boot_id, case.pid, case.start_ticks, case.exec_gen, case.file_path) == (
        *identity[:4],
        identity[5],
    )


def _window(at):
    return Obs.observed_at.between(at - assembler.STEP_GAP, at + assembler.STEP_GAP)


async def for_case(db, case):
    executions = _scope(case.source_tenant_id, case.device_id).where(
        Obs.observation_id.in_(case.observation_ids), Obs.action == "execute"
    )
    for execution, raw in await db.execute(executions):
        identity = _identity(execution, raw, mapping=False)
        if not identity or not _case_matches(case, identity):
            continue
        stmt = (
            _mappings(case.source_tenant_id, case.device_id)
            .where(
                *_generation(*identity[:3]),
                _window(execution.observed_at),
                Obs.source_product == execution.source_product,
                Source.raw_payload["processObserverId"].astext == identity[4],
                Source.raw_payload[("subject", "execGen")].astext == str(identity[3]),
                Source.raw_payload[("payload", "filePath")].astext == case.file_path,
            )
            .order_by(Obs.observed_at.desc(), Alert.event_id)
            .limit(LIMIT + 1)
        )
        rows = (await db.execute(stmt)).all()
        return [
            {
                "event_id": eid,
                "observed_at": obs.observed_at.isoformat(),
                "relation": "same_execution",
            }
            for obs, data, eid in rows[:LIMIT]
            if _identity(obs, data, mapping=True) == identity
        ], len(rows) > LIMIT
    return [], False


async def for_alert(db, ref, event_id):
    anchor = _mappings(ref.source_tenant_id, ref.connector_id).where(
        Alert.event_id == event_id,
        Source.source_product == ref.source_product,
        Source.source_object_id == ref.source_object_id,
    )
    rows = (await db.execute(anchor.limit(2))).all()
    if len(rows) != 1:
        return [], False
    obs, raw, _ = rows[0]
    identity = _identity(obs, raw, mapping=True)
    if not identity:
        return [], False
    stmt = (
        _scope(ref.source_tenant_id, ref.connector_id)
        .add_columns(Case)
        .join(Case, Case.observation_ids.has_key(Obs.observation_id))
        .where(
            *_generation(*identity[:3]),
            _window(obs.observed_at),
            Obs.action == "execute",
            Obs.source_product == ref.source_product,
            Case.source_tenant_id == ref.source_tenant_id,
            Case.device_id == ref.connector_id,
            Case.file_path == identity[5],
            Case.boot_id == identity[0],
            Case.pid == identity[1],
            Case.start_ticks == identity[2],
            Case.exec_gen == identity[3],
            current_evidence(Case.observation_ids),
        )
        .order_by(Case.last_seen.desc(), Case.incident_id)
        .limit(LIMIT + 1)
    )
    rows = (await db.execute(stmt)).all()
    return [
        {"incident_id": case.incident_id, "relation": "same_execution"}
        for execution, data, case in rows[:LIMIT]
        if _identity(execution, data, mapping=False) == identity
    ], len(rows) > LIMIT
