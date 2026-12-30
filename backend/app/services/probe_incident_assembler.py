"""Build investigation cases from probe observations after the source commit."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, literal_column, or_, select, tuple_
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.adapters.contracts import get_telemetry_evidence_port
from app.db import models as orm
from app.services import file_activity_case, incident_work, pending_activity
from app.services import incident_publication as publication
from app.services import probe_fact_links as links
from app.services.detection_rule_resolver import ensure_utc

STEP_GAP = timedelta(seconds=60)
_PID_MAX = 2**31 - 1
_TICK_MAX = 2**63 - 1
_WRITE_ACTIONS = {"create", "modify", "close_write"}
_WRITE_NAMES = {"FILE_CREATE", "FILE_MODIFY", "FILE_CLOSE_WRITE"}
_EXEC_NAMES = {"PROC_EXEC"}
_CONNECT_NAMES = {"NET_CONNECT", "SOCKET_CONNECT", "TCP_CONNECTION"}
_TRUSTED_OBSERVATIONS = {"kernel_event", "proc_snapshot"}
_HEX = set("0123456789abcdef")


def schedule_probe_incidents(session_factory: async_sessionmaker[AsyncSession]) -> None:
    # 唤醒只作提示。工作项已随观察提交，重启和丢失通知均由数据库兜底。
    from app.services.correlation_worker import wake_worker

    wake_worker()


def _fact_type() -> Any:
    row = orm.BehaviorObservation
    kinds = sorted(_WRITE_ACTIONS | {"execute", "connect"})
    names = sorted(
        _WRITE_NAMES
        | _EXEC_NAMES
        | _CONNECT_NAMES
        | {"FILE_MOVED_TO", "FILE_ATTRIB", "FILE_DELETE", "SOCKET_PID_RESOLVED", "SOCKET_CLOSED"}
    )
    return or_(
        row.action.in_(kinds), row.normalized_attributes["source_event_name"].astext.in_(names)
    )


def _replaced() -> Any:
    newer = aliased(orm.BehaviorObservation)
    return (
        select(newer.observation_id)
        .where(newer.supersedes_observation_id == orm.BehaviorObservation.observation_id)
        .exists()
    )


def fact_query() -> Select[tuple[orm.BehaviorObservation]]:
    """仅取组装器可能消费的事实，兼容旧帧只带事件名的情况。"""
    return select(orm.BehaviorObservation).where(_fact_type(), ~_replaced())


async def assemble_probe_incidents(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, int]:
    """显式离线重建入口。实时消费由 correlation_worker 按变更进程推进。"""
    for attempt in range(3):
        try:
            async with session_factory() as session, session.begin():
                expected = await publication.snapshot(session, "probe")
                existing = orm.ProbeIncident
                for tenant, device in await session.execute(
                    select(existing.source_tenant_id, existing.device_id).distinct()
                ):
                    expected.setdefault((tenant, device), 0)
                obs = orm.BehaviorObservation
                rows = await session.execute(select(obs, _replaced()).where(_fact_type()))
                facts, retired, inputs = [], set(), set()
                for row, replaced in rows:
                    scope = row.source_tenant_id, row.connector_id
                    expected.setdefault(scope, 0)
                    if replaced:
                        retired.add((*scope, row.observation_id))
                    else:
                        inputs.add(row.observation_id)
                        if (fact := _fact(row)) is not None:
                            facts.append(fact)
                unknown = set()
                created, updated = await _apply_cases(
                    session,
                    _cases(facts, retired=retired, full=True, unknown=unknown),
                    expected=expected,
                    scopes=set(expected),
                    inputs=inputs,
                    retired=retired,
                    complete_scopes=set(expected),
                    unknown=unknown,
                )
                pending = await sync_pending(session, facts, unknown)
                file_activity = await file_activity_case.rebuild(session)
                return {
                    "created": created,
                    "updated": updated,
                    "pending": pending,
                    "incidents": created + updated,
                    "file_activity": file_activity,
                }
        except publication.StaleSnapshot:
            if attempt == 2:
                raise


def normalize_file_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        return ""
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    normalized = "/" + "/".join(parts)
    evidence_port = get_telemetry_evidence_port()
    if not evidence_port.file_scope(normalized) or (
        ".." in path.split("/") and not normalized.startswith(evidence_port.tmp_root())
    ):
        return ""
    return normalized


def connection_stage(attrs: dict[str, Any]) -> str:
    """TCP 状态只说明传输层进度。业务上传结果必须来自独立审计。"""
    nested = attrs.get("attributes") if isinstance(attrs.get("attributes"), dict) else {}
    state = str(attrs.get("state") or nested.get("state") or "").upper()
    proto = attrs.get("proto") or nested.get("proto")
    if proto and proto not in ("TCP", "TCP6"):
        return "unknown"
    if state == "ESTABLISHED":
        return "established"
    if state in ("SYN_SENT", "SYN_RECV", "CONNECTING"):
        return "attempt"
    if state in ("FAILED", "DENIED", "REFUSED", "TIMEOUT"):
        return "failed"
    return "unknown"


def _fact(row: orm.BehaviorObservation) -> dict[str, Any] | None:
    attrs = row.normalized_attributes if isinstance(row.normalized_attributes, dict) else {}
    name = str(attrs.get("source_event_name") or "")
    action = row.action or ""
    kind = ""
    if name == "SOCKET_PID_RESOLVED":
        kind = "owner"
    elif name == "SOCKET_CLOSED":
        kind = "closed"
    elif name == "FILE_MOVED_TO":
        kind = "rename"
    elif name == "FILE_ATTRIB":
        kind = "attribute"
    elif name == "FILE_DELETE":
        kind = "remove"
    elif action in _WRITE_ACTIONS or name in _WRITE_NAMES:
        kind = "write"
    elif action == "execute" or name in _EXEC_NAMES:
        kind = "exec"
    elif action == "connect" or name in _CONNECT_NAMES:
        kind = "connect"
    else:
        return None
    nested = attrs.get("attributes") if isinstance(attrs.get("attributes"), dict) else {}
    path = _evidence_path(kind, attrs, nested)
    extra = links.fields({**nested, **attrs})
    evidence = attrs.get("probe_policy_evidence") or nested.get("probe_policy_evidence")
    extra["independent"] = (
        isinstance(evidence, dict) and evidence.get("independent_process") is True
    )
    # 非目标程序的已知归属无需沿连接索引扩张。只有无 PID 首帧和关闭事实可没有程序路径。
    if not path and kind == "rename" and extra["rename_paired"] and extra["object"]:
        # 移往临时目录外的配对仍可推翻旧链，但不扩展执行目标范围。
        target = attrs.get("file_path") or nested.get("file_path")
        if isinstance(target, str) and target.startswith("/") and len(target) <= 512:
            path = target
    if not path and not (kind in ("connect", "closed") and extra["connection"]):
        return None
    remote = str(
        attrs.get("remote_ip")
        or attrs.get("dst_ip")
        or nested.get("remote_ip")
        or nested.get("dst_ip")
        or ""
    )
    return {
        "observation_id": row.observation_id,
        "source_object_id": row.source_object_id,
        "product": row.source_product,
        "tenant": row.source_tenant_id,
        "device": row.connector_id,
        "kind": kind,
        "action": action or name.lower(),
        "path": path,
        "observed_at": ensure_utc(row.observed_at),
        "missing_time": attrs.get("timestamp_missing") is True
        or nested.get("timestamp_missing") is True,
        "boot_id": str(attrs.get("boot_id") or nested.get("boot_id") or ""),
        "pid": attrs.get("pid") if attrs.get("pid") is not None else nested.get("pid"),
        "ticks": attrs.get("process_start_ticks")
        if attrs.get("process_start_ticks") is not None
        else nested.get("process_start_ticks"),
        "exec_gen": attrs.get("process_exec_generation")
        if attrs.get("process_exec_generation") is not None
        else nested.get("process_exec_generation"),
        "subject_observation": attrs.get("subject_observation")
        or nested.get("subject_observation"),
        "timing": attrs.get("process_identity_timing") or nested.get("process_identity_timing"),
        "observer": str(
            attrs.get("process_observer_id") or nested.get("process_observer_id") or ""
        ),
        "remote": remote,
        "connection_stage": connection_stage(attrs),
        "from_path": normalize_file_path(nested.get("fromPath") or attrs.get("from_path") or ""),
        **extra,
    }


def _trusted(fact: dict[str, Any]) -> tuple[str, int, int, int, str] | None:
    if (
        fact.get("attempt")
        or fact.get("missing_time")
        or _candidate_only(fact)
        or fact["subject_observation"] not in _TRUSTED_OBSERVATIONS
    ):
        return None
    boot = fact["boot_id"]
    pid, ticks, generation = fact["pid"], fact["ticks"], fact["exec_gen"]
    if not _boot(boot) or not _pid(pid) or not _ticks(ticks) or not _ticks(generation):
        return None
    return boot, int(pid), int(ticks), int(generation), str(fact.get("observer") or "")


def _cases(
    facts: list[dict[str, Any]],
    *,
    retired=None,
    full=False,
    unknown=None,
    deferred=None,
    rebuild=(),
) -> list[dict[str, Any]]:
    # 失败的写操作仍留在原始观察中，不参与选写者，也不作为覆盖、改名、删除的证明。
    facts = [fact for fact in facts if not links.failed_attempt(fact)]
    conflicts = set()
    paths = {}
    for item in facts:
        if item["kind"] in ("write", "rename", "attribute", "remove"):
            paths.setdefault(links.path_key(item), []).append(item)
    for rows in paths.values():
        rows.sort(key=lambda x: (x["observed_at"], x["observation_id"]))
    grouped: dict[tuple, list[dict[str, Any]]] = {}
    for fact in facts:
        if fact["kind"] != "exec":
            continue
        if fact.get("denial"):
            conflicts.add((fact["tenant"], fact["device"], fact["observation_id"]))
            continue
        generation = _trusted(fact)
        if generation is None:
            continue
        key = (fact["tenant"], fact["device"], *generation, fact["path"])
        grouped.setdefault(key, []).append(fact)
    writes_by_path: dict[tuple, list[dict[str, Any]]] = {}
    for fact in facts:
        if fact["kind"] == "write":
            writes_by_path.setdefault((fact["tenant"], fact["device"], fact["path"]), []).append(
                fact
            )
    peers = {}
    connections = {}
    for item in facts:
        if (key := links.key(item)) is not None:
            peers.setdefault(key, []).append(item)
    for group in peers.values():
        group.sort(key=lambda x: (x["observed_at"], x["observation_id"]))
        if len(group) > 1:
            invalid = links.reject_conflicting_moves(group)
            if full and invalid:
                # 直接撤销引用该配对的依赖。换证先于撤案，新链不会再引用已否定的步骤。
                conflicts.update((group[0]["tenant"], group[0]["device"], oid) for oid in invalid)
    for item in facts:
        if item["kind"] == "owner":
            item = links.resolve(item, peers.get(links.key(item), []), _trusted)
        if item and item["kind"] in ("connect", "owner") and (gen := _trusted(item)):
            connections.setdefault((item["tenant"], item["device"], gen), []).append(item)
    cases: list[dict[str, Any]] = []
    for _key, execs in grouped.items():
        execs.sort(key=lambda item: (item["observed_at"], item["observation_id"]))
        execution = None
        object_only = False
        moves = []
        writes: list[dict[str, Any]] = []
        tied_pair = None
        for candidate in execs:
            generation = _trusted(candidate)
            assert generation is not None
            matched = [
                fact
                for fact in writes_by_path.get(
                    (candidate["tenant"], candidate["device"], candidate["path"]), []
                )
                if candidate["path"].startswith(get_telemetry_evidence_port().tmp_root())
                and links.same_file(fact, candidate)
                and _same_process(fact, generation)
                and fact["path"] == candidate["path"]
                and fact["tenant"] == candidate["tenant"]
                and fact["device"] == candidate["device"]
                and timedelta(0) <= candidate["observed_at"] - fact["observed_at"] <= STEP_GAP
            ]
            if matched:
                # 同一进程也可能删除、替换再执行同名文件，不能绕过对象链的反证检查。
                matched.sort(key=lambda item: (item["observed_at"], item["observation_id"]))
                for fact in matched:
                    if not links.interrupted([fact, candidate], paths):
                        if fact["observed_at"] == candidate["observed_at"]:
                            tied_pair = tied_pair or (fact, candidate)
                        else:
                            writes = [fact]
                        break
                if writes:
                    execution = candidate
                    break
                if tied_pair and tied_pair[1] is candidate:
                    continue
                conflicts.add(
                    (candidate["tenant"], candidate["device"], candidate["observation_id"])
                )
        if execution is None and tied_pair:
            write, execution = tied_pair
            writes = [write]
        if execution is None:
            for candidate in execs:
                chain = links.object_chain(
                    candidate,
                    peers.get(links.key(candidate), []),
                    paths,
                    conflicts,
                    unknown=unknown,
                    deferred=None if candidate["observation_id"] in rebuild else deferred,
                )
                if deferred is not None and candidate["observation_id"] in deferred:
                    # 同一稳定键有多个候选，前一个尚未判定时不能发布后一个。
                    deferred.update(e["observation_id"] for e in execs)
                    break
                if chain:
                    write, moves = chain
                    if (
                        write["pid"] == candidate["pid"]
                        and _ticks(write["exec_gen"])
                        and (
                            write["ticks"] != candidate["ticks"]
                            or write["exec_gen"] != candidate["exec_gen"]
                        )
                    ):
                        continue
                    execution = candidate
                    writes = [write]
                    # 仅强对象链可越过临时目录和短窗，独立写者绝不借用执行者的身份。
                    object_only = bool(moves) or not _same_process(write, _trusted(candidate))
                    break
        if execution is None:
            continue
        generation = _trusted(execution)
        assert generation is not None
        connects = [
            fact
            for fact in connections.get((execution["tenant"], execution["device"], generation), [])
            if fact["direction"] != "inbound"
            and _same_generation(fact, generation)
            and fact["path"] == execution["path"]
            and fact["tenant"] == execution["tenant"]
            and fact["device"] == execution["device"]
            and fact["connection_stage"] == "established"
            and _remote_kind(fact["remote"]) == "external"
            and timedelta(0) <= fact["observed_at"] - execution["observed_at"] <= STEP_GAP
        ]
        write = min(writes, key=lambda item: (item["observed_at"], item["observation_id"]))
        connect = (
            min(
                connects,
                key=lambda item: (
                    item["observed_at"] == execution["observed_at"],
                    item["direction"] != "outbound",
                    links.network_scope(item["remote"]) != "global",
                    item["observed_at"],
                    item["observation_id"],
                ),
            )
            if connects
            else None
        )
        sequence = [write, *moves, execution] + ([connect] if connect else [])
        ordered = all(
            left["observed_at"] < right["observed_at"]
            for left, right in zip(sequence, sequence[1:], strict=False)
        )
        steps = [
            _step(write, "同一文件", "process_write"),
            _step(execution, "同一执行代次", "execution"),
        ]
        steps[1].update(
            **(
                {"file_scope": get_telemetry_evidence_port().file_scope(execution["path"])}
                if not execution["path"].startswith(get_telemetry_evidence_port().tmp_root())
                else {}
            ),
            execution_status="observed",
            identity_status="independent" if execution.get("independent") else "generation",
            object_status="same_version"
            if (
                write["object"]
                and execution["object"]
                and write["stamp"]
                and write["changed"]
                and execution["changed"]
                and links.same_file(write, execution, renamed=bool(moves))
            )
            else "path_only",
            order_status="ordered" if ordered else "coincident",
        )
        if object_only:
            steps[0].update(relation="同一文件对象", relation_code="object_write")
            steps[0]["detail"] = (
                "独立进程写入，不能将执行者视为写者"
                if _trusted(write)
                else "文件快照匹配，写者待核。FD 只提供候选"
            )
            steps[0]["file_identity_source"] = write["origin"]
            steps[0]["writer_confirmed"] = _trusted(write) is not None
            if _trusted(write):
                steps[0]["detail"] = (
                    f"写入 PID {write['pid']}，执行 PID {execution['pid']}，不推断同一行为人"
                )
            steps[0]["matching_digest"] = bool(
                write["sha"]
                and write["sha"] == execution["sha"]
                and write["bound_digest"]
                and execution["bound_digest"]
            )
            for index, change in enumerate(moves, 1):
                if change["kind"] == "attribute":
                    step = _step(change, "同一对象属性变化", "object_attribute")
                    step["detail"] = f"权限快照 {change['mode']:04o}，不推断修改者"
                else:
                    step = _step(change, "同一对象改名", "object_rename")
                steps.insert(index, step)
        missing: list[str] = []
        strength = "connect_confirmed"
        if connect is None:
            missing.append("外联未证实")
            strength = "connect_unverified"
            steps.append(
                {
                    "source_id": None,
                    "observed_at": None,
                    "action": None,
                    "object_path": execution["path"],
                    "subject_strength": None,
                    "relation": "缺失步骤",
                    "relation_code": "missing_connection",
                    "detail": "外联未证实",
                }
            )
        else:
            step = _step(
                connect,
                "首次非回环连接"
                if len(connects) == 1
                or connect["observed_at"] == min(f["observed_at"] for f in connects)
                else "重点非回环连接",
                "connection",
            )
            scope = links.network_scope(connect["remote"])
            step.update(network_scope=scope, direction=connect["direction"])
            target = {
                "non_global": "非全局地址",
                "global": "全局地址",
                "link_local": "链路本地地址",
            }.get(scope, "范围待核")
            direction = "出站" if connect["direction"] == "outbound" else "方向未知"
            step["detail"] = f"TCP 已建立，{direction}，{target}，无上传证明"
            if connect.get("initial"):
                first = connect["initial"]
                step.update(
                    action="connect",
                    source_id=first["observation_id"],
                    source_object_id=first["source_object_id"],
                    attribution_id=connect["observation_id"],
                    attributed_at=connect["attributed_at"].isoformat(),
                    detail="PID 迟到补证，" + step["detail"],
                )
            steps.append(step)
        if object_only:
            strength = "object_linked"
            if not _trusted(write):
                missing.append("写者待核")
        if not ordered:
            strength = "cooccurrence"
            missing.append("同毫秒共现，缺少可靠先后凭据")
        steps.sort(key=lambda item: (item["observed_at"] is None, item["observed_at"] or ""))
        evidence = [write, *moves, execution] + ([connect] if connect else [])
        if connect and connect.get("initial"):
            evidence.append(connect["initial"])
        times = [item["observed_at"] for item in evidence]
        boot, pid, ticks, exec_gen, observer = generation
        identity = "|".join(
            [
                execution["tenant"],
                execution["device"],
                boot,
                observer,
                execution["path"],
                str(pid),
                str(ticks),
                str(exec_gen),
            ]
        )
        cases.append(
            {
                "identity_key": hashlib.sha256(identity.encode()).hexdigest(),
                "incident_id": "pinc-" + hashlib.sha256(identity.encode()).hexdigest()[:16],
                "tenant": execution["tenant"],
                "device": execution["device"],
                "boot_id": boot,
                "path": execution["path"],
                "pid": pid,
                "ticks": ticks,
                "exec_gen": exec_gen,
                "observer": observer,
                "title": {
                    "temporary": "临时目录",
                    "application": "应用数据目录",
                    "storage": "应用存储目录",
                }[get_telemetry_evidence_port().file_scope(execution["path"])]
                + ("执行 " if ordered else "行为共现 ")
                + execution["path"],
                "strength": strength,
                "missing": missing,
                "timeline": steps,
                "observation_ids": sorted({item["observation_id"] for item in evidence}),
                "source_object_ids": sorted(
                    {item["source_object_id"] for item in evidence if item["source_object_id"]}
                ),
                "first_seen": min(times),
                "last_seen": max(times),
            }
        )
    if unknown is not None:
        unknown.difference_update(oid for case in cases for oid in case["observation_ids"])
        unknown.difference_update(oid for _, _, oid in conflicts)
    if retired is not None and conflicts:
        # 只撤回被明确替换证据否定且未被其他有效链支撑的执行。
        retained = {
            (case["tenant"], case["device"], oid)
            for case in cases
            for oid in case["observation_ids"]
        }
        retired.update(conflicts - retained)
    return cases


async def sync_pending(session, facts, unknown):
    # 已补齐的对象证明从待核索引移除，不能影响同组其他执行。
    ids = sorted(
        f["observation_id"]
        for f in facts
        if f["kind"] == "exec" and f["observation_id"] not in unknown
    )
    note = orm.ProbePendingCorrelation
    for start in range(0, len(ids), 512):
        block = ids[start : start + 512]
        rows = await session.scalars(
            select(note)
            .where(note.reason == "object_unknown", note.observation_ids.op("?|")(array(block)))
            .with_for_update()
        )
        for row in rows:
            kept = sorted(set(row.observation_ids) - set(block))
            if kept:
                row.observation_ids = kept
            else:
                await session.delete(row)
    await session.flush()
    return await _insert_pending(session, _pending(facts, unknown))


def _pending(facts: list[dict[str, Any]], unknown=()) -> list[dict[str, Any]]:
    notes = []
    for fact in facts:
        if fact["kind"] not in {"write", "exec"}:
            continue
        if fact["kind"] == "exec" and fact.get("denial"):
            reason = fact["denial"]
        elif fact["observation_id"] in unknown:
            reason = "object_unknown"
        elif fact["subject_observation"] in get_telemetry_evidence_port().writer_candidates():
            reason = fact["subject_observation"]
        elif fact["timing"] == "live_lookup":
            reason = "live_lookup"
        elif fact["kind"] == "write" and fact["subject_observation"] == "unattributed":
            reason = "object_only" if fact["object"] else "missing_file_identity"
        elif _trusted(fact) is None and fact["kind"] == "exec":
            reason = "missing_generation"
        else:
            continue
        identity = "|".join(
            [fact["tenant"], fact["device"], fact["path"], reason, fact["observation_id"]]
        )
        notes.append(
            {
                "tenant": fact["tenant"],
                "device": fact["device"],
                "path": fact["path"],
                "reason": reason,
                "batch_id": pending_activity.batch_key(fact, _boot(fact["boot_id"])),
                "observation_ids": [fact["observation_id"]],
                "idempotency_key": hashlib.sha256(identity.encode()).hexdigest(),
                "note_id": "ppend-" + hashlib.sha256(identity.encode()).hexdigest()[:16],
            }
        )
    return notes


def _step(fact: dict[str, Any], relation: str, code: str) -> dict[str, Any]:
    return {
        "source_id": fact["observation_id"],
        "source_object_id": fact["source_object_id"],
        "observed_at": fact["observed_at"].isoformat(),
        "action": fact["action"],
        "object_path": fact["path"],
        "subject_strength": _strength(fact),
        "relation": relation,
        "relation_code": code,
        "subject_code": _strength_code(fact),
        "detail": None,
    }


_QUERY_CHUNK = 8000


async def _select_in_chunks(session: AsyncSession, build, values: list[str]):
    rows = []
    for start in range(0, len(values), _QUERY_CHUNK):
        rows.extend(await session.scalars(build(values[start : start + _QUERY_CHUNK])))
    return rows


def _legacy_identity(case: dict[str, Any]) -> str:
    """Identity used before the observer field was part of the case key."""
    material = "|".join(
        [
            case["tenant"],
            case["device"],
            case["boot_id"],
            case["path"],
            str(case["pid"]),
            str(case["ticks"]),
            str(case["exec_gen"]),
        ]
    )
    return hashlib.sha256(material.encode()).hexdigest()


async def _withdraw(
    session: AsyncSession,
    retired: set[tuple[str, str, str]],
    versions: publication.Versions,
    deferred=(),
) -> None:
    # 只撤回有明确替代关系的旧证据，不按本次命中集合的补集清理其他案件。
    if not retired:
        return
    ids = sorted({key for _, _, key in retired})
    obs_id = orm.BehaviorObservation.observation_id
    for table in (orm.ProbeIncident, orm.ProbePendingCorrelation):
        rows = await _select_in_chunks(
            session,
            lambda chunk, table=table: (
                select(table).where(table.observation_ids.op("?|")(array(chunk))).with_for_update()
            ),
            ids,
        )
        # 仍然活跃的否定事实只撤案，保留待核记录。按块查询，避免逐条回表。
        active = set()
        if table is orm.ProbePendingCorrelation:
            denied_ids = sorted(
                {
                    oid
                    for note in rows
                    if note.reason in ("exec_attempt_only", "identity_conflict")
                    for oid in note.observation_ids
                    if (note.source_tenant_id, note.device_id, oid) in retired
                }
            )
            active.update(
                await _select_in_chunks(
                    session,
                    lambda chunk: fact_query().with_only_columns(obs_id).where(obs_id.in_(chunk)),
                    denied_ids,
                )
            )
        for row in set(rows):
            scope = (row.source_tenant_id, row.device_id)
            if scope not in versions or not any(
                (*scope, key) in retired for key in row.observation_ids
            ):
                continue
            if table is orm.ProbeIncident:
                if row.recheck_pending and any(oid in deferred for oid in row.observation_ids):
                    continue
                from app.services.autonomy_work import withdraw_case

                await withdraw_case(session, row)
                publication.archive(session, row, row.publication_version + 1, "withdrawn")
            else:
                kept = [
                    key
                    for key in row.observation_ids
                    if key in active or (*scope, key) not in retired
                ]
                if kept:
                    row.observation_ids = kept
                    continue
            await session.delete(row)
    await session.flush()


async def _apply_cases(
    session: AsyncSession,
    cases: list[dict[str, Any]],
    *,
    retired: set[tuple[str, str, str]],
    scopes: set[publication.Scope],
    expected: publication.Versions,
    inputs: set[str] | None = None,
    complete_scopes: set[publication.Scope] | None = None,
    executions=(),
    unknown=(),
    deferred=(),
) -> tuple[int, int]:
    """发布前按设备校验版本，离线重建额外复核输入。"""
    versions = await publication.reserve(session, "probe", scopes, expected=expected)
    if inputs is not None:
        obs = orm.BehaviorObservation
        latest = await _select_in_chunks(
            session,
            lambda chunk: (
                fact_query()
                .with_only_columns(obs.observation_id)
                .where(tuple_(obs.source_tenant_id, obs.connector_id).in_(chunk))
            ),
            sorted(scopes),
        )
        if set(latest) != inputs:
            raise publication.StaleSnapshot()
    keys = [case["identity_key"] for case in cases]
    keys.extend(_legacy_identity(case) for case in cases if not case.get("observer"))
    existing = {
        row.identity_key: row
        for row in await _select_in_chunks(
            session,
            lambda chunk: (
                select(orm.ProbeIncident)
                .where(orm.ProbeIncident.identity_key.in_(chunk))
                .with_for_update()
            ),
            keys,
        )
    }
    tenants = sorted({case["tenant"] for case in cases})
    source_ids = sorted({item for case in cases for item in case["source_object_ids"]})
    observation_ids = {item for case in cases for item in case["observation_ids"]}
    event_ids = await _event_index(session, tenants, source_ids)
    candidate_ids = await _candidate_index(session, tenants, observation_ids)
    created = 0
    updated = 0
    # 设备时钟仅做并发仲裁。新案从自身历史继续，其他执行不占用本案版本。
    record = orm.IncidentRevision
    previous = {}
    fresh = sorted({c["incident_id"] for c in cases if c["identity_key"] not in existing})
    for start in range(0, len(fresh), 1024):
        for cid, last in await session.execute(
            select(record.incident_id, func.max(record.retired_by))
            .where(record.family == "probe", record.incident_id.in_(fresh[start : start + 1024]))
            .group_by(record.incident_id)
        ):
            previous[cid] = last
    for case in cases:
        if (case["tenant"], case["device"]) not in versions:
            raise publication.StaleSnapshot()
        row = existing.get(case["identity_key"])
        if row is None and not case.get("observer"):
            row = existing.pop(_legacy_identity(case), None)
        events = sorted(
            {
                event_id
                for source_id in case["source_object_ids"]
                for event_id in event_ids.get((case["tenant"], case["device"], source_id), ())
            }
        )
        found = sorted(
            {
                candidate_id
                for observation_id in case["observation_ids"]
                for candidate_id in candidate_ids.get((case["tenant"], observation_id), ())
            }
        )
        if row is None:
            current = orm.ProbeIncident(
                publication_version=previous.get(case["incident_id"], 0) + 1,
                incident_id=case["incident_id"],
                source_tenant_id=case["tenant"],
                device_id=case["device"],
                boot_id=case["boot_id"],
                file_path=case["path"],
                pid=case["pid"],
                start_ticks=case["ticks"],
                exec_gen=case["exec_gen"],
                identity_key=case["identity_key"],
                title=case["title"],
                evidence_strength=case["strength"],
                missing_steps=case["missing"],
                timeline=case["timeline"],
                observation_ids=case["observation_ids"],
                source_object_ids=case["source_object_ids"],
                security_event_ids=events,
                candidate_ids=found,
                first_seen=case["first_seen"],
                last_seen=case["last_seen"],
            )
            await incident_work.handoff(session, current)
            session.add(current)
            created += 1
            continue
        row.recheck_pending = False
        unchanged = (
            row.identity_key == case["identity_key"]
            and row.title == case["title"]
            and row.evidence_strength == case["strength"]
            and list(row.missing_steps or []) == list(case["missing"])
            and list(row.timeline or []) == list(case["timeline"])
            and list(row.observation_ids or []) == list(case["observation_ids"])
            and list(row.source_object_ids or []) == list(case["source_object_ids"])
            and list(row.security_event_ids or []) == events
            and list(row.candidate_ids or []) == found
            and row.first_seen == case["first_seen"]
            and row.last_seen == case["last_seen"]
        )
        if unchanged:
            updated += 1
            continue
        revision = row.publication_version + 1
        publication.archive(session, row, revision, "replaced")
        await incident_work.handoff(
            session, row, previous=True, observation_ids=case["observation_ids"]
        )
        row.publication_version = revision
        row.identity_key = case["identity_key"]
        row.title = case["title"]
        row.evidence_strength = case["strength"]
        row.missing_steps = case["missing"]
        row.timeline = case["timeline"]
        row.observation_ids = case["observation_ids"]
        row.source_object_ids = case["source_object_ids"]
        row.security_event_ids = events
        row.candidate_ids = found
        row.first_seen = case["first_seen"]
        row.last_seen = case["last_seen"]
        row.updated_at = datetime.now(UTC)
        updated += 1
    if created or updated:
        await session.flush()
    # 局部对账只检查已完整展开的执行引用。旁支及同设备的其他进程没有撤案权限。
    live = {c["identity_key"] for c in cases}
    case_table = orm.ProbeIncident
    if complete_scopes:
        if inputs is None or complete_scopes != scopes:
            raise publication.StaleSnapshot()
        candidates = await _select_in_chunks(
            session,
            lambda chunk: (
                select(case_table)
                .where(tuple_(case_table.source_tenant_id, case_table.device_id).in_(chunk))
                .with_for_update()
            ),
            sorted(complete_scopes),
        )
    else:
        candidates = await _select_in_chunks(
            session,
            lambda chunk: (
                select(case_table)
                .where(case_table.observation_ids.op("?|")(array(chunk)))
                .with_for_update()
            ),
            sorted(executions),
        )
    for row in set(candidates):
        scope = row.source_tenant_id, row.device_id
        if scope not in versions or row.identity_key in live:
            continue
        if any(oid in deferred for oid in row.observation_ids):
            row.recheck_pending = True
            continue
        reason = "unsupported"
        if any((*scope, oid) in retired for oid in row.observation_ids):
            reason = "withdrawn"
        elif any(oid in unknown for oid in row.observation_ids):
            reason = "object_unknown"
        if reason == "withdrawn":
            from app.services.autonomy_work import withdraw_case

            await withdraw_case(session, row)
        publication.archive(session, row, row.publication_version + 1, reason)
        await session.delete(row)
    await session.flush()
    await _withdraw(session, retired, versions, deferred)
    return created, updated


async def _event_index(
    session: AsyncSession, tenants: list[str], source_ids: list[str]
) -> dict[tuple[str, str], list[str]]:
    grouped: dict[tuple[str, str], list[str]] = {}
    if not source_ids:
        return grouped
    rows = await _select_in_chunks(
        session,
        lambda chunk: select(orm.SecurityEvent).where(
            orm.SecurityEvent.creation_source_ref["source_object_id"].astext.in_(chunk),
            orm.SecurityEvent.creation_source_ref["source_tenant_id"].astext.in_(tenants),
        ),
        source_ids,
    )
    for row in rows:
        ref = row.creation_source_ref if isinstance(row.creation_source_ref, dict) else {}
        grouped.setdefault(
            (
                str(ref.get("source_tenant_id") or ""),
                str(ref.get("connector_id") or ""),
                str(ref.get("source_object_id") or ""),
            ),
            [],
        ).append(row.event_id)
    return grouped


async def _candidate_index(
    session: AsyncSession, tenants: list[str], observation_ids: set[str]
) -> dict[tuple[str, str], list[str]]:
    grouped: dict[tuple[str, str], list[str]] = {}
    if not observation_ids:
        return grouped
    keys = sorted(observation_ids)
    rows = await _select_in_chunks(
        session,
        lambda chunk: select(orm.CandidateDetection).where(
            orm.CandidateDetection.source_tenant_id.in_(tenants),
            publication.current_candidate(),
            or_(
                literal_column("(provenance->'observation_ids')").op("?|")(array(chunk)),
                literal_column("(provenance->'ordered_observation_ids')").op("?|")(array(chunk)),
            ),
        ),
        keys,
    )
    for row in rows:
        provenance = row.provenance if isinstance(row.provenance, dict) else {}
        ids = set(provenance.get("observation_ids") or []) | set(
            provenance.get("ordered_observation_ids") or []
        )
        for observation_id in ids & observation_ids:
            grouped.setdefault((row.source_tenant_id, observation_id), []).append(
                row.candidate_detection_id
            )
    return grouped


async def _insert_pending(session: AsyncSession, notes: list[dict[str, Any]]) -> int:
    return await pending_activity.append(session, notes)


def _candidate_only(fact: dict[str, Any]) -> bool:
    return (
        fact["subject_observation"] in get_telemetry_evidence_port().writer_candidates()
        or fact["timing"] == "live_lookup"
    )


def _strength(fact: dict[str, Any]) -> str:
    return {
        "generation": "可信执行代次",
        "candidate": "待核",
        "process": "同一进程",
        "unknown": "未知",
    }[_strength_code(fact)]


def _strength_code(fact: dict[str, Any]) -> str:
    if _trusted(fact) is not None:
        return "generation"
    if _candidate_only(fact):
        return "candidate"
    if (
        fact["subject_observation"] in _TRUSTED_OBSERVATIONS
        and _boot(fact["boot_id"])
        and _pid(fact["pid"])
        and _ticks(fact["ticks"])
    ):
        return "process"
    return "unknown"


def _same_process(fact: dict[str, Any], generation: tuple[str, int, int, int, str]) -> bool:
    boot, pid, ticks, exec_gen, observer = generation
    if (
        fact.get("attempt")
        or fact.get("missing_time")
        or _candidate_only(fact)
        or fact["subject_observation"] not in _TRUSTED_OBSERVATIONS
    ):
        return False
    if fact["boot_id"] != boot or not _pid(fact["pid"]) or not _ticks(fact["ticks"]):
        return False
    if int(fact["pid"]) != pid or int(fact["ticks"]) != ticks:
        return False
    if _ticks(fact["exec_gen"]) and int(fact["exec_gen"]) != exec_gen:
        return False
    other = str(fact.get("observer") or "")
    return not observer or not other or observer == other


def _same_generation(fact: dict[str, Any], generation: tuple[str, int, int, int, str]) -> bool:
    trusted = _trusted(fact)
    return trusted == generation


def _evidence_path(kind: str, attrs: dict[str, Any], nested: dict[str, Any]) -> str:
    """Writes use the file target. Execution and connect use the executable path."""
    if kind in ("write", "rename", "attribute", "remove"):
        raw = (
            attrs.get("file_path")
            or attrs.get("path")
            or nested.get("file_path")
            or nested.get("path")
            or ""
        )
    else:
        raw = (
            attrs.get("exe_path")
            or nested.get("exe_path")
            or attrs.get("file_path")
            or nested.get("file_path")
            or ""
        )
    return normalize_file_path(str(raw))


def _ipv4_from_mapped(value: str) -> str:
    if value.count(".") == 3:
        return value
    parts = value.split(":")
    if len(parts) != 2:
        return ""
    try:
        high = int(parts[0], 16)
        low = int(parts[1], 16)
    except ValueError:
        return ""
    return f"{(high >> 8) & 255}.{high & 255}.{(low >> 8) & 255}.{low & 255}"


def _ipv4_octets(value: str) -> list[int] | None:
    parts = value.split(".")
    if len(parts) != 4:
        return None
    try:
        numbers = [int(part) for part in parts]
    except ValueError:
        return None
    if any(number < 0 or number > 255 for number in numbers):
        return None
    return numbers


def _expand_ipv6(value: str) -> list[int] | None:
    if value.count("::") > 1:
        return None
    if value.startswith("::ffff:") and value.count(".") == 3:
        octets = _ipv4_octets(value[len("::ffff:") :])
        if octets is None:
            return None
        return [0, 0, 0, 0, 0, 0xFFFF, (octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]]
    if "::" in value:
        head, tail = value.split("::", 1)
    else:
        head, tail = value, None

    def hextets(side: str) -> list[int] | None:
        if side == "":
            return []
        words = []
        for part in side.split(":"):
            if not part or len(part) > 4 or any(char not in "0123456789abcdef" for char in part):
                return None
            words.append(int(part, 16))
        return words

    left = hextets(head)
    if left is None:
        return None
    if tail is None:
        words = left
    else:
        right = hextets(tail)
        if right is None:
            return None
        missing = 8 - len(left) - len(right)
        if missing < 1:
            return None
        words = left + [0] * missing + right
    if len(words) != 8:
        return None
    return words


def _remote_kind(value: str) -> str | None:
    """Classify a remote address. Invalid text is unknown, not an external peer."""
    text = value.strip().lower()
    if text == "localhost":
        return "loopback"
    if ":" not in text:
        octets = _ipv4_octets(text)
        if octets is None:
            return None
        if octets[0] == 0 or octets[0] >= 224:
            return None
        return "loopback" if octets[0] == 127 else "external"
    words = _expand_ipv6(text)
    if words is None:
        return None
    if not any(words) or words[0] >> 8 == 255:
        return None
    if words == [0, 0, 0, 0, 0, 0, 0, 1]:
        return "loopback"
    if words[:5] == [0, 0, 0, 0, 0] and words[5] == 0xFFFF:
        first = words[6] >> 8
        if first == 0 or first >= 224:
            return None
        return "loopback" if first == 127 else "external"
    return "external"


def _loopback(value: str) -> bool:
    return _remote_kind(value) == "loopback"


def _boot(value: str) -> bool:
    parts = value.split("-") if value else []
    return (
        len(parts) == 5
        and [len(part) for part in parts] == [8, 4, 4, 4, 12]
        and all(char in _HEX for part in parts for char in part)
    )


def _pid(value: Any) -> bool:
    return _bounded(value, _PID_MAX)


def _ticks(value: Any) -> bool:
    return _bounded(value, _TICK_MAX)


def _bounded(value: Any, upper: int) -> bool:
    return type(value) is int and not isinstance(value, bool) and 1 <= value <= upper
