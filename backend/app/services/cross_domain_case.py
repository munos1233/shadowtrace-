"""Aggregate one account session after the source commit. Baselines never open a case."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import AsyncIterator, Collection, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import Any

from sqlalchemy import delete, func, literal, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.db import models as orm
from app.detection.operators.event_sequence import (
    selected_sequences,
    sequence_subject,
    trigger_refs,
)
from app.detection.sequences.evidence import current_evidence as _current_evidence
from app.detection.sequences.privileges import FIELDS, proof
from app.detection.sequences.releases import (
    ALL_SEQUENCES as SEQUENCES,
)
from app.detection.sequences.releases import (
    BULK_MINIMUM,
    TRANSFER_RULES,
    SequenceRelease,
    eligible_rows,
    execution_policy,
)
from app.detection.sequences.volume import redundant_upload_ids, windows
from app.ingestion.audit_sources import AUDIT_PRODUCTS, local_user
from app.models.detection_rule import (
    CandidateDetectionProvenance,
    DetectionRuleDefinition,
    DetectionRulePackage,
    DetectionRulePackageProvenance,
    DetectionRuleRuntimeState,
    RuleOperatorKind,
)
from app.models.feature_snapshot import FEATURE_CONTRACT_VERSION
from app.services import case_risk, incident_work
from app.services import cross_context as context
from app.services import incident_publication as publication
from app.services.audit_interpretation import interpret
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.detection_rule_resolver import build_candidate_detection, compile_rule_package

_RELEASES = tuple(SEQUENCES.values())
_BASELINE_LIMIT = 32
_CANDIDATE_PAGE = 256
_STATEMENTS = {
    "login": "登录",
    "anomalous_login": "异常登录",
    "privilege_change": "权限变更",
    "sensitive_access": "敏感访问",
    "bulk_read": "批量读取",
    "egress": "上传成功",
    "egress_review": "上传待核",
    "egress_failed": "上传失败或被拒绝",
    "execute": "端侧执行",
    "modify": "端侧文件修改",
    "connect": "连接尝试",
    "connect_failed": "连接失败",
    "transport_stage": "软总线传输阶段",
    "parameter_change": "系统参数变更",
    "install_exception": "应用安装异常",
    "risk_report": "包管理风险报告",
}
_STAGE_LABELS = {
    "success": "成功",
    "failed": "失败",
    "canceled": "取消",
    "inconsistent": "结果与错误码不一致",
    "unknown": "结果未知",
}


def schedule_cross_domain(session_factory: async_sessionmaker[AsyncSession]) -> None:
    # 唤醒只作提示。工作项已随观察提交，重启和丢失通知均由数据库兜底。
    from app.services.correlation_worker import wake_worker

    wake_worker()


_StaleSnapshot = publication.StaleSnapshot


def _revision_token(rows: list[Any]) -> tuple[str, ...]:
    return tuple(sorted(item.observation_id for item in rows))


def _current_observations(rows: list[Any]) -> list[Any]:
    superseded = {
        item.supersedes_observation_id
        for item in rows
        if getattr(item, "supersedes_observation_id", None)
    }
    return [item for item in rows if item.observation_id not in superseded]


def _active_audit() -> Any:
    row = orm.BehaviorObservation
    return select(row).where(
        row.source_product.in_(AUDIT_PRODUCTS),
        row.normalized_attributes["audit_issuer"].astext.is_(None)
        | (row.observed_at <= func.now()),
        context.active(row),
    )


async def _validate_audit(session: AsyncSession, observations: list[Any]) -> None:
    # 重建时仅比较业务输入标识，不再反复载入全部端侧历史。
    current = await session.scalars(
        _active_audit().with_only_columns(orm.BehaviorObservation.observation_id)
    )
    if tuple(sorted(current)) != _revision_token(observations):
        raise _StaleSnapshot()


async def assemble_cross_domain(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, int]:
    """显式重建。只有匹配业务会话关联的设备需要读取端侧上下文。"""
    for attempt in range(3):
        try:
            async with session_factory() as session, session.begin():
                expected = await publication.snapshot(session, "cross")
                observations = [
                    row_to_behavior_observation(row)
                    for row in await session.scalars(_active_audit())
                ]
                await interpret(session, observations)
                accounts = await _baselines(session, observations)
                matches = _matches(observations)
                plan = await _candidates(session, matches)
                created, updated = await _cases(
                    session,
                    observations,
                    matches,
                    plan,
                    expected=expected,
                    scopes=set(expected) | accounts,
                )
                return {"created": created, "updated": updated, "candidates": len(plan)}
        except _StaleSnapshot:
            if attempt == 2:
                raise
    raise _StaleSnapshot()


async def _baselines(session: AsyncSession, observations: list[Any]) -> set[publication.Scope]:
    # 先确定基线范围，计算期间不改数据库。锁内再校验，统一发布。
    await _validate_audit(session, observations)
    return {
        (item.source_tenant_id, account)
        for item in observations
        if isinstance((account := item.normalized_attributes.get("account_id")), str)
    }


async def _write_baselines(
    session: AsyncSession,
    observations: list[Any],
    *,
    affected: set[tuple[str, str]] | None = None,
    sessions: set[tuple[str, str, str]] | None = None,
) -> None:
    # _cases 已在同一事务内按租户和账号顺序取得发布锁，不能扩大到未锁定账号。
    if not affected:
        return
    accounts = sorted(affected)
    slice_row = orm.AuditSessionBaseline
    buckets: dict[tuple[str, str, str, str, str], tuple[int, datetime, datetime]] = {}

    def observe(observation: Any) -> None:
        if observation.source_ref.source_product not in AUDIT_PRODUCTS:
            return
        attrs = observation.normalized_attributes
        account = attrs.get("account_id")
        tenant = observation.source_tenant_id
        if not isinstance(account, str) or (tenant, account) not in affected:
            return
        session_id = attrs.get("session_id") or ""
        moment = observation.observed_at

        def add(kind: str, fingerprint: str) -> None:
            key = tenant, account, session_id, kind, fingerprint
            count, first, last = buckets.get(key, (0, moment, moment))
            buckets[key] = count + 1, min(first, moment), max(last, moment)

        if attrs.get("audit_exception"):
            add("exception", str(attrs["audit_exception"]))
            return
        # 失败的登录或外发仅表示尝试，不写成已成功使用的基线。
        if observation.action is not None and (
            observation.source_ref.source_product != "upload_audit"
            or _current_evidence(observation).action == "egress"
        ):
            for kind, field in (
                ("device", "trusted_device_fingerprint"),
                ("location", "location_fingerprint"),
                ("destination", "destination_fingerprint"),
            ):
                fingerprint = attrs.get(field)
                if isinstance(fingerprint, str) and fingerprint:
                    add(kind, fingerprint)
        if isinstance(attrs.get("quantity"), int) and observation.action in {
            "sensitive_access",
            "bulk_read",
        }:
            add("read_scale", _read_bucket(attrs["quantity"]))

    for item in observations:
        observe(item)
    # 先补齐升级前未切片的历史，避免第一批新消息抹掉其他会话。历史按页读取。
    if sessions is not None:
        legacy = orm.AuditAccountBaseline
        obs = orm.BehaviorObservation
        for start in range(0, len(accounts), 4000):
            missing = (
                select(legacy.source_tenant_id, legacy.account_id)
                .distinct()
                .where(
                    tuple_(legacy.source_tenant_id, legacy.account_id).in_(
                        accounts[start : start + 4000]
                    ),
                    ~select(1)
                    .select_from(slice_row)
                    .where(
                        slice_row.source_tenant_id == legacy.source_tenant_id,
                        slice_row.account_id == legacy.account_id,
                    )
                    .exists(),
                )
            )
            keys = (await session.execute(missing)).all()
            if keys:
                history = _active_audit().where(
                    tuple_(
                        obs.source_tenant_id, obs.normalized_attributes["account_id"].astext
                    ).in_(keys)
                )
                rows = await session.stream_scalars(history.execution_options(yield_per=256))
                async for row in rows:
                    if (
                        row.source_tenant_id,
                        row.normalized_attributes.get("account_id"),
                        row.normalized_attributes.get("session_id") or "",
                    ) not in sessions:
                        observe(row_to_behavior_observation(row))

    # 复合键每页最多 12000 个绑定参数。全量与增量都在一个发布事务内替换切片。
    if sessions is not None:
        target = tuple_(slice_row.source_tenant_id, slice_row.account_id, slice_row.session_id)
        session_keys = sorted(key for key in sessions if key[:2] in affected)
        for start in range(0, len(session_keys), 4000):
            await session.execute(
                delete(slice_row).where(target.in_(session_keys[start : start + 4000]))
            )
    else:
        scope = tuple_(slice_row.source_tenant_id, slice_row.account_id)
        for start in range(0, len(accounts), 4000):
            await session.execute(
                delete(slice_row).where(scope.in_(accounts[start : start + 4000]))
            )
    pending = []
    for (tenant, account, sid, kind, fingerprint), (count, first, last) in buckets.items():
        pending.append(
            {
                "source_tenant_id": tenant,
                "account_id": account,
                "session_id": sid,
                "kind": kind,
                "fingerprint": fingerprint,
                "observation_count": count,
                "first_seen": first,
                "last_seen": last,
            }
        )
        if len(pending) == 1024:
            await session.execute(insert(slice_row), pending)
            pending = []
    if pending:
        await session.execute(insert(slice_row), pending)
    # 每个账号各类只取最近 32 个，保留完整切片以便撤回后第 33 个补位。
    for start in range(0, len(accounts), 128):
        await _touch(session, accounts[start : start + 128])


async def _touch(session: AsyncSession, accounts: list[tuple[str, str]]) -> None:
    source, current = orm.AuditSessionBaseline, orm.AuditAccountBaseline
    tenant, account = source.source_tenant_id, source.account_id
    kind, fp = source.kind, source.fingerprint
    ranked = (
        select(
            tenant,
            account,
            kind,
            fp,
            func.sum(source.observation_count).label("n"),
            func.min(source.first_seen).label("first"),
            func.max(source.last_seen).label("last"),
            func.row_number()
            .over(
                partition_by=(tenant, account, kind),
                order_by=(func.max(source.last_seen).desc(), fp.desc()),
            )
            .label("position"),
        )
        .where(tuple_(tenant, account).in_(accounts))
        .group_by(tenant, account, kind, fp)
        .subquery()
    )
    previous = {
        (row.source_tenant_id, row.account_id, row.kind, row.fingerprint): row
        for row in await session.scalars(
            select(current).where(
                tuple_(current.source_tenant_id, current.account_id).in_(accounts)
            )
        )
    }
    # 批量比较发布前快照。只为以前不存在的单次目标和位置生成首次提示。
    unestablished = set(accounts)
    changes = []
    notes = []
    for t, a, k, f, n, first, last, _ in await session.execute(
        select(ranked).where(ranked.c.position <= _BASELINE_LIMIT)
    ):
        existing = previous.pop((t, a, k, f), None)
        count = int(n)
        established = k != "exception" and count >= 2
        if established:
            unestablished.discard((t, a))
        if existing is None:
            key = f"{t}|{a}|{k}|{f}"
            baseline_id = "abl-" + hashlib.sha256(key.encode()).hexdigest()[:16]
            if count == 1 and k in {"location", "destination"}:
                notes.append((t, a, "first_seen_signal", k, f))
        else:
            baseline_id = existing.baseline_id
            if (count, first, last, established) == (
                existing.observation_count,
                existing.first_seen,
                existing.last_seen,
                existing.established,
            ):
                continue
        changes.append(
            {
                "baseline_id": baseline_id,
                "source_tenant_id": t,
                "account_id": a,
                "kind": k,
                "fingerprint": f,
                "observation_count": count,
                "first_seen": first,
                "last_seen": last,
                "established": established,
            }
        )
    stale = [row.baseline_id for row in previous.values()]
    for start in range(0, len(stale), 4000):
        await session.execute(
            delete(current).where(current.baseline_id.in_(stale[start : start + 4000]))
        )
    for start in range(0, len(changes), 1024):
        stmt = insert(current).values(changes[start : start + 1024])
        update = stmt.on_conflict_do_update(
            constraint="uq_audit_account_baseline_fingerprint",
            set_={
                field: stmt.excluded[field]
                for field in ("observation_count", "first_seen", "last_seen", "established")
            },
        )
        # 同一事务中可能还会处理该账号的下一组会话，既有 ORM 实例也必须同步。
        await session.execute(update.returning(current).execution_options(populate_existing=True))
    notes.extend(
        (t, a, "baseline_unavailable", "account", "account") for t, a in sorted(unestablished)
    )
    await _note(session, notes)


async def _note(session: AsyncSession, notes: list[tuple[str, str, str, str, str]]) -> None:
    # 提示历史不能因撤回、补位或重建被覆盖；沿用不含 kind 的原唯一键。
    for start in range(0, len(notes), 1024):
        rows = [
            {
                "note_id": "abn-"
                + hashlib.sha256(f"{tenant}|{account}|{status}|{fingerprint}".encode()).hexdigest()[
                    :16
                ],
                "source_tenant_id": tenant,
                "account_id": account,
                "status": status,
                "kind": kind,
                "fingerprint": fingerprint,
            }
            for tenant, account, status, kind, fingerprint in notes[start : start + 1024]
        ]
        stmt = insert(orm.AuditBaselineNote).values(rows)
        await session.execute(stmt.on_conflict_do_nothing(constraint="uq_audit_baseline_note"))


def _matches(observations: list[Any]) -> list[dict[str, Any]]:
    grouped: dict[_CaseKey, list[Any]] = {}
    for raw in observations:
        observation = _current_evidence(raw)
        subject = _subject(observation)
        attrs = observation.normalized_attributes
        if subject is None:
            subject = _exception_subject(observation)
            if subject is None:
                continue
        # 不混合历史匿名输入与受信审计。受信业务步骤还必须指向同一授权设备。
        partition = sequence_subject(observation)[2:]
        if attrs.get("audit_issuer") and not partition[-1]:
            continue
        grouped.setdefault((*subject, partition), []).append(observation)
    found: list[dict[str, Any]] = []
    for (tenant, account, session, partition), rows, episode in _episodes(grouped):
        first_index = len(found)
        for release in _RELEASES:
            eligible = list(eligible_rows(release, rows))
            for matched, trigger in selected_sequences(eligible, release):
                if any(_subject(item) != (tenant, account, session) for item in matched):
                    continue
                found.append(
                    {
                        "tenant": tenant,
                        "account": account,
                        "session": session,
                        "partition": partition,
                        "episode": episode,
                        "context": rows,
                        "release": release,
                        "observations": matched,
                        "trigger": trigger,
                    }
                )
        if episode and len(found) > first_index:
            # 以实际参与命中的首个登录作新案锚点，不能把提前到达的普通登录算成案号的一部分。
            batch = found[first_index:]
            login = min(
                (
                    obs
                    for m in batch
                    for obs in (*m["trigger"], *m["observations"])
                    if obs.action in ("login", "anomalous_login")
                ),
                key=lambda r: (r.observed_at, r.observation_id),
            )
            for m in batch:
                m["episode"] = login.source_ref.source_object_id
    return found


_CaseKey = tuple[str, str, str, tuple[str, ...]]
_Plan = dict[str, dict[str, Any]]


def _episodes(grouped: dict[_CaseKey, list[Any]]) -> Iterator[tuple[_CaseKey, list[Any], str]]:
    # 未提供会话实例的旧签发服务可能反复使用相同会话号。只有超过所有规则的
    # 最大相邻间隔才分开，跨午夜及正常续签都保留。固定来源对象 ID 跨修订不变。
    gap = timedelta(seconds=max(r.max_step_gap_seconds for r in _RELEASES))
    for key, rows in grouped.items():
        rows.sort(key=lambda item: (item.observed_at, item.observation_id))
        if key[-1][0] != "trusted" or key[-1][-2]:
            yield key, rows, ""
            continue
        # 失败尝试不能把两个旧会话连起来。普通登录仍能参与提权链。
        # 未参与任何规则的普通登录不能桥接长时间隔。提权链的可达登录照常保留。
        active = []
        relevant_logins = {
            o.observation_id
            for release in TRANSFER_RULES
            for chain, _ in selected_sequences(list(eligible_rows(release, rows)), release)
            for o in chain[:1]
        }
        privilege_at = None
        for item in reversed(rows):
            if item.action == "privilege_change":
                privilege_at = item.observed_at
            if item.action == "egress_failed" or _exception_subject(item):
                continue
            if (
                item.action == "login"
                and item.observation_id not in relevant_logins
                and _passive(item)
                and (privilege_at is None or privilege_at - item.observed_at > gap)
            ):
                continue
            active.append(item)
        active.reverse()
        start = 0
        left = 0
        for end in range(1, len(active) + 1):
            if end < len(active) and active[end].observed_at - active[end - 1].observed_at <= gap:
                continue
            segment = active[start:end]
            anchor = next(
                (
                    r.source_ref.source_object_id
                    for r in segment
                    if r.action in ("login", "anomalous_login")
                ),
                "",
            )
            right = len(rows)
            if end < len(active):
                boundary = (
                    active[end - 1].observed_at
                    + (active[end].observed_at - active[end - 1].observed_at) / 2
                )
                right = left
                while right < len(rows) and rows[right].observed_at <= boundary:
                    right += 1
            if anchor:
                yield key, rows[left:right], anchor
            start, left = end, right


async def _counterevidence(db: AsyncSession, observations: Iterable[Any]) -> set[str]:
    # 失败原因更正仍是背景。只有同一审计对象曾经报告成功或待核，失败修订才是反证。
    ids = sorted(
        {
            o.observation_id
            for o in observations
            if o.action in ("egress_failed", "egress_review", "egress")
            and o.source_ref.source_revision > 1
        }
    )
    if not ids:
        return set()
    current = orm.BehaviorObservation
    old = aliased(current)
    prior = (
        select(1)
        .where(
            old.source_tenant_id == current.source_tenant_id,
            old.detection_scope_id == current.detection_scope_id,
            old.source_product == current.source_product,
            old.connector_id == current.connector_id,
            old.source_kind == current.source_kind,
            old.source_object_id == current.source_object_id,
            old.source_revision < current.source_revision,
            old.action.in_(("egress", "egress_review")),
            func.coalesce(old.normalized_attributes["result"].astext, "").not_in(
                ("failure", "denied")
            ),
        )
        .correlate(current)
        .exists()
    )
    corrected: set[str] = set()
    for i in range(0, len(ids), 1024):
        corrected.update(
            await db.scalars(
                select(current.observation_id).where(
                    current.observation_id.in_(ids[i : i + 1024]), prior
                )
            )
        )
    return corrected


def _exception_subject(item: Any) -> tuple[str, str, str] | None:
    attrs = item.normalized_attributes
    if (
        attrs.get("audit_exception")
        and attrs.get("audit_issuer")
        and attrs.get("account_id")
        and attrs.get("session_id")
        and not attrs.get("withdrawn")
    ):
        return item.source_tenant_id, attrs["account_id"], attrs["session_id"]
    return None


def _reading_scope(item: Any) -> tuple[Any, ...]:
    attrs = item.normalized_attributes
    return (
        item.action,
        attrs.get("object_class"),
        attrs.get("resource_alias"),
        attrs.get("task_alias"),
        attrs.get("exception_reason"),
    )


def _passive(item: Any, large_reads: Collection[Any] = ()) -> bool:
    attrs = item.normalized_attributes
    size = attrs.get("upload_bytes")
    count = attrs.get("object_count", 0)
    tiny = (
        item.action == "egress"
        and attrs.get("destination_trust") == "trusted"
        and not attrs.get("destination_new")
        and type(size) is int
        and 0 < size <= 1024
        and (count is None or type(count) is int and 0 <= count <= 1)
    )
    small_read = (
        item.action in ("sensitive_access", "bulk_read")
        and type(attrs.get("quantity")) is int
        and 0 < attrs["quantity"] < BULK_MINIMUM
        and _reading_scope(item) in large_reads
    )
    return (
        _exception_subject(item) is not None
        or item.action == "egress_failed"
        or (
            item.action == "egress_review"
            and (
                attrs.get("review_reason") in ("minimal_volume", "repeated_part")
                or attrs.get("result") == "partial"
                and size == 0
            )
        )
        or tiny
        or small_read
        or (
            item.action == "login"
            and not attrs.get("binding_key")
            and local_user(attrs) is None
            and attrs.get("new_device") is not True
        )
    )


def _case_key(match: dict[str, Any]) -> _CaseKey:
    return (
        match["tenant"],
        match["account"],
        match["session"],
        (*match["partition"], match["episode"]),
    )


def _identity(key: _CaseKey) -> str:
    tenant, account, session_id, partition = key
    # 兼容旧的无签发审计。受信审计身份使用有类型的结构，杜绝字段拼接歧义。
    if partition[0] == "legacy":
        material = f"{tenant}|{account}|{session_id}"
    else:
        material = json.dumps(["signed-v2", *key], separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()


def _identity_scope(match: dict[str, Any], observations: list[Any]) -> dict[str, Any]:
    """冻结案件身份分区，供工作台展示和二次授权校验。只保存指纹。"""
    partition = tuple(match["partition"])
    trusted = partition[-1] if len(partition) >= 4 else ""
    probe_devices = sorted({value for item in observations if (value := _probe_device(item))})
    audit_devices = {
        o.normalized_attributes.get("trusted_device_fingerprint")
        for o in observations
        if o.source_ref.source_product in AUDIT_PRODUCTS
    }
    devices = sorted({value for value in [trusted, *probe_devices, *audit_devices] if value})
    authority = partition[1] if len(partition) >= 2 and partition[1] else None
    session_instance = partition[2] if len(partition) >= 3 and partition[2] else None
    return {
        "schema_version": 1,
        "authority": authority,
        "session_instance": session_instance,
        "trusted_device_fingerprint": trusted or None,
        "device_fingerprints": devices,
        "probe_device_fingerprints": probe_devices,
        "strength": "trusted_partition" if partition and partition[0] == "trusted" else "legacy",
    }


async def _bind_published(session: AsyncSession, matches: list[dict[str, Any]]) -> None:
    # 只在旧签发源的同租户、账号、会话、签发域及设备内匹配。不跨分区借用案号。
    # 使用发布前读取的范围时钟，竞争写入时 reserve 会要求重新计算整个计划。
    groups = defaultdict(list)
    inverted = defaultdict(set)
    for item in matches:
        part = item["partition"]
        if part[0] != "trusted" or part[2]:
            continue
        key = _case_key(item)
        groups[key].append(item)
        for obs in (*item["trigger"], *item["observations"]):
            inverted[obs.observation_id].add(key)
            if obs.supersedes_observation_id:
                inverted[obs.supersedes_observation_id].add(key)
    sessions = sorted({key[:3] for key in groups})
    case = orm.CrossDomainIncident
    edges = []
    for i in range(0, len(sessions), 512):
        q = select(
            case.source_tenant_id,
            case.account_id,
            case.session_id,
            case.identity_scope,
            case.identity_key,
            case.observation_ids,
            case.created_at,
            case.incident_id,
            case.timeline,
        ).where(
            tuple_(case.source_tenant_id, case.account_id, case.session_id).in_(
                sessions[i : i + 512]
            )
        )
        for row in await session.execute(q):
            scope = row.identity_scope
            # 历史混合版本可能仅冻结了其中一台设备。不能把其他主体的调查信息交给拆出的子案。
            if (
                scope.get("session_instance")
                or scope.get("strength") != "trusted_partition"
                or row.incident_id != "cdinc-" + row.identity_key[:16]
                or set(row.observation_ids) != {step.get("source_id") for step in row.timeline}
                or any(
                    step.get("evidence", {}).get("device_fingerprint")
                    != scope.get("trusted_device_fingerprint")
                    for step in row.timeline
                    if step.get("relation") == "同一会话"
                )
            ):
                continue
            overlaps: defaultdict[tuple[Any, ...], int] = defaultdict(int)
            for oid in row.observation_ids:
                for key in inverted.get(oid, ()):
                    if (
                        key[:3] == tuple(row[:3])
                        and key[3][1] == scope.get("authority")
                        and key[3][3] == scope.get("trusted_device_fingerprint")
                    ):
                        overlaps[key] += 1
            for key, count in overlaps.items():
                edges.append(
                    (
                        _identity(key) != row.identity_key,
                        -count,
                        row.created_at,
                        row.identity_key,
                        key,
                    )
                )
    # 合案、拆案时一对一保留重叠最多的主案号，不能对多个独立案件复用同一身份。
    used = set()
    assigned = {}
    for _, _, _, identity, key in sorted(edges):
        if identity not in used and key not in assigned:
            used.add(identity)
            assigned[key] = identity
    for key, group in groups.items():
        identity = assigned.get(key, _identity(key))
        if key not in assigned and identity in used:
            identity = _identity(
                (*key[:3], (*key[3], min(o.observation_id for m in group for o in m["trigger"])))
            )
        for item in group:
            item["identity"] = identity


async def _save_background(
    db: AsyncSession, row: orm.CrossDomainIncident, passive: set[str], new: bool
) -> None:
    ids = sorted(passive)
    digest = hashlib.sha256(json.dumps(ids).encode()).hexdigest() if ids else ""
    if (row.context_hash or "") == digest:
        return
    if not new:
        row.context_version += 1
    row.context_hash = digest
    await db.flush()
    bg = orm.IncidentBackground
    existing = set(
        await db.scalars(select(bg.observation_id).where(bg.incident_id == row.incident_id))
    )
    removed = sorted(existing - passive)
    added = sorted(passive - existing)
    for i in range(0, len(removed), 1024):
        await db.execute(
            delete(bg).where(
                bg.incident_id == row.incident_id, bg.observation_id.in_(removed[i : i + 1024])
            )
        )
    for i in range(0, len(added), 1024):
        await db.execute(
            insert(bg),
            [dict(incident_id=row.incident_id, observation_id=oid) for oid in added[i : i + 1024]],
        )


async def background_page(
    db: AsyncSession,
    row: orm.CrossDomainIncident,
    page: int,
    size: int,
    devices: frozenset[str] | None,
) -> dict[str, Any]:
    obs, bg = orm.BehaviorObservation, orm.IncidentBackground
    q = (
        select(obs)
        .join(bg, bg.observation_id == obs.observation_id)
        .where(
            bg.incident_id == row.incident_id,
            obs.source_tenant_id == row.source_tenant_id,
            context.active(obs),
        )
    )
    if devices is not None:
        q = q.where(
            obs.normalized_attributes["trusted_device_fingerprint"].astext.in_(
                [context.fingerprint(d) for d in devices]
            )
        )
    summary = (
        await db.execute(
            q.with_only_columns(
                func.coalesce(obs.action, "audit_exception"),
                func.count(),
                func.min(obs.observed_at),
                func.max(obs.observed_at),
            ).group_by(obs.action)
        )
    ).all()
    rows = await db.scalars(
        q.order_by(obs.observed_at.desc(), obs.observation_id).offset((page - 1) * size).limit(size)
    )
    return {
        "version": row.context_version,
        "page": page,
        "total": sum(r[1] for r in summary),
        "summary": [
            dict(action=a, count=n, first_seen=f.isoformat(), last_seen=end.isoformat())
            for a, n, f, end in summary
        ],
        "items": [
            _step(_current_evidence(o), "同一会话")
            for o in await interpret(db, [row_to_behavior_observation(r) for r in rows])
        ],
    }


async def _candidates(session: AsyncSession, matches: list[dict[str, Any]]) -> _Plan:
    # 仅准备候选。延迟提交到案件、基线及失效回收共用的事务边界。
    await _bind_published(session, matches)
    planned = {}
    compiled: dict[tuple[str, str], DetectionRulePackage] = {}
    for match in matches:
        release: SequenceRelease = match["release"]
        package_key = (match["tenant"], release.sequence_hash)
        if package_key not in compiled:
            compiled[package_key] = _package(match["tenant"], _rule(release, match["tenant"]))
        package = compiled[package_key]
        rule = package.rules[0]
        ordered = [
            {
                "observation_id": item.observation_id,
                "source_revision": item.source_ref.source_revision,
                **windows(item),
                **proof(item),
                "execution_policy": execution_policy(release),
                "time_policy": "strict",
                "max_window_seconds": release.max_window_seconds,
            }
            for item in match["observations"]
        ]
        ordered[0]["trigger_refs"] = trigger_refs(match["trigger"])
        provenance = CandidateDetectionProvenance(
            observation_ids=[item.observation_id for item in match["observations"]],
            sequence_id=release.sequence_id,
            sequence_hash=release.sequence_hash,
            max_step_gap_seconds=release.max_step_gap_seconds,
            ordered_observation_ids=[item.observation_id for item in match["observations"]],
            sequence_step_matches=ordered,
            missing_steps=[],
            subject_strength="unique_user",
        )
        candidate = build_candidate_detection(
            source_tenant_id=match["tenant"],
            detection_scope_id=match["tenant"],
            package=package,
            rule=rule,
            cutoff_at=match["observations"][-1].observed_at,
            group_key={
                "entity_type": "user",
                "entity_id": match["account"],
                "session_id": match["session"],
                "case_key": match.get("identity") or _identity(_case_key(match)),
            },
            matched_value=float(len(match["observations"])),
            provenance=provenance,
        )
        # 同一末步既可独立命中，也可属于分片累计。直接沿用含窗口引用和修订号的候选身份。
        match["candidate_detection_id"] = candidate.candidate_detection_id
        planned[candidate.candidate_detection_id] = dict(
            candidate_detection_id=candidate.candidate_detection_id,
            source_tenant_id=candidate.source_tenant_id,
            detection_scope_id=candidate.detection_scope_id,
            package_id=candidate.package_id,
            package_version=candidate.package_version,
            rule_id=candidate.rule_id,
            rule_version=candidate.rule_version,
            operator=candidate.operator.value,
            group_key=candidate.group_key,
            cutoff_at=candidate.cutoff_at,
            window_kind=candidate.window_kind,
            matched_value=candidate.matched_value,
            severity=candidate.severity,
            shadow_only=True,
            provenance=candidate.provenance.model_dump(mode="json"),
            content_hash=candidate.content_hash,
            idempotency_key=candidate.idempotency_key,
            schema_version=candidate.schema_version,
        )
    return planned


@dataclass
class CaseDraft:
    body: dict[str, Any]
    passive: set[str]
    preview: list[dict[str, Any]]
    endpoints: list[str]

    def revises(self, existing: orm.CrossDomainIncident) -> bool:
        body, passive = self.body, self.passive
        # 旧库仅移走已确认的背景引用时，原复核结论仍有效。任何更正或撤回都不能走此分支。
        old = set(existing.observation_ids)
        new = set(body["observation_ids"])
        cleaned = (
            bool(old - new)
            and (old - new) <= passive
            and new <= old
            and _same_remaining_steps(existing.timeline, body["timeline"], new)
            and _decision_baseline(existing.baseline_state)
            == _decision_baseline(body["baseline_state"])
            and all(
                getattr(existing, k) == body[k]
                for k in (
                    "candidate_ids",
                    "identity_scope",
                    "risk_score",
                    "risk_level",
                    "risk_reasons",
                    "sequence_ids",
                    "sequence_hashes",
                )
            )
        )
        # 仅增加脱敏别名和解释标签时保持原人工结论。旧版证据、分值或候选
        # 有任何实质变化都必须归档，不能以策略升级掩盖反证。
        return not (
            cleaned or _metadata_upgrade(existing, body) or _background_only_change(existing, body)
        )


async def case_drafts(
    session: AsyncSession,
    matches: list[dict[str, Any]],
    plan: _Plan,
    probe_delta: list[Any] | None = None,
) -> AsyncIterator[CaseDraft]:
    # 试算与在线发布共用同一个只读投影。每次只持有一个案件的端侧上下文。
    grouped = defaultdict(list)
    for match in matches:
        grouped[_case_key(match)].append(match)
    corrections = await _counterevidence(
        session, (o for group in grouped.values() for o in group[0]["context"])
    )
    for key, items in grouped.items():
        tenant, account, session_id, _ = key
        identity = items[0].get("identity") or _identity(key)
        passive: set[str] = set()
        chosen = _business_steps(
            items[0]["context"], items, tenant, account, session_id, passive, corrections
        )
        window = context.window(
            tenant,
            account,
            session_id,
            [o.observed_at for o in chosen],
            [
                o.normalized_attributes
                for o in chosen
                if o.source_ref.source_product == "account_audit"
            ],
        )
        # 批内含被替代的旧记录。时间、设备被更正到窗外时，旧窗口也要撤回。
        if probe_delta is not None and not any(
            window.start <= row.observed_at <= window.end and _probe_device(row) in window.devices
            for row in probe_delta
        ):
            continue
        # 不把旧时间线拼接到新计算上。按已命中的会话索引补齐全部强证据。
        endpoint = []
        strong = context.context_query(window, strong=True)
        if strong is not None:
            endpoint = [row_to_behavior_observation(row) for row in await session.scalars(strong)]
        first = min(o.observed_at for match in items for o in match["trigger"])
        prior = await case_risk.historical_reads(session, items[0], first)
        scored_windows: dict[str, dict[str, Any]] = {}
        risk_score, risk_level, risk_reasons, baseline_state = case_risk.project(
            items, prior=prior, bound=bool(endpoint), scored_windows=scored_windows
        )
        # 只补回实际计分的组合引用。枚举过的备选路径不能自行改变调查版本。
        selected = passive.intersection(baseline_state["scored_observation_ids"])
        if selected:
            chosen.extend(
                _current_evidence(o) for o in items[0]["context"] if o.observation_id in selected
            )
            passive.difference_update(selected)
        steps = [_step(item, "同一会话") for item in chosen]
        # 候选保留全部路径，计分步骤的时间线只展示胜出路径实际使用的窗口。
        for step in steps:
            if step["source_id"] in scored_windows:
                details = step["evidence"]
                details.pop("read_window", None)
                details.pop("upload_window", None)
                details.update(scored_windows[step["source_id"]])
        if check := baseline_state.get("privilege_check"):
            # 同一授权可能先后对应多次读取，主时间线解释实际参与评分的那次。
            for step in steps:
                if step["source_id"] == check["grant_ref"]["observation_id"]:
                    step["evidence"]["privilege_check"] = check
        steps.extend(_step(o, "端侧同会话") for o in endpoint)
        steps.sort(key=_step_order)
        for index, step in enumerate(steps, start=1):
            step["index"] = index
            if index > 1 and steps[index - 2]["observed_at"] == step["observed_at"]:
                for tied in (steps[index - 2], step):
                    tied["evidence"]["time_order"] = "unconfirmed"
        preview, _ = await weak_page(session, window, context.PREVIEW_SIZE)
        moments = [datetime.fromisoformat(step["observed_at"]) for step in steps]
        title = "，".join(
            dict.fromkeys(step["statement"] for step in steps if step["relation"] == "同一会话")
        )
        if not set(baseline_state["scored_observation_ids"]) <= {
            step["source_id"] for step in steps
        }:
            raise _StaleSnapshot()
        candidate_ids = {item["candidate_detection_id"] for item in items}
        if not candidate_ids.issubset(plan):
            raise _StaleSnapshot()
        body: dict[str, Any] = {
            "incident_id": "cdinc-" + identity[:16],
            "source_tenant_id": tenant,
            "account_id": account,
            "session_id": session_id,
            "identity_key": identity,
            "identity_scope": _identity_scope(items[0], [*chosen, *endpoint]),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_reasons": risk_reasons,
            "baseline_state": baseline_state,
            "title": title or "跨域案件",
            "timeline": steps,
            "sequence_ids": sorted({item["release"].sequence_id for item in items}),
            "sequence_hashes": sorted({item["release"].sequence_hash for item in items}),
            "observation_ids": sorted({step["source_id"] for step in steps}),
            "source_object_ids": sorted(
                {step["source_object_id"] for step in steps if step.get("source_object_id")}
            ),
            "candidate_ids": sorted(candidate_ids),
            "first_seen": min(moments),
            "last_seen": max(moments),
        }
        yield CaseDraft(body, passive, preview, [o.observation_id for o in endpoint])


async def _cases(
    session: AsyncSession,
    observations: list[Any],
    matches: list[dict[str, Any]],
    plan: _Plan,
    *,
    scopes: set[publication.Scope],
    expected: publication.Versions,
    incremental: bool = False,
    session_keys: set[tuple[str, str, str]] | None = None,
    probe_delta: list[Any] | None = None,
) -> tuple[int, int]:
    versions = await publication.reserve(session, "cross", scopes, expected=expected)
    if incremental != (session_keys is not None):
        raise _StaleSnapshot()
    if not incremental:
        await _validate_audit(session, observations)
    if probe_delta is None:
        await _write_baselines(session, observations, affected=scopes, sessions=session_keys)
    created = 0
    updated = 0
    # 端侧增量只重建相交的窗口，未相交的同会话分区仍然存活。
    live = {m.get("identity") or _identity(_case_key(m)) for m in matches}
    async for draft in case_drafts(session, matches, plan, probe_delta):
        body, preview, passive = draft.body, draft.preview, draft.passive
        tenant, account, identity = (
            body["source_tenant_id"],
            body["account_id"],
            body["identity_key"],
        )
        # 范围时钟只仲裁并发。展示版本按案件递进，重算和同账号其他会话不占号。
        if (tenant, account) not in versions:
            raise _StaleSnapshot()
        existing = await session.scalar(
            select(orm.CrossDomainIncident)
            .where(orm.CrossDomainIncident.identity_key == identity)
            .with_for_update()
        )
        if existing is None:
            record = orm.IncidentRevision
            retired = await session.scalar(
                select(record.retired_by)
                .where(
                    record.source_tenant_id == tenant,
                    record.incident_id == body["incident_id"],
                    record.family == "cross",
                )
                .order_by(record.revision.desc())
                .limit(1)
            )
            current = orm.CrossDomainIncident(
                **body,
                publication_version=(retired or 0) + 1,
                weak_context=preview,
            )
            await incident_work.handoff(session, current, observation_ids=draft.endpoints)
            session.add(current)
            created += 1
        else:
            current = existing
            changed = any(
                getattr(existing, field) != value
                for field, value in body.items()
                if field != "incident_id"
            )
            if changed:
                if draft.revises(existing):
                    revision = existing.publication_version + 1
                    await publication.archive_cross(
                        session, existing, revision, "replaced", successor=body
                    )
                    await incident_work.handoff(
                        session,
                        existing,
                        previous=True,
                        observation_ids=draft.endpoints,
                    )
                    existing.publication_version = revision
                    existing.updated_at = datetime.now(UTC)
                for field, value in body.items():
                    if field != "incident_id":
                        setattr(existing, field, value)
            # 有界预览供旧读取方使用。弱线索变更不触发结论版本或修订归档。
            if existing.weak_context != preview:
                existing.weak_context = preview
            updated += 1
        await _save_background(session, current, passive, existing is None)
        await session.flush()
    # 同一有序引用可能因选证策略升级或首次触发改变而需要刷新来源证明。
    # 旧版已随归档冻结，失败时与案件写入、回收一并回滚。
    if plan:
        candidate = orm.CandidateDetection
        stmt = insert(candidate)
        upsert = stmt.on_conflict_do_update(
            index_elements=["idempotency_key"],
            set_={
                "provenance": stmt.excluded.provenance,
                "content_hash": stmt.excluded.content_hash,
            },
            where=candidate.content_hash != stmt.excluded.content_hash,
        )
        # 在同一事务内分段编码证据。任何一页失败都撤回整案，不发布部分候选。
        pending = iter(plan.values())
        while page := list(islice(pending, _CANDIDATE_PAGE)):
            await session.execute(upsert, page)
    await _retire_stale_cases(session, live, versions, session_keys)
    return created, updated


async def _retire_stale_cases(
    session: AsyncSession,
    live: set[str],
    versions: publication.Versions,
    session_keys: set[tuple[str, str, str]] | None,
) -> None:
    """范围锁下只处理本次重算过的租户和账号，空范围没有清理权限。"""
    keys = sorted(versions if session_keys is None else session_keys)
    case, candidate = orm.CrossDomainIncident, orm.CandidateDetection
    case_scope = [case.source_tenant_id, case.account_id]
    candidate_scope = [candidate.source_tenant_id, candidate.group_key["entity_id"].astext]
    if session_keys is not None:
        # 发布锁仍按账号串行，只有本次重新计算过的会话允许撤回。
        if any((tenant, account) not in versions for tenant, account, _ in session_keys):
            raise _StaleSnapshot()
        case_scope.append(case.session_id)
        candidate_scope.append(candidate.group_key["session_id"].astext)
    for start in range(0, len(keys), 4000):
        scope = keys[start : start + 4000]
        rows = await session.scalars(
            select(case).where(tuple_(*case_scope).in_(scope)).with_for_update()
        )
        referenced = set()
        for row in rows:
            if row.identity_key in live:
                referenced.update(row.candidate_ids or [])
                continue
            revision = row.publication_version + 1
            await publication.archive_cross(session, row, revision, "withdrawn")
            await session.delete(row)
        # 旧证据已冻结，回收仅需锁住本次范围内的主键，避免重新加载整案证据正文。
        candidates = await session.stream_scalars(
            select(candidate.candidate_detection_id)
            .where(
                candidate.package_id == "cross-domain-shadow",
                candidate.rule_id.in_([release.sequence_id for release in _RELEASES]),
                tuple_(*candidate_scope).in_(scope),
            )
            .with_for_update()
            .execution_options(yield_per=_CANDIDATE_PAGE)
        )
        try:
            async for page in candidates.partitions(_CANDIDATE_PAGE):
                stale = [key for key in page if key not in referenced]
                if stale:
                    await session.execute(
                        delete(candidate).where(candidate.candidate_detection_id.in_(stale))
                    )
        finally:
            await candidates.close()
    await session.flush()


async def weak_page(
    db: AsyncSession,
    window: context.Window,
    limit: int,
    *,
    devices: frozenset[str] | None = None,
    after: tuple[datetime, str] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    stmt = context.context_query(window, strong=False, devices=devices)
    if stmt is None:
        return [], False
    if after is not None:
        entry = orm.CorrelationEntry
        stmt = stmt.where(
            tuple_(entry.observed_at, entry.observation_id)
            > tuple_(literal(after[0]), literal(after[1]))
        )
    rows = list(await db.scalars(stmt.limit(limit + 1)))
    page = [_step(row_to_behavior_observation(row), "弱上下文") for row in rows[:limit]]
    for index, item in enumerate(page, start=1):
        item["index"] = index
    return page, len(rows) > limit


def _business_steps(
    observations: list[Any],
    matches: list[dict[str, Any]],
    tenant: str,
    account: str,
    session: str,
    passive: set[str] | None = None,
    corrections: set[str] | None = None,
) -> list[Any]:
    chosen: dict[str, Any] = {}
    for match in matches:
        for observation in [*match["observations"], *match["trigger"]]:
            old = chosen.get(observation.observation_id)
            if (
                old is None
                or windows(observation)
                and not windows(old)
                or proof(observation)
                and not proof(old)
            ):
                chosen[observation.observation_id] = observation
    partition = matches[0]["partition"]
    if any(_case_key(item) != _case_key(matches[0]) for item in matches):
        raise ValueError("跨域案件分区不一致")
    login_devices = {
        item.normalized_attributes.get("trusted_device_fingerprint")
        for item in chosen.values()
        if item.action in ("login", "anomalous_login")
    }
    supporting = {
        ref["observation_id"]
        for match in matches
        for item in match["observations"]
        for window in windows(item).values()
        for ref in window["refs"]
    }
    # 小量读取只在同一行为、对象类别、资源和任务已有大额主证据时归入背景。
    large_reads = {
        _reading_scope(o)
        for o in chosen.values()
        if o.action in ("sensitive_access", "bulk_read")
        and type(o.normalized_attributes.get("quantity")) is int
        and o.normalized_attributes["quantity"] >= BULK_MINIMUM
    }
    matched_tasks = {
        alias
        for item in chosen.values()
        if item.category in ("data_access", "data_exfiltration")
        and (alias := item.normalized_attributes.get("task_alias"))
    }
    redundant = redundant_upload_ids(observations)
    match_times = [item.observed_at for item in chosen.values()]
    span_start = min(match_times) - timedelta(days=1) if match_times else None
    span_end = max(match_times) + timedelta(days=1) if match_times else None
    for raw in observations:
        observation = _current_evidence(raw)
        subject = _subject(observation)
        if (
            observation.observation_id not in chosen
            and observation.observation_id not in supporting
            and (
                observation.observation_id not in corrections
                if corrections is not None
                else observation.action != "egress_failed"
                or observation.source_ref.source_revision == 1
            )
            and (
                observation.observation_id in redundant
                or _passive(observation, large_reads)
                or (
                    matched_tasks
                    and observation.category in ("data_access", "data_exfiltration")
                    and (alias := observation.normalized_attributes.get("task_alias"))
                    and alias not in matched_tasks
                )
            )
            and (subject or _exception_subject(observation)) == (tenant, account, session)
            and sequence_subject(observation)[2:] == partition
            and span_start is not None
            and span_end is not None
            and span_start <= observation.observed_at <= span_end
        ):
            if passive is not None:
                passive.add(observation.observation_id)
            continue
        if (
            subject == (tenant, account, session)
            and sequence_subject(observation)[2:] == partition
            # 无绑定的重复普通登录不改变主证据版本。保留原观察、有效声明与全部命中步骤。
            and (
                observation.action != "login"
                or observation.normalized_attributes.get("binding_key")
                or observation.normalized_attributes.get("trusted_device_fingerprint")
                not in login_devices
                or local_user(observation.normalized_attributes) is not None
            )
            and observation.action in _STATEMENTS
            and span_start is not None
            and span_end is not None
            and span_start <= observation.observed_at <= span_end
        ):
            chosen.setdefault(observation.observation_id, observation)
    return list(chosen.values())


def _same_remaining_steps(old: list[Any], new: list[Any], retained: set[str]) -> bool:
    # 排除背景后重新编号，同毫秒标注需重新计算。禁止顺带吞掉其他步骤的修订。
    def step(item: dict[str, Any]) -> dict[str, Any]:
        evidence = {k: v for k, v in item["evidence"].items() if k != "time_order"}
        return {**item, "index": 0, "evidence": evidence}

    return [step(x) for x in old if x.get("source_id") in retained] == [step(x) for x in new]


def _decision_baseline(baseline: dict[str, Any]) -> dict[str, Any]:
    # 只排除解释性统计，计分引用、来源版本、规则和窗口仍参与判定。
    return {
        k: v
        for k, v in (baseline or {}).items()
        if k not in {"read_samples", "median_read_quantity"}
    }


def _background_only_change(existing: orm.CrossDomainIncident, body: dict[str, Any]) -> bool:
    return _decision_baseline(existing.baseline_state) == _decision_baseline(
        body["baseline_state"]
    ) and all(
        getattr(existing, k) == value
        for k, value in body.items()
        if k not in ("incident_id", "baseline_state")
    )


def _metadata_upgrade(existing: orm.CrossDomainIncident, body: dict[str, Any]) -> bool:
    previous = existing.baseline_state or {}
    if (
        previous.get("policy_version") != 2
        or {**previous, "policy_version": 3} != body["baseline_state"]
    ):
        return False
    if any(
        getattr(existing, key) != value
        for key, value in body.items()
        if key not in ("baseline_state", "timeline")
    ):
        return False
    annotations = {
        "resource_alias",
        "destination_alias",
        "privilege_alias",
        "destination_confidence",
        "destination_new",
        "new_device",
    }
    if len(existing.timeline) != len(body["timeline"]):
        return False
    for old, current in zip(existing.timeline, body["timeline"], strict=True):
        details = old.get("evidence", {})
        if {**current, "evidence": details} != old:
            return False
        updated = current.get("evidence", {})
        if set(updated) - set(details) - annotations or any(
            updated.get(k) != v for k, v in details.items()
        ):
            return False
    return True


def _step_order(item: dict[str, Any]) -> tuple[bool, str, str]:
    return (item["relation"] == "弱上下文", item["observed_at"] or "", item["source_id"])


def _step(observation: Any, relation: str) -> dict[str, Any]:
    action = observation.action if observation.action in _STATEMENTS else None
    statement = _STATEMENTS.get(action or "", "端侧记录")
    attrs = observation.normalized_attributes
    details = {}
    device = (
        attrs.get("trusted_device_fingerprint")
        if relation == "同一会话"
        else _probe_device(observation)
    )
    if device:
        details["device_fingerprint"] = device
    if relation == "同一会话":
        if attrs.get("audit_exception"):
            statement = "已应用签发例外，未参与评分"
            action = "audit_exception"
        for key in (
            "audit_exception",
            "excepted_action",
            "location_exception",
            "device_exception",
            "audit_issuer",
            "baseline_samples",
            "object_class",
            "quantity",
            "upload_bytes",
            "object_count",
            "result",
            "destination_trust",
            "review_reason",
            "privilege_direction",
            "privilege_level",
            "exception_reason",
            "exception_declared",
            "destination_new",
            "destination_confidence",
            "resource_alias",
            "destination_alias",
            "approval_alias",
            *FIELDS,
            "privilege_check",
            "approval_valid_from",
            "approval_valid_until",
            "legacy_exception_until",
            "task_alias",
            "new_device",
            "read_window",
            "upload_window",
            "volume_kind",
            "transfer_alias",
            "part_alias",
        ):
            if key in attrs:
                details[key] = attrs[key]
        if action in ("sensitive_access", "bulk_read") and attrs.get("audit_issuer"):
            classification = attrs.get("object_class")
            if classification in ("sensitive", "restricted"):
                statement = "批量读取敏感对象" if action == "bulk_read" else "敏感访问"
            elif classification == "ordinary":
                statement = "批量读取普通对象" if action == "bulk_read" else "普通读取"
            else:
                statement = "批量读取，密级待核" if action == "bulk_read" else "读取，密级待核"
        if action in ("anomalous_login", "login"):
            details["binding_status"] = "attested" if attrs.get("binding_key") else "unbound"
            if attrs.get("binding"):
                details["binding_until"] = attrs["binding"]["expires_at"]
        if action == "egress_review":
            statement = {
                "result_unconfirmed": "上传结果未确认，待核",
                "quantity_unknown": "上传量未知，待核",
                "minimal_volume": "微量上传，待核",
                "repeated_part": "上传重试，未计入新增传输量",
            }.get(attrs.get("review_reason"), statement)
    if action == "connect":
        stage = _connection_stage(attrs)
        details["connection_stage"] = stage
        statement = {
            "established": "连接已建立",
            "attempt": "连接尝试",
            "failed": "连接失败",
            "unknown": "连接状态未知",
        }[stage]
    if action == "transport_stage":
        # 只描述本阶段，不能据此写成已上传或整条连接成功。
        outcome = str(observation.normalized_attributes.get("stage_outcome") or "")
        statement += _STAGE_LABELS.get(outcome, "结果未知")
    return {
        "source_id": observation.observation_id,
        "source_object_id": observation.source_ref.source_object_id,
        "source_class": observation.source_ref.source_product,
        "action": action,
        "category": observation.category,
        "evidence": details,
        "relation": relation,
        "observed_at": observation.observed_at.isoformat(),
        "statement": statement,
    }


def _subject(observation: Any) -> tuple[str, str, str] | None:
    if observation.source_ref.source_product not in AUDIT_PRODUCTS or not observation.action:
        return None
    if observation.normalized_attributes.get("audit_exception"):
        return None
    users = {
        ref.entity_id
        for ref in observation.entity_refs
        if ref.entity_type == "user" and ref.entity_id
    }
    session = observation.normalized_attributes.get("session_id")
    account = observation.normalized_attributes.get("account_id")
    if len(users) != 1 or not isinstance(session, str) or users != {account}:
        return None
    return observation.source_tenant_id, account, session


def _connection_stage(attrs: dict[str, Any]) -> str:
    status = str(attrs.get("connection_status") or attrs.get("result") or "").lower()
    if status in {"established", "connected", "success", "ok"}:
        return "established"
    if status in {"attempt", "connecting", "pending"}:
        return "attempt"
    if status in {"failed", "refused", "timeout", "error"}:
        return "failed"
    return "unknown"


def _probe_device(observation: Any) -> str:
    attrs = observation.normalized_attributes
    raw = attrs.get("device_id") or attrs.get("hostname")
    if not isinstance(raw, str) or not raw.strip():
        return ""
    return hashlib.sha256(raw.strip().encode()).hexdigest()


def _read_bucket(quantity: int) -> str:
    if quantity <= 10:
        return "1-10"
    if quantity <= 100:
        return "11-100"
    return "101+"


def _rule(release: SequenceRelease, tenant: str) -> DetectionRuleDefinition:
    return DetectionRuleDefinition(
        rule_id=release.sequence_id,
        rule_version=2,
        operator=RuleOperatorKind.EVENT_SEQUENCE,
        feature_contract_version=FEATURE_CONTRACT_VERSION,
        detection_scope_id=tenant,
        window_kind="7d",
        group_key_fields=["entity_type", "entity_id"],
        threshold=float(len(release.sequence_steps)),
        severity="low",
        match_criteria=release.as_match_criteria(),
    )


def _package(tenant: str, rule: DetectionRuleDefinition) -> DetectionRulePackage:
    return compile_rule_package(
        package_id="cross-domain-shadow",
        source_tenant_id=tenant,
        package_version=2,
        runtime_state=DetectionRuleRuntimeState.SHADOW_ACTIVE,
        rules=[rule],
        provenance=DetectionRulePackageProvenance(author="cross-domain"),
    )
