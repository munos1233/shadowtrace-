"""Incremental shadow sequence detection. Never runs inside a source commit."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict

from sqlalchemy import (
    String,
    and_,
    any_,
    bindparam,
    delete,
    false,
    func,
    literal,
    literal_column,
    or_,
    select,
    tuple_,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql import ColumnElement

from app.core.errors import ValidationError
from app.db import models as orm
from app.detection.operators.base import OperatorExecutionContext
from app.detection.operators.event_sequence import EventSequenceOperator
from app.models.detection_rule import (
    CandidateDetectionProvenance,
    DetectionRuleDefinition,
    DetectionRulePackage,
    DetectionRuleRuntimeState,
    RuleOperatorKind,
)
from app.services import shadow_weak
from app.services.audit_interpretation import interpret
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.cross_context import active as _active_observation
from app.services.cross_context import sequence_scope
from app.services.detection_rule_resolver import (
    build_candidate_detection,
    ensure_utc,
)
from app.services.detection_rule_runtime import DetectionRuleRuntimeService
from app.services.detection_rule_service import row_to_detection_rule_package

# 每条规则限制本轮增量起点。前后文和更正链保持原有完整窗口。
SHADOW_PAGE = 256


class ShadowStats(TypedDict, total=False):
    processed: int
    replayed: int
    errors: int
    scanned: int
    limited_rules: int
    first_unread: str


def schedule_sequence_shadow(session_factory: async_sessionmaker[AsyncSession]) -> None:
    # 唤醒只作提示。工作项已随观察提交，重启和丢失通知均由数据库兜底。
    from app.services.correlation_worker import wake_worker

    wake_worker()


async def catch_up_sequence_shadow(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    now: datetime | None = None,
) -> dict[str, int]:
    """Advance shadow sequence cursors. No package means no writes and no package creation."""
    moment = ensure_utc(now or datetime.now(UTC))
    async with session_factory() as session:
        async with session.begin():
            return await advance_shadow(session, session_factory, moment)


async def advance_shadow(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    moment: datetime,
    pending: tuple[str, ...] = (),
    progress: dict[str, ShadowStats] | None = None,
) -> dict[str, int]:
    rows = list(
        await session.scalars(
            select(orm.DetectionRulePackage)
            .order_by(orm.DetectionRulePackage.package_id)
            .with_for_update()
            .where(
                orm.DetectionRulePackage.runtime_state
                == DetectionRuleRuntimeState.SHADOW_ACTIVE.value
            )
        )
    )
    if not rows:
        return {"packages": 0, "candidates": 0, "errors": 0, "weak_contexts": 0}
    runtime = DetectionRuleRuntimeService(session_factory)
    candidates = 0
    errors = 0
    weak = 0
    advanced = set()
    for row in rows:
        package = row_to_detection_rule_package(row)
        if package.runtime_state is not DetectionRuleRuntimeState.SHADOW_ACTIVE:
            continue
        for rule in package.rules:
            if rule.operator is not RuleOperatorKind.EVENT_SEQUENCE:
                continue
            # 与游标、序列幂等键保持同一边界。两个包可以引用同一冻结规则。
            key = (
                package.source_tenant_id,
                rule.detection_scope_id,
                rule.rule_id,
                rule.rule_version,
                rule.match_criteria["sequence_hash"],
            )
            replay_only = key in advanced
            advanced.add(key)
            stats = (
                progress.setdefault(package.source_tenant_id, {}) if progress is not None else None
            )
            counted = await _catch_rule(
                session, runtime, package, rule, moment, pending, stats, replay_only=replay_only
            )
            if stats is not None:
                stats["errors"] = stats.get("errors", 0) + counted["errors"]
            candidates += counted["candidates"]
            errors += counted["errors"]
            weak += counted["weak_contexts"]
    return {
        "packages": len(rows),
        "candidates": candidates,
        "errors": errors,
        "weak_contexts": weak,
    }


async def _catch_rule(
    session: AsyncSession,
    runtime: DetectionRuleRuntimeService,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    now: datetime,
    pending: tuple[str, ...],
    stats: ShadowStats | None = None,
    *,
    replay_only: bool = False,
) -> dict[str, int]:
    release_hash = str((rule.match_criteria or {}).get("sequence_hash") or "")
    max_gap = int((rule.match_criteria or {}).get("max_step_gap_seconds") or 86_400)
    cursor = await _cursor(session, package, rule, release_hash)
    error = orm.DetectionRuleRuntimeError
    # 重试绑定原包、版本、规则和冻结输入。每条规则每轮至多补一个失败窗口。
    gap = await session.scalar(
        select(error)
        .where(
            error.source_tenant_id == package.source_tenant_id,
            error.shadow_cursor_id == cursor.cursor_id,
            error.package_id == package.package_id,
            error.detail["package_version"].as_integer() == package.package_version,
            error.detail["package_hash"].astext == package.content_hash,
            error.resolved_at.is_(None),
            error.retry_at <= now,
        )
        .order_by(error.retry_at, error.error_id)
        .limit(1)
        .with_for_update()
    )
    counts = {"candidates": 0, "errors": 0, "weak_contexts": 0}
    if gap is not None:
        obs = orm.BehaviorObservation
        ids = gap.detail["inputs"]
        replay = list(
            await session.execute(
                select(
                    obs.observation_id,
                    obs.observed_at,
                    obs.ingested_at,
                    obs.supersedes_observation_id,
                ).where(
                    obs.source_tenant_id == package.source_tenant_id,
                    obs.observation_id == any_(bindparam("replay", ids, type_=ARRAY(String))),
                    sequence_scope(obs, rule.detection_scope_id),
                    _active_observation(obs),
                )
            )
        )
        if len(replay) != len(ids):
            gap.retry_at = None
            gap.detail = {**gap.detail, "reason": "inputs_changed"}
            counts["errors"] += 1
        else:
            counts = await _evaluate(
                session,
                runtime,
                package,
                rule,
                now,
                cursor,
                replay,
                [],
                set(),
                max_gap,
                release_hash,
                gap,
            )
            if stats is not None:
                stats["replayed"] = stats.get("replayed", 0) + len(replay)
    if replay_only:
        return counts
    cursor_page, extra = await _new_observations(session, package, rule, cursor, pending, stats)
    new_rows = [*cursor_page, *extra]
    ready = [row for row in new_rows if ensure_utc(row.observed_at) <= now]
    future = {row.observation_id for row in new_rows if ensure_utc(row.observed_at) > now}
    if not ready:
        return counts
    if stats is not None:
        stats["processed"] = stats.get("processed", 0) + len(ready)
    current = await _evaluate(
        session,
        runtime,
        package,
        rule,
        now,
        cursor,
        ready,
        cursor_page,
        future,
        max_gap,
        release_hash,
        None,
    )
    return {key: value + current[key] for key, value in counts.items()}


async def _evaluate(
    session: AsyncSession,
    runtime: DetectionRuleRuntimeService,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    now: datetime,
    cursor: orm.SequenceShadowCursor,
    ready: list[Any],
    cursor_page: list[Any],
    future: Any,
    max_gap: Any,
    release_hash: str,
    gap: orm.DetectionRuleRuntimeError | None,
) -> dict[str, int]:
    # 更正可能移动事件时间。以失效前的原窗口重找已入库的替代步骤，不能要求
    # 新匹配本身包含更正记录。已引用步骤仍参与重选，成功后再原子替换差集。
    replaced = [r.supersedes_observation_id for r in ready if r.supersedes_observation_id]
    usable = list(ready)
    if replaced:
        lineage_row = orm.BehaviorObservation
        # 连续更正可能把中间版本也替代。沿同一租户的替代边取回原时间，
        # 只读取轻量引用，UNION 同时阻止损坏的循环边无止境展开。
        fields = (
            lineage_row.observation_id,
            lineage_row.observed_at,
            lineage_row.supersedes_observation_id,
        )
        lineage = (
            select(*fields)
            .where(
                lineage_row.observation_id
                == any_(bindparam("replaced_ids", replaced, type_=ARRAY(String))),
                lineage_row.source_tenant_id == package.source_tenant_id,
            )
            .cte("lineage", recursive=True)
        )
        lineage = lineage.union(
            select(*fields)
            .join(lineage, lineage_row.observation_id == lineage.c.supersedes_observation_id)
            .where(lineage_row.source_tenant_id == package.source_tenant_id)
        )
        usable.extend(
            await session.execute(select(lineage.c.observation_id, lineage.c.observed_at))
        )
    lookback = max_gap * max(1, len(rule.match_criteria["sequence_steps"]) - 1)
    context_rows = await _context_observations(session, package, rule, usable, now, max_gap)
    segments, blocked = _split_under_limit(context_rows, rule.max_observation_scan)

    async def failure(category: str) -> dict[str, int]:
        inputs = sorted({r.observation_id for r in ready})
        key = (
            f"{cursor.cursor_id}|{package.package_id}|{package.package_version}|"
            f"{package.content_hash}|{inputs}"
        )
        error_id = "sgap-" + hashlib.sha256(key.encode()).hexdigest()
        if gap is not None:
            gap.retry_at = None
            gap.detail = {**gap.detail, "reason": category, "attempts": 1}
        elif not await session.get(orm.DetectionRuleRuntimeError, error_id):
            session.add(
                orm.DetectionRuleRuntimeError(
                    error_id=error_id,
                    shadow_cursor_id=cursor.cursor_id,
                    source_tenant_id=package.source_tenant_id,
                    package_id=package.package_id,
                    rule_id=rule.rule_id,
                    error_category=category,
                    error_message="影子规则未完整处理该窗口",
                    created_at=now,
                    retry_at=now + timedelta(seconds=30) if blocked else None,
                    detail={
                        "package_version": package.package_version,
                        "package_hash": package.content_hash,
                        "rule_version": rule.rule_version,
                        "scope": rule.detection_scope_id,
                        "sequence_hash": release_hash,
                        "inputs": inputs,
                        "attempts": 0,
                        "window_start": min(r.observed_at for r in context_rows).isoformat(),
                        "window_end": max(r.observed_at for r in context_rows).isoformat(),
                        "watermark": max(r.ingested_at for r in ready).isoformat(),
                        "max_observation_scan": rule.max_observation_scan,
                    },
                )
            )
        _consume_until_future(cursor, cursor_page, future)
        return {"candidates": 0, "errors": 1, "weak_contexts": 0}

    if blocked:
        if gap is None:
            return await failure("observation_scan_limit")
        # 冻结输入后按稳定 ID 分页，单页上限不变。严格事件时间顺序仍由操作符验证。
        limit = rule.max_observation_scan
        segments = [blocked[pos : pos + limit] for pos in range(0, len(blocked), limit)]
    changed = {r.observation_id for r in ready}
    members: dict[tuple[str, str], dict[str, Any]] = {}
    operator = EventSequenceOperator()
    candidates = 0
    old = await _existing(session, package, rule, [*context_rows, *usable])
    retained: set[str] = set()
    for page_number, segment in enumerate(segments):
        # 分页边界只保留 ID 和时间。每页最多加载规则允许的正文，共享轻量步骤索引。
        row = orm.BehaviorObservation
        ids = bindparam("step_ids", [step.observation_id for step in segment], type_=ARRAY(String))
        page = await session.scalars(
            select(row)
            .where(row.observation_id == any_(ids), _active_observation(row))
            .order_by(row.observed_at, row.observation_id)
        )
        observations = await interpret(
            session, [row_to_behavior_observation(item) for item in page]
        )
        if len(observations) != len(segment):
            raise RuntimeError("序列输入在分页期间变化，保留游标重试")
        window_start = segments[0][0].observed_at
        window_end = segments[-1][-1].observed_at
        try:
            matches = operator.evaluate(
                rule,
                OperatorExecutionContext(
                    source_tenant_id=package.source_tenant_id,
                    cutoff_at=now,
                    observations=observations,
                    snapshots=[],
                    window_start=window_start,
                    window_end=window_end,
                ),
                more_pages=page_number + 1 < len(segments),
            )
        except ValidationError:
            return await failure("sequence_validation")
        shadow_weak.add_members(members, cursor, operator.weak_members, changed)
        for match in matches:
            provenance = CandidateDetectionProvenance.model_validate(
                {
                    "observation_ids": match.observation_ids,
                    # 页边界及无关主体不能改变同一组证据的内容哈希。
                    "window_start": match.sequence_provenance["sequence_step_matches"][0][
                        "observed_at"
                    ],
                    "window_end": match.sequence_provenance["sequence_step_matches"][-1][
                        "observed_at"
                    ],
                    **match.sequence_provenance,
                }
            )
            material: dict[str, Any] = dict(
                source_tenant_id=package.source_tenant_id,
                detection_scope_id=rule.detection_scope_id,
                cutoff_at=now,
                group_key=match.group_key,
                matched_value=match.matched_value,
                provenance=provenance,
            )
            candidate = build_candidate_detection(package=package, rule=rule, **material)
            key = candidate.idempotency_key
            retained.add(key)
            previous = old.get(key)
            if previous is not None:
                # 包切换后同一组证据仍属首次签发包。若最早触发或选证策略变化，
                # 按原主体、包版本和级别更新证明，不把它伪装为新包的独立命中。
                if previous.package_id != package.package_id:
                    candidate = build_candidate_detection(
                        package=package.model_copy(
                            update={
                                "package_id": previous.package_id,
                                "package_version": previous.package_version,
                            }
                        ),
                        rule=rule.model_copy(
                            update={
                                "severity": previous.severity,
                                "window_kind": previous.window_kind,
                            }
                        ),
                        **material,
                    )
                if previous.content_hash == candidate.content_hash:
                    continue
            await runtime.persist_candidate_in_session(session, candidate)
            candidates += int(previous is None)
    obsolete = [old[key].candidate_detection_id for key in old.keys() - retained]
    if obsolete:
        await session.execute(
            delete(orm.CandidateDetection).where(
                orm.CandidateDetection.candidate_detection_id
                == any_(bindparam("obsolete", list(obsolete), type_=ARRAY(String)))
            )
        )
    weak = await shadow_weak.persist(
        session, cursor, members, {r.observation_id for r in usable} - changed
    )
    _consume_until_future(cursor, cursor_page, future)
    if segments:
        latest = max(ensure_utc(row.observed_at) for segment in segments for row in segment)
        if cursor.event_watermark is not None:
            latest = max(latest, ensure_utc(cursor.event_watermark))
        cursor.event_watermark = latest
        cursor.late_watermark = latest - timedelta(seconds=lookback)
    cursor.updated_at = now
    cursor.last_success = {
        "at": now.isoformat(),
        "package_id": package.package_id,
        "package_version": package.package_version,
        "window_start": min(r.observed_at for r in context_rows or ready).isoformat(),
        "window_end": max(r.observed_at for r in context_rows or ready).isoformat(),
        "watermark": max(r.ingested_at for r in ready).isoformat(),
    }
    if gap is not None:
        gap.resolved_at, gap.retry_at = now, None
        gap.detail = {**gap.detail, "attempts": 1, "inputs": []}
    return {"candidates": candidates, "errors": 0, "weak_contexts": weak}


async def _cursor(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    sequence_hash: str,
) -> orm.SequenceShadowCursor:
    existing = await session.scalar(
        select(orm.SequenceShadowCursor).where(
            and_(
                orm.SequenceShadowCursor.source_tenant_id == package.source_tenant_id,
                orm.SequenceShadowCursor.detection_scope_id == rule.detection_scope_id,
                orm.SequenceShadowCursor.rule_id == rule.rule_id,
                orm.SequenceShadowCursor.rule_version == rule.rule_version,
                orm.SequenceShadowCursor.sequence_hash == sequence_hash,
            )
        )
    )
    if existing is not None:
        return existing
    material = "|".join(
        [
            package.source_tenant_id,
            rule.detection_scope_id,
            rule.rule_id,
            str(rule.rule_version),
            sequence_hash,
        ]
    )
    created = orm.SequenceShadowCursor(
        cursor_id="scur-" + hashlib.sha256(material.encode()).hexdigest()[:16],
        source_tenant_id=package.source_tenant_id,
        detection_scope_id=rule.detection_scope_id,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        sequence_hash=sequence_hash,
    )
    session.add(created)
    await session.flush()
    return created


def _actions(rule: DetectionRuleDefinition) -> ColumnElement[bool]:
    actions = {
        action
        for step in rule.match_criteria.get("sequence_steps", [])
        for action in str(step.get("action", "")).split("|")
    }
    if "egress_review" in actions:
        # 旧版上传可能在解释阶段降为待核。
        actions.add("egress")
    row = orm.BehaviorObservation
    # 已确认的一字节记录只能补足累计窗口，准入仍由同一选证器判断。
    tail = (
        (
            (row.action == "egress_review")
            & (row.normalized_attributes["upload_bytes"].astext == "1")
            & (row.normalized_attributes["result"].astext == "success")
        )
        if "egress" in actions
        else false()
    )
    # 旧签发投影把越界例外写成了空动作，重解释时必须一并召回。
    return or_(
        row.action.in_(sorted(a for a in actions if a)),
        tail,
        (row.source_object_type == "trusted-audit-v1")
        & row.action.is_(None)
        & row.normalized_attributes["behavior_policy"].astext.is_distinct_from("2")
        & row.normalized_attributes["audit_exception"].astext.is_not(None),
    )


async def _new_observations(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    cursor: orm.SequenceShadowCursor,
    pending: tuple[str, ...],
    stats: ShadowStats | None,
) -> tuple[list[Any], list[Any]]:
    filters = [
        orm.BehaviorObservation.source_tenant_id == package.source_tenant_id,
        sequence_scope(orm.BehaviorObservation, rule.detection_scope_id),
        _active_observation(orm.BehaviorObservation),
        or_(_actions(rule), orm.BehaviorObservation.supersedes_observation_id.is_not(None)),
    ]
    obs = orm.BehaviorObservation
    base = select(
        obs.observation_id, obs.observed_at, obs.ingested_at, obs.supersedes_observation_id
    ).where(*filters)
    forward = base.order_by(obs.ingested_at, obs.observation_id)
    if cursor.consumed_ingested_at is not None:
        forward = forward.where(
            tuple_(obs.ingested_at, obs.observation_id)
            > tuple_(
                literal(ensure_utc(cursor.consumed_ingested_at)),
                literal(cursor.consumed_observation_id or ""),
            )
        )
    page = list(
        await session.execute(forward.limit(SHADOW_PAGE + 1) if stats is not None else forward)
    )
    if stats is not None:
        if len(page) > SHADOW_PAGE:
            oldest = page.pop().ingested_at.isoformat()
            stats["first_unread"] = min(oldest, stats.get("first_unread", oldest))
            stats["limited_rules"] = stats.get("limited_rules", 0) + 1
        stats["scanned"] = stats.get("scanned", 0) + len(page)
    # 补算晚提交和跨页到达的本批事实。它们不推进连续游标，也不占用前进配额。
    other = set(pending).difference(item.observation_id for item in page)
    extra = list(await session.execute(base.where(obs.observation_id.in_(other)))) if other else []
    return page, extra


async def _context_observations(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    changed: list[Any],
    now: datetime,
    gap: int,
) -> list[Any]:
    row = orm.BehaviorObservation
    clock = row.observed_at
    query = select(row.observation_id, clock).where(
        row.source_tenant_id == package.source_tenant_id,
        sequence_scope(row, rule.detection_scope_id),
        _actions(rule),
        clock <= now,
        _active_observation(row),
    )
    # 业务会话重算完整分区，包含被更正前的主体。避免窄窗切掉相邻的可替代链。
    # 用相同的会话索引表达式及数组参数，历史回填不展开成数万个绑定变量。
    account = row.normalized_attributes["account_id"].astext
    sid = func.coalesce(row.normalized_attributes["session_id"].astext, literal_column("''"))
    touched = select(account, sid).where(
        row.source_tenant_id == package.source_tenant_id,
        row.observation_id
        == any_(bindparam("changed", [r.observation_id for r in changed], type_=ARRAY(String))),
    )
    if rule.detection_scope_id.startswith("signed-audit/"):
        return list(
            await session.execute(
                query.where(tuple_(account, sid).in_(touched)).order_by(clock, row.observation_id)
            )
        )
    # 普通规则包可无账号字段。只延伸受影响的会话，不在循环中重复扫描已经处理的正文。
    sessions = touched.with_only_columns(sid)
    query = query.where(sid.in_(sessions))
    span = timedelta(seconds=gap)
    lo = min(r.observed_at for r in changed) - span
    hi = max(r.observed_at for r in changed) + span
    rows = list(await session.execute(query.where(clock.between(lo, hi))))
    edge = rows
    while edge:
        new_lo = min(edge, key=lambda r: r.observed_at).observed_at - span
        new_hi = max(edge, key=lambda r: r.observed_at).observed_at + span
        if new_lo >= lo and new_hi <= hi:
            break
        extra = list(
            await session.execute(
                query.where(
                    or_(and_(clock >= new_lo, clock < lo), and_(clock > hi, clock <= new_hi))
                )
            )
        )
        if not extra:
            break
        rows.extend(extra)
        edge = extra
        lo, hi = min(lo, new_lo), max(hi, new_hi)
    return sorted(rows, key=lambda r: (r.observed_at, r.observation_id))


def _split_under_limit(rows: list[Any], max_scan: int) -> tuple[list[list[Any]], list[Any]]:
    # 查询按事件时间和 ID 排序。同一时刻达到上限时仍按不完整窗口报告。
    if not rows:
        return [], []
    if len(rows) >= max_scan and rows[0].observed_at == rows[-1].observed_at:
        return [], rows
    return [rows[start : start + max_scan] for start in range(0, len(rows), max_scan)], []


def _consume_until_future(
    cursor: orm.SequenceShadowCursor,
    rows: list[orm.BehaviorObservation],
    future_ids: set[str],
) -> None:
    consumed: list[orm.BehaviorObservation] = []
    for row in sorted(rows, key=lambda item: (ensure_utc(item.ingested_at), item.observation_id)):
        if row.observation_id in future_ids:
            break
        consumed.append(row)
    _advance_consumed(cursor, consumed)


async def _existing(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    context_rows: list[Any],
) -> dict[str, Any]:
    """用已有 GIN 索引按当前窗口找待对账候选，不载入该规则的全部历史。"""
    candidate = orm.CandidateDetection
    existing: dict[str, Any] = {}
    for offset in range(0, len(context_rows), 2048):
        ids = [row.observation_id for row in context_rows[offset : offset + 2048]]
        keys = bindparam("context_ids", ids, type_=ARRAY(String))
        rows = await session.execute(
            select(
                candidate.candidate_detection_id,
                candidate.content_hash,
                candidate.idempotency_key,
                candidate.package_id,
                candidate.package_version,
                candidate.severity,
                candidate.window_kind,
            ).where(
                candidate.source_tenant_id == package.source_tenant_id,
                candidate.detection_scope_id == rule.detection_scope_id,
                candidate.package_id != "cross-domain-shadow",
                candidate.provenance["sequence_hash"].astext
                == rule.match_criteria["sequence_hash"],
                candidate.rule_id == rule.rule_id,
                candidate.rule_version == rule.rule_version,
                or_(
                    literal_column("(provenance->'ordered_observation_ids')").op("?|")(keys),
                    literal_column("(provenance->'observation_ids')").op("?|")(keys),
                ),
            )
        )
        existing.update((row.idempotency_key, row) for row in rows)
    return existing


def _advance_consumed(
    cursor: orm.SequenceShadowCursor, rows: list[orm.BehaviorObservation]
) -> None:
    if not rows:
        return
    latest = max(rows, key=lambda row: (ensure_utc(row.ingested_at), row.observation_id))
    if cursor.consumed_ingested_at and (
        ensure_utc(cursor.consumed_ingested_at),
        cursor.consumed_observation_id or "",
    ) >= (ensure_utc(latest.ingested_at), latest.observation_id):
        return
    cursor.consumed_ingested_at = ensure_utc(latest.ingested_at)
    cursor.consumed_observation_id = latest.observation_id
