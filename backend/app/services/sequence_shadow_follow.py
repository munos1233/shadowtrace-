"""Incremental shadow sequence detection. Never runs inside a source commit."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, and_, any_, bindparam, literal, literal_column, or_, select, tuple_
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.errors import ValidationError
from app.db import models as orm
from app.detection.operators.base import OperatorExecutionContext
from app.detection.operators.event_sequence import EventSequenceOperator
from app.models.detection_rule import (
    CandidateDetectionProvenance,
    DetectionRuleDefinition,
    DetectionRulePackage,
    DetectionRuleRuntimeError,
    DetectionRuleRuntimeState,
    RuleOperatorKind,
)
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.cross_context import active as _active_observation
from app.services.cross_context import sequence_scope
from app.services.detection_rule_resolver import (
    build_candidate_detection,
    build_runtime_error_id,
    ensure_utc,
)
from app.services.detection_rule_runtime import DetectionRuleRuntimeService
from app.services.detection_rule_service import row_to_detection_rule_package
from app.services.incident_publication import current_candidate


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
    for row in rows:
        package = row_to_detection_rule_package(row)
        if package.runtime_state is not DetectionRuleRuntimeState.SHADOW_ACTIVE:
            continue
        for rule in package.rules:
            if rule.operator is not RuleOperatorKind.EVENT_SEQUENCE:
                continue
            counted = await _catch_rule(session, runtime, package, rule, moment)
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
) -> dict[str, int]:
    release_hash = str((rule.match_criteria or {}).get("sequence_hash") or "")
    max_gap = int((rule.match_criteria or {}).get("max_step_gap_seconds") or 86_400)
    cursor = await _cursor(session, package, rule, release_hash)
    new_rows = await _new_observations(session, package, rule, cursor)
    if not new_rows:
        return {"candidates": 0, "errors": 0, "weak_contexts": 0}
    # 接收游标保证幂等。其他主体的较新时间水位不能否决已落库的迟到业务证据。
    ready = [row for row in new_rows if ensure_utc(row.observed_at) <= ensure_utc(now)]
    future = [row for row in new_rows if ensure_utc(row.observed_at) > ensure_utc(now)]
    if not ready:
        return {"candidates": 0, "errors": 0, "weak_contexts": 0}
    # 更正可能移动事件时间。以失效前的原窗口重找已入库的替代步骤，不能要求
    # 新匹配本身包含更正记录。重新释放的有效步骤仍按当前候选占用去重。
    replaced = [r.supersedes_observation_id for r in ready if r.supersedes_observation_id]
    usable = list(ready)
    if replaced:
        old = orm.BehaviorObservation
        # 连续更正可能把中间版本也替代。沿同一租户的替代边取回原时间，
        # 只读取轻量引用，UNION 同时阻止损坏的循环边无止境展开。
        fields = (old.observation_id, old.observed_at, old.supersedes_observation_id)
        lineage = (
            select(*fields)
            .where(
                old.observation_id
                == any_(bindparam("replaced_ids", replaced, type_=ARRAY(String))),
                old.source_tenant_id == package.source_tenant_id,
            )
            .cte("lineage", recursive=True)
        )
        lineage = lineage.union(
            select(*fields)
            .join(lineage, old.observation_id == lineage.c.supersedes_observation_id)
            .where(old.source_tenant_id == package.source_tenant_id)
        )
        usable.extend(
            await session.execute(select(lineage.c.observation_id, lineage.c.observed_at))
        )
    earliest = min(ensure_utc(row.observed_at) for row in usable)
    step_count = len((rule.match_criteria or {}).get("sequence_steps") or [])
    lookback = max_gap * max(1, step_count - 1)
    lookback_start = earliest - timedelta(seconds=lookback)
    last = max(ensure_utc(row.observed_at) for row in usable)
    lookahead_end = min(ensure_utc(now), last + timedelta(seconds=lookback))
    context_rows = await _context_observations(
        session, package, rule, lookback_start, lookahead_end
    )
    cited_ids = await _cited_observation_ids(session, package, rule, context_rows)
    context_rows = [row for row in context_rows if row.observation_id not in cited_ids]
    segments, blocked = _split_under_limit(context_rows, rule.max_observation_scan)
    errors = 0
    if blocked:
        await runtime.persist_runtime_error_in_session(
            session,
            DetectionRuleRuntimeError(
                error_id=build_runtime_error_id(
                    source_tenant_id=package.source_tenant_id,
                    package_id=package.package_id,
                    rule_id=rule.rule_id,
                    error_category="observation_scan_limit",
                    cutoff_at=now,
                ),
                source_tenant_id=package.source_tenant_id,
                package_id=package.package_id,
                rule_id=rule.rule_id,
                error_category="observation_scan_limit",
                error_message="sequence segment exceeded max_observation_scan",
                detail={
                    "max_observation_scan": rule.max_observation_scan,
                    "blocked": len(blocked),
                    "reason": "incomplete_window",
                },
                created_at=now,
            ),
        )
        errors = 1
        if not segments:
            _consume_until_future(cursor, new_rows, {row.observation_id for row in future})
            return {"candidates": 0, "errors": errors, "weak_contexts": 0}

    operator = EventSequenceOperator()
    candidates = 0
    weak = 0
    cited: set[str] = set()
    new_ids = {row.observation_id for row in usable}
    if replaced:
        new_ids.update(row.observation_id for row in context_rows)
    for page_number, segment in enumerate(segments):
        # 分页边界只保留 ID 和时间。每页最多加载规则允许的正文，共享轻量步骤索引。
        row = orm.BehaviorObservation
        ids = bindparam("step_ids", [step.observation_id for step in segment], type_=ARRAY(String))
        page = await session.scalars(
            select(row)
            .where(row.observation_id == any_(ids), _active_observation(row))
            .order_by(row.observed_at, row.observation_id)
        )
        observations = [row_to_behavior_observation(item) for item in page]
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
        except ValidationError as exc:
            await runtime.persist_runtime_error_in_session(
                session,
                DetectionRuleRuntimeError(
                    error_id=build_runtime_error_id(
                        source_tenant_id=package.source_tenant_id,
                        package_id=package.package_id,
                        rule_id=rule.rule_id,
                        error_category="observation_scan_limit",
                        cutoff_at=now,
                    ),
                    source_tenant_id=package.source_tenant_id,
                    package_id=package.package_id,
                    rule_id=rule.rule_id,
                    error_category="observation_scan_limit",
                    error_message=str(exc),
                    detail=getattr(exc, "details", {}) or {},
                    created_at=now,
                ),
            )
            errors += 1
            continue
        weak += await _persist_weak(session, package, rule, release_hash, operator.weak_contexts)
        for match in matches:
            if not new_ids.intersection(match.observation_ids):
                continue
            fresh = set(match.observation_ids)
            if fresh & cited or fresh & cited_ids:
                continue
            cited.update(fresh)
            provenance = CandidateDetectionProvenance.model_validate(
                {
                    "observation_ids": match.observation_ids,
                    "window_start": match.window_start,
                    "window_end": match.window_end,
                    **match.sequence_provenance,
                }
            )
            candidate = build_candidate_detection(
                source_tenant_id=package.source_tenant_id,
                detection_scope_id=rule.detection_scope_id,
                package=package,
                rule=rule,
                cutoff_at=now,
                group_key=match.group_key,
                matched_value=match.matched_value,
                provenance=provenance,
            )
            await runtime.persist_candidate_in_session(session, candidate)
            candidates += 1
    _consume_until_future(cursor, new_rows, {row.observation_id for row in future})
    if segments:
        latest = max(ensure_utc(row.observed_at) for segment in segments for row in segment)
        if cursor.event_watermark is not None:
            latest = max(latest, ensure_utc(cursor.event_watermark))
        cursor.event_watermark = latest
        cursor.late_watermark = latest - timedelta(seconds=lookback)
    cursor.updated_at = now
    return {"candidates": candidates, "errors": errors, "weak_contexts": weak}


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


def _actions(rule):
    actions = {step.get("action") for step in rule.match_criteria.get("sequence_steps", [])}
    if "egress_review" in actions:
        # 旧版上传可能在解释阶段降为待核。
        actions.add("egress")
    return orm.BehaviorObservation.action.in_(sorted(a for a in actions if a))


async def _new_observations(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    cursor: orm.SequenceShadowCursor,
) -> list[Any]:
    filters = [
        orm.BehaviorObservation.source_tenant_id == package.source_tenant_id,
        sequence_scope(orm.BehaviorObservation, rule.detection_scope_id),
        _active_observation(orm.BehaviorObservation),
        or_(_actions(rule), orm.BehaviorObservation.supersedes_observation_id.is_not(None)),
    ]
    if cursor.consumed_ingested_at is not None:
        consumed_at = ensure_utc(cursor.consumed_ingested_at)
        consumed_id = cursor.consumed_observation_id or ""
        filters.append(
            tuple_(orm.BehaviorObservation.ingested_at, orm.BehaviorObservation.observation_id)
            > tuple_(literal(consumed_at), literal(consumed_id))
        )
    return list(
        await session.execute(
            select(
                orm.BehaviorObservation.observation_id,
                orm.BehaviorObservation.observed_at,
                orm.BehaviorObservation.ingested_at,
                orm.BehaviorObservation.supersedes_observation_id,
            )
            .where(and_(*filters))
            .order_by(
                orm.BehaviorObservation.ingested_at.asc(),
                orm.BehaviorObservation.observation_id.asc(),
            )
        )
    )


async def _context_observations(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    start: datetime,
    end: datetime,
) -> list[Any]:
    return list(
        await session.execute(
            select(orm.BehaviorObservation.observation_id, orm.BehaviorObservation.observed_at)
            .where(
                and_(
                    orm.BehaviorObservation.source_tenant_id == package.source_tenant_id,
                    sequence_scope(orm.BehaviorObservation, rule.detection_scope_id),
                    _actions(rule),
                    orm.BehaviorObservation.observed_at >= ensure_utc(start),
                    orm.BehaviorObservation.observed_at <= ensure_utc(end),
                    _active_observation(orm.BehaviorObservation),
                )
            )
            .order_by(
                orm.BehaviorObservation.observed_at.asc(),
                orm.BehaviorObservation.observation_id.asc(),
            )
        )
    )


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


async def _cited_observation_ids(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    context_rows: list[Any],
) -> set[str]:
    """用已有 GIN 索引按当前窗口找已用步骤，不载入该规则的全部历史。"""
    candidate = orm.CandidateDetection
    cited: set[str] = set()
    for offset in range(0, len(context_rows), 2048):
        ids = [row.observation_id for row in context_rows[offset : offset + 2048]]
        keys = bindparam("context_ids", ids, type_=ARRAY(String))
        rows = await session.scalars(
            select(candidate.provenance).where(
                candidate.source_tenant_id == package.source_tenant_id,
                candidate.detection_scope_id == rule.detection_scope_id,
                candidate.package_id != "cross-domain-shadow",
                candidate.provenance["sequence_hash"].astext
                == rule.match_criteria["sequence_hash"],
                candidate.rule_id == rule.rule_id,
                candidate.rule_version == rule.rule_version,
                current_candidate(),
                or_(
                    literal_column("(provenance->'ordered_observation_ids')").op("?|")(keys),
                    literal_column("(provenance->'observation_ids')").op("?|")(keys),
                ),
            )
        )
        for provenance in rows:
            if isinstance(provenance, dict):
                cited.update(provenance.get("ordered_observation_ids") or [])
                cited.update(provenance.get("observation_ids") or [])
    return cited


def _advance_consumed(
    cursor: orm.SequenceShadowCursor, rows: list[orm.BehaviorObservation]
) -> None:
    if not rows:
        return
    latest = max(rows, key=lambda row: (ensure_utc(row.ingested_at), row.observation_id))
    cursor.consumed_ingested_at = ensure_utc(latest.ingested_at)
    cursor.consumed_observation_id = latest.observation_id


async def _persist_weak(
    session: AsyncSession,
    package: DetectionRulePackage,
    rule: DetectionRuleDefinition,
    sequence_hash: str,
    notes: list[dict[str, Any]],
) -> int:
    stored = 0
    for note in notes:
        ids = sorted(str(item) for item in note.get("observation_ids") or [])
        key = "|".join(
            [
                package.source_tenant_id,
                rule.detection_scope_id,
                rule.rule_id,
                str(rule.rule_version),
                sequence_hash,
                str(note.get("reason") or ""),
                ",".join(ids),
            ]
        )
        existing = await session.scalar(
            select(orm.SequenceWeakContext.note_id).where(
                orm.SequenceWeakContext.idempotency_key == key
            )
        )
        if existing is not None:
            continue
        session.add(
            orm.SequenceWeakContext(
                note_id="sweak-" + hashlib.sha256(key.encode()).hexdigest()[:16],
                source_tenant_id=package.source_tenant_id,
                detection_scope_id=rule.detection_scope_id,
                rule_id=rule.rule_id,
                rule_version=rule.rule_version,
                sequence_hash=sequence_hash,
                reason=str(note.get("reason") or "weak_context"),
                subject_strength=str(note.get("subject_strength") or "host_only"),
                observation_ids=ids,
                idempotency_key=key,
            )
        )
        stored += 1
    if stored:
        await session.flush()
    return stored
