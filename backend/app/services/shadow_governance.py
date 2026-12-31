"""独立核账影子任务、覆盖缺口和弱线索，空轮询不推进成功水位。"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as m
from app.services.cross_context import active
from app.services.shadow_weak import RETENTION_DAYS, SAMPLE_LIMIT, WINDOW_LIMIT


async def snapshot(db: AsyncSession, tenant: str, *, now: datetime | None = None) -> dict[str, Any]:
    moment = now or datetime.now(UTC)
    err, pkg, cur = m.DetectionRuleRuntimeError, m.DetectionRulePackage, m.SequenceShadowCursor
    scope = (err.source_tenant_id == tenant, err.shadow_cursor_id.is_not(None))
    opened = err.resolved_at.is_(None)
    retry = and_(
        opened,
        err.retry_at.is_not(None),
        pkg.runtime_state == "shadow_active",
        err.detail["package_version"].as_integer() == pkg.package_version,
        err.detail["package_hash"].astext == pkg.content_hash,
    )
    matching = and_(pkg.source_tenant_id == tenant, pkg.package_id == err.package_id)
    pending, resolved, retryable, limited = (
        await db.execute(
            select(
                func.count().filter(opened),
                func.count().filter(~opened),
                func.count().filter(retry),
                func.count(func.distinct(err.shadow_cursor_id)).filter(
                    opened & (err.error_category == "observation_scan_limit")
                ),
            )
            .select_from(err)
            .outerjoin(pkg, matching)
            .where(*scope)
        )
    ).one()
    gaps = []
    for error, automatic in await db.execute(
        select(err, retry)
        .outerjoin(pkg, matching)
        .where(*scope, opened)
        .order_by(err.created_at, err.error_id)
        .limit(16)
    ):
        gaps.append(
            {
                "package_id": error.package_id,
                "rule_id": error.rule_id,
                "category": error.error_category,
                "created_at": error.created_at,
                "retry_at": error.retry_at if automatic else None,
                "status": "retry_pending" if automatic else "manual_review",
                **{
                    name: error.detail.get(name)
                    for name in (
                        "package_version",
                        "rule_version",
                        "scope",
                        "window_start",
                        "window_end",
                        "watermark",
                        "attempts",
                        "reason",
                    )
                },
            }
        )
    count, oldest = (
        await db.execute(
            select(func.count(), func.min(m.ShadowRetry.queued_at)).where(
                m.ShadowRetry.source_tenant_id == tenant
            )
        )
    ).one()
    rule_keys = set()
    active_packages = set()
    for package_id, version, rules in await db.execute(
        select(pkg.package_id, pkg.package_version, pkg.rules).where(
            pkg.source_tenant_id == tenant, pkg.runtime_state == "shadow_active"
        )
    ):
        active_packages.add((package_id, version))
        for rule in rules:
            if rule.get("operator") == "event_sequence":
                rule_keys.add(
                    (
                        rule["detection_scope_id"],
                        rule["rule_id"],
                        rule["rule_version"],
                        rule["match_criteria"]["sequence_hash"],
                    )
                )
    successes = []
    for row in await db.scalars(select(cur).where(cur.source_tenant_id == tenant)):
        key = (row.detection_scope_id, row.rule_id, row.rule_version, row.sequence_hash)
        if (
            key in rule_keys
            and row.last_success
            and (row.last_success.get("package_id"), row.last_success.get("package_version"))
            in active_packages
        ):
            successes.append(
                {**row.last_success, "scope": key[0], "rule_id": key[1], "rule_version": key[2]}
            )
    latest = max(successes, key=lambda item: item["at"], default={})
    notes, member = m.SequenceWeakContext, m.SequenceWeakMember
    weak, refs, samples = (
        await db.execute(
            select(
                func.count(),
                func.coalesce(func.sum(notes.reference_count), 0),
                func.coalesce(func.sum(func.jsonb_array_length(notes.observation_ids)), 0),
            ).where(notes.source_tenant_id == tenant)
        )
    ).one()
    stored, unique = (
        await db.execute(
            select(func.count(), func.count(func.distinct(member.observation_id)))
            .join(cur, cur.cursor_id == member.cursor_id)
            .where(cur.source_tenant_id == tenant)
        )
    ).one()
    recent = [
        {
            "note_id": row.note_id,
            "rule_id": row.rule_id,
            "rule_version": row.rule_version,
            "scope": row.detection_scope_id,
            "count": row.reference_count,
            "last_seen": row.last_seen,
        }
        for row in await db.scalars(
            select(notes)
            .where(notes.source_tenant_id == tenant)
            .order_by(notes.last_seen.desc(), notes.note_id)
            .limit(8)
        )
    ]
    progress = await db.get(m.CorrelationProgress, tenant)
    stats = (progress.stats or {}) if progress else {}
    manual = pending - retryable
    status = (
        "failed"
        if manual or stats.get("shadow_failed")
        else "degraded"
        if pending or count or stats.get("shadow", {}).get("limited_rules")
        else "unconfigured"
        if not rule_keys
        else "unknown"
        if len(successes) < len(rule_keys)
        else "caught_up"
    )
    return {
        "status": status,
        "coverage_complete": status == "caught_up",
        "last_run_at": stats.get("shadow_run_at"),
        "last_run_empty": stats.get("shadow_input_count") == 0,
        "last_success_at": latest.get("at"),
        "last_success_window": latest or None,
        "unresolved_error_count": pending,
        "resolved_error_count": resolved,
        "retryable_error_count": retryable,
        "manual_review_error_count": manual,
        "limited_rule_count": limited,
        "gaps": gaps,
        "gaps_truncated": pending > len(gaps),
        "retry_count": count,
        "retry_oldest_age_ms": max(0, int((moment - oldest).total_seconds() * 1000))
        if oldest
        else None,
        "active_rule_count": len(rule_keys),
        "successful_rule_count": len(successes),
        "recent_weak": recent,
        "weak_context_count": weak,
        "weak_context_limit_per_rule": WINDOW_LIMIT,
        "weak_context_reference_limit": SAMPLE_LIMIT,
        "weak_retention_days": RETENTION_DAYS,
        "weak_reference_count": int(refs),
        "weak_sample_count": samples,
        "stored_members": stored,
        "unique_member_observations": unique,
        "reference_amplification": round((stored + samples) / unique, 3) if unique else None,
    }


async def weak_page(
    db: AsyncSession, tenant: str, note_id: str, after: str | None, limit: int
) -> dict[str, Any] | None:
    """页游标绑定可见窗口的一条真实引用，不授予跨租户查询。"""
    member, obs, note = m.SequenceWeakMember, m.BehaviorObservation, m.SequenceWeakContext
    base = (
        select(member.observation_id, member.observed_at)
        .join(note, note.note_id == member.note_id)
        .join(obs, obs.observation_id == member.observation_id)
        .where(
            note.source_tenant_id == tenant,
            obs.source_tenant_id == tenant,
            note.note_id == note_id,
            active(obs),
        )
    )
    if after:
        previous = (await db.execute(base.where(member.observation_id == after))).first()
        if not previous:
            return None
        base = base.where(
            tuple_(member.observed_at, member.observation_id)
            > tuple_(previous.observed_at, previous.observation_id)
        )
    rows = (
        await db.execute(base.order_by(member.observed_at, member.observation_id).limit(limit + 1))
    ).all()
    if not rows and not after:
        return None
    return {
        "observation_ids": [r.observation_id for r in rows[:limit]],
        "next": rows[limit - 1].observation_id if len(rows) > limit else None,
    }
