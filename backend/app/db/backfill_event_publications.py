"""按租户分页核对并重建历史事件事实。不生成调查、审批和派送任务。"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm.attributes import set_committed_value

from app.db import models as orm
from app.models.investigation_intent import INTENT_KIND_AUTO_INVESTIGATE, TERMINAL_INTENT_STATUSES
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import create_degraded_flag_service
from app.services.event_evidence import primary_reference
from app.services.event_service import EventService


async def _inspect(
    session: AsyncSession,
    row: orm.SecurityEvent,
    service: EventService,
    policy: AutoInvestigatePolicyService,
) -> dict[str, Any]:
    link = orm.SourceEventLink
    masters = (
        await session.execute(
            select(link.source_record_id, link.role)
            .where(
                link.event_id == row.event_id,
                link.role.in_(("primary", "provisional", "conflicting_primary")),
            )
            .order_by(link.source_record_id)
        )
    ).all()
    ids = [source for source, role in masters if role in ("primary", "conflicting_primary")]
    result: dict[str, Any] = {
        "event_id": row.event_id,
        "version": row.investigation_version,
        "row_version": row.row_version,
        "primary": row.current_primary_source_record_id,
        "primary_candidates": ids,
        "severity": row.severity,
        "decision": "unchanged",
        "skipped_still_eligible": False,
    }
    if row.primary_conflict or len(ids) > 1:
        return result | {"decision": "primary_conflict"}
    if ids != [row.current_primary_source_record_id] and (
        ids or (row.current_primary_source_record_id, "provisional") not in masters
    ):
        return result | {"decision": "unresolved_primary"}
    if primary_reference(row) is None:
        return result | {"decision": "unresolved_reference"}
    # 预览在脱离 Session 的对象上计算，不能修改旧行、写入日志或推进版本。
    preview = orm.SecurityEvent()
    for attr in orm.SecurityEvent.__mapper__.column_attrs:
        set_committed_value(preview, attr.key, getattr(row, attr.key))
    changed = await service.republish_in_session(session, preview, preview=True)
    if not preview.evidence_digest:
        return result | {"decision": "missing_source"}
    changed = changed or row.published_source_version != preview.published_source_version
    intent = orm.InvestigationIntent
    previous = await session.scalar(
        select(intent.status)
        .where(intent.event_id == row.event_id, intent.intent_kind == INTENT_KIND_AUTO_INVESTIGATE)
        .order_by(intent.created_at.desc(), intent.intent_id.desc())
        .limit(1)
    )
    has_active = bool(
        await session.scalar(
            select(intent.intent_id)
            .where(
                intent.event_id == row.event_id,
                intent.status.not_in(tuple(status.value for status in TERMINAL_INTENT_STATUSES)),
            )
            .limit(1)
        )
    )
    decision = await policy.evaluate_current(
        session,
        preview,
        allow_expired_provisional=(not ids and await policy.expired_provisional(session, preview)),
    )
    result.update(
        decision="reproject" if changed else "unchanged",
        effective_severity=preview.severity,
        effective_type=preview.event_type,
        source_version=preview.published_source_version,
        evidence_digest=preview.evidence_digest,
        current_admission=decision.reason,
        skipped_still_eligible=previous == "skipped" and decision.eligible and not has_active,
    )
    return result


async def publication_page(
    factory: async_sessionmaker[AsyncSession],
    store: EventContextStore,
    policy: AutoInvestigatePolicyService,
    *,
    tenant: str,
    after: str = "",
    limit: int = 100,
    expected: str | None = None,
) -> dict[str, Any]:
    if not tenant.strip() or not 1 <= limit <= 500:
        raise ValueError("必须指定租户，单页 1 至 500 条")
    service = EventService(
        factory, store, degraded_flags=create_degraded_flag_service(store, factory)
    )
    event = orm.SecurityEvent
    refreshed: list[str] = []
    async with factory() as db, db.begin():
        if expected is None:
            await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        query = (
            select(event)
            .where(
                event.creation_source_ref["source_tenant_id"].astext == tenant,
                event.current_primary_source_record_id.is_not(None) | event.primary_conflict,
                event.event_id > after,
            )
            .order_by(event.event_id)
            .limit(limit + 1)
        )
        rows = (await db.scalars(query.with_for_update() if expected is not None else query)).all()
        items = [await _inspect(db, row, service, policy) for row in rows[:limit]]
        report: dict[str, Any] = {
            "tenant": tenant,
            "after": after,
            "limit": limit,
            "items": items,
            "next_after": items[-1]["event_id"] if len(rows) > limit else None,
        }
        stamp = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
        report["plan_sha256"] = stamp
        if expected is not None:
            if expected != stamp:
                raise ValueError("计划已变化，未执行回填，请重新预览本页")
            for row, item in zip(rows[:limit], items, strict=True):
                if item["decision"] != "reproject":
                    continue
                changed = await service.republish_in_session(db, row)
                if (
                    row.evidence_digest != item["evidence_digest"]
                    or row.published_source_version != item["source_version"]
                ):
                    raise ValueError("回填期间来源发生变化，请重新预览")
                if changed:
                    refreshed.append(row.event_id)
    report["applied"] = expected is not None
    report["cache_pending"] = []
    for event_id in refreshed:
        if not await store.sync_source_publication(event_id):
            report["cache_pending"].append(event_id)
    return report


async def _run(args: argparse.Namespace) -> None:
    from app.core.redis_client import RedisClient
    from app.db.session import get_session_factory, reset_session_provider_async

    redis = RedisClient()
    try:
        factory = get_session_factory()
        report = await publication_page(
            factory,
            EventContextStore(redis, factory),
            AutoInvestigatePolicyService(),
            tenant=args.tenant,
            after=args.after,
            limit=args.limit,
            expected=args.apply,
        )
        print(json.dumps(report, ensure_ascii=False))
    finally:
        await redis.aclose()
        await reset_session_provider_async()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--after", default="")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--apply", metavar="PLAN_SHA256")
    args = parser.parse_args()
    if not os.environ.get("DATABASE_URL") or (
        args.apply is not None and not os.environ.get("REDIS_URL")
    ):
        parser.error("预检必须显式设置 DATABASE_URL，应用时另需同站点 REDIS_URL")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
