"""按租户和完整会话试算跨域案件。确认本页摘要后才发布，绝不派发处置或模型任务。"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from collections import Counter
from typing import Any

import orjson
from sqlalchemy import String, func, literal_column, select, text, tuple_, union
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.db import models as orm
from app.detection.sequences.releases import ALL_SEQUENCES, execution_policy
from app.ingestion.audit_sources import AUDIT_PRODUCTS
from app.services import cross_domain_case as cross
from app.services import incident_publication as publication
from app.services.audit_interpretation import interpret
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.correlation_worker import _publish_sessions

Case = orm.CrossDomainIncident
Observation = orm.BehaviorObservation
Pair = tuple[str, str]
_ACCOUNT = literal_column("normalized_attributes->>'account_id'", type_=String())
_SESSION = literal_column("coalesce(normalized_attributes->>'session_id','')", type_=String())
_SUMMARY = ("risk_score", "risk_level", "risk_reasons", "sequence_ids")


def _digest(value: Any) -> str:
    return hashlib.sha256(orjson.dumps(value, option=orjson.OPT_SORT_KEYS)).hexdigest()


async def _page(db: AsyncSession, tenant: str, after: Pair, size: int) -> list[Pair]:
    # 两个有序索引分别向前读取。旧版漏报的会话没有案件，仅看案件表会永远漏掉。
    # 保留已被更正的旧会话键，不能因撤回或删除导致后续页跳过相邻会话。
    observed = (
        select(_ACCOUNT, _SESSION)
        .select_from(Observation)
        .where(
            Observation.source_tenant_id == tenant,
            Observation.source_product.in_(AUDIT_PRODUCTS),
            _ACCOUNT != "",
            _SESSION != "",
            tuple_(_ACCOUNT, _SESSION) > after,
        )
        .distinct()
        .order_by(_ACCOUNT, _SESSION)
        .limit(size)
    )
    existing = (
        select(Case.account_id, Case.session_id)
        .where(Case.source_tenant_id == tenant, tuple_(Case.account_id, Case.session_id) > after)
        .distinct()
        .order_by(Case.account_id, Case.session_id)
        .limit(size)
    )
    # 归并和游标比较必须使用同一数据库排序规则。
    pairs = union(existing, observed).order_by(text("1, 2")).limit(size)
    return [(a, s) for a, s in await db.execute(pairs)]


def _scope(tenant: str, pair: Pair) -> Any:
    return (
        select(Case)
        .where(
            Case.source_tenant_id == tenant, Case.account_id == pair[0], Case.session_id == pair[1]
        )
        .order_by(Case.incident_id)
    )


async def _conflict(
    db: AsyncSession, tenant: str, pair: Pair, cases: dict[str, Case]
) -> str | None:
    entry, source, newer = orm.CorrelationEntry, orm.SourceObject, aliased(Observation)
    # 已确认接入但尚未投影、排队或退避中的更正应先由原消费者处理。
    local = select(Observation.observation_id).where(
        Observation.source_tenant_id == tenant,
        Observation.source_product.in_(AUDIT_PRODUCTS),
        _ACCOUNT == pair[0],
        _SESSION == pair[1],
    )
    if await db.scalar(
        local.join(entry, entry.observation_id == Observation.observation_id)
        .where(entry.ready_at.is_not(None))
        .limit(1)
    ):
        return "pending_correlation"
    if await db.scalar(
        local.join(
            source, source.source_record_id == Observation.provenance["source_record_id"].astext
        )
        .where(
            source.source_tenant_id == tenant,
            source.connector_id == Observation.connector_id,
            source.current_state_version > Observation.source_revision,
            ~select(1)
            .select_from(newer)
            .where(newer.supersedes_observation_id == Observation.observation_id)
            .exists(),
        )
        .limit(1)
    ):
        return "pending_projection"
    # 留存清理造成的证据缺失不是反证。存在明确的撤回版本时旧观察仍可核验。
    refs = sorted({oid for row in cases.values() for oid in row.observation_ids})
    if any(not row.observation_ids for row in cases.values()):
        return "missing_evidence"
    for start in range(0, len(refs), 1024):
        page = refs[start : start + 1024]
        found = await db.scalar(
            select(func.count())
            .select_from(Observation)
            .where(Observation.source_tenant_id == tenant, Observation.observation_id.in_(page))
        )
        if found != len(page):
            return "missing_evidence"
    return None


async def _difference(
    db: AsyncSession, tenant: str, old: Case | None, new: cross.CaseDraft | None
) -> dict[str, Any]:
    body = new.body if new else None
    if old is None:
        assert body is not None
        incident = body["incident_id"]
        record = orm.IncidentRevision
        retired = await db.scalar(
            select(func.max(record.retired_by)).where(
                record.source_tenant_id == tenant,
                record.incident_id == incident,
                record.family == "cross",
            )
        )
        return {
            "incident_id": incident,
            "decision": "created",
            "revision": (retired or 0) + 1,
            "after": {k: body[k] for k in _SUMMARY},
            "causes": ["new_match"],
            "invalidates_review": False,
        }
    log = orm.IncidentWorkLog
    model = getattr(orm, "IncidentModelReview", None)
    latest = await db.scalar(
        select(log)
        .where(
            log.source_tenant_id == tenant,
            log.incident_id == old.incident_id,
            log.publication_version == old.publication_version,
        )
        .order_by(log.revision.desc())
        .limit(1)
    )
    reviews = (
        (
            await db.execute(
                select(model.review_id, model.state)
                .where(
                    model.source_tenant_id == tenant,
                    model.incident_id == old.incident_id,
                    model.publication_version == old.publication_version,
                    model.state != "failed",
                )
                .order_by(model.review_id)
            )
        ).all()
        if model is not None
        else []
    )
    if new is None:
        decision = "withdrawn"
    elif not new.revises(old):
        decision = "unchanged"
    elif new.body["risk_score"] > old.risk_score:
        decision = "upgraded"
    elif new.body["risk_score"] < old.risk_score:
        decision = "downgraded"
    else:
        decision = "revised"
    changed = decision != "unchanged"
    return {
        "incident_id": old.incident_id,
        "decision": decision,
        "before": {k: getattr(old, k) for k in _SUMMARY},
        "after": {k: body[k] for k in _SUMMARY} if body else None,
        "previous_revision": old.publication_version,
        "revision": old.publication_version + int(changed),
        "causes": publication.revision_causes(old, body) if changed else [],
        "work_revision": latest.revision if latest else None,
        "work_state": latest.state if latest else None,
        "invalidates_review": bool(changed and latest and latest.state in ("reviewed", "resolved")),
        "invalidates_model_reviews": len(reviews) if changed else 0,
        "basis": _digest(
            [
                old.identity_key,
                old.observation_ids,
                old.timeline,
                old.baseline_state,
                old.candidate_ids,
                old.work_owner,
                old.work_floor,
                [tuple(r) for r in reviews],
            ]
        ),
    }


async def _inspect(db: AsyncSession, tenant: str, pair: Pair, applying: bool) -> dict[str, Any]:
    query = _scope(tenant, pair)
    rows = await db.scalars(query.with_for_update(nowait=True) if applying else query)
    old = {r.incident_id: r for r in rows}
    output: dict[str, Any] = {"scope": pair, "items": []}
    conflict = await _conflict(db, tenant, pair, old)
    if conflict:
        return {**output, "conflict": conflict, "incidents": sorted(old)}
    proofs = {}
    for key, row in old.items():
        frozen = await publication.frozen_candidates(db, row)
        # 旧案自身的规则和摘要是独立的核对依据，两个空引用集不能证明归档完整。
        if (
            not frozen
            or set(frozen) != set(row.candidate_ids)
            or {proof["rule_id"] for proof in frozen.values()} != set(row.sequence_ids)
            or {proof["sequence_hash"] for proof in frozen.values()} != set(row.sequence_hashes)
        ):
            return {**output, "conflict": "missing_candidate_proof", "incidents": sorted(old)}
        proofs[key] = _digest(frozen)
    output["previous_proofs"] = proofs
    records = await db.scalars(
        cross._active_audit()
        .where(
            Observation.source_tenant_id == tenant,
            _ACCOUNT == pair[0],
            _SESSION == pair[1],
        )
        .order_by(Observation.observed_at, Observation.observation_id)
    )
    inputs = [row_to_behavior_observation(r) for r in records]
    await interpret(db, inputs)
    matches = cross._matches(inputs)
    plan = await cross._candidates(db, matches)
    drafts = {d.body["incident_id"]: d async for d in cross.case_drafts(db, matches, plan)}
    for key in sorted(old.keys() | drafts.keys()):
        if (
            key in drafts
            and key in old
            and old[key].identity_key != drafts[key].body["identity_key"]
        ):
            return {
                "scope": pair,
                "items": [],
                "conflict": "identity_mismatch",
                "incidents": sorted(old),
            }
        output["items"].append(await _difference(db, tenant, old.get(key), drafts.get(key)))
    output["inputs"] = _digest(
        [(o.observation_id, o.source_ref.source_revision, o.content_hash) for o in inputs]
    )
    output["projection"] = _digest(
        [
            [drafts[k].body for k in sorted(drafts)],
            sorted(item["content_hash"] for item in plan.values()),
        ]
    )
    return output


async def correlation_page(
    factory: async_sessionmaker[AsyncSession],
    *,
    tenant: str,
    after: Pair = ("", ""),
    limit: int = 16,
    expected: str | None = None,
) -> dict[str, Any]:
    if not tenant.strip() or not 1 <= limit <= 64 or len(after) != 2:
        raise ValueError("必须指定租户和有效游标，每页 1 至 64 个完整会话")
    applying = expected is not None
    async with factory() as db, db.begin():
        await db.execute(
            text(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
                if applying
                else "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
            )
        )
        if applying and not await db.scalar(text("SELECT pg_try_advisory_xact_lock(3599, 53)")):
            raise ValueError("关联消费正在进行，稍后重新试算")
        pairs = await _page(db, tenant, after, limit + 1)
        if applying and pairs:
            # 与显式重建保持相同锁序。先按账号取得发布时钟，再锁该页案件。
            clock = publication.Clock
            await db.execute(
                select(clock.scope_key)
                .where(
                    clock.family == "cross",
                    clock.source_tenant_id == tenant,
                    clock.scope_key.in_({account for account, _ in pairs[:limit]}),
                )
                .order_by(clock.scope_key)
                .with_for_update(nowait=True)
            )
        sessions = [await _inspect(db, tenant, p, applying) for p in pairs[:limit]]
        items = [item for page in sessions for item in page["items"]]
        report: dict[str, Any] = {
            "tenant": tenant,
            "after": after,
            "limit": limit,
            "next_after": pairs[limit - 1] if len(pairs) > limit else None,
            "policies": _digest([execution_policy(r) for r in ALL_SEQUENCES.values()]),
            "sessions": sessions,
            "counts": dict(Counter(x["decision"] for x in items)),
            "invalidated_reviews": sum(x["invalidates_review"] for x in items),
            "conflicts": sum("conflict" in page for page in sessions),
        }
        stamp = _digest(report)
        if applying:
            if stamp != expected or report["conflicts"]:
                raise ValueError("本页存在冲突或试算结果已变化，未发布，请重新预览")
            changed = [
                page["scope"]
                for page in sessions
                if any(i["decision"] != "unchanged" for i in page["items"])
            ]
            if changed:
                await _publish_sessions(db, tenant, changed)
                await db.flush()
                # 只读试算与同一快照内的正式发布必须逐案相符，任何偏差整页回滚。
                for page in sessions:
                    if page["scope"] in changed:
                        current = await _inspect(db, tenant, page["scope"], False)
                        versions = {
                            i["incident_id"]: i["revision"] for i in page["items"] if i["after"]
                        }
                        if (
                            current.get("projection") != page["projection"]
                            or any(i["decision"] != "unchanged" for i in current["items"])
                            or {i["incident_id"]: i["revision"] for i in current["items"]}
                            != versions
                        ):
                            raise publication.StaleSnapshot()
    return {**report, "plan_sha256": stamp, "applied": applying}


async def _run(args: argparse.Namespace) -> None:
    from app.db.session import get_session_factory, reset_session_provider_async

    try:
        report = await correlation_page(
            get_session_factory(),
            tenant=args.tenant,
            after=tuple(args.after),
            limit=args.limit,
            expected=args.apply,
        )
        print(json.dumps(report, ensure_ascii=False))
    finally:
        await reset_session_provider_async()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--after", nargs=2, metavar=("ACCOUNT", "SESSION"), default=("", ""))
    parser.add_argument("--limit", type=int, default=16)
    parser.add_argument("--apply", metavar="PLAN_SHA256")
    args = parser.parse_args()
    if not os.environ.get("DATABASE_URL"):
        parser.error("必须显式设置 DATABASE_URL")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
