"""按租户、设备或账号重放历史。预览在独立事务中回滚，应用按范围提交。"""

import argparse
import asyncio
import json

from pydantic import ValidationError
from sqlalchemy import select, text

from app.db import models as m
from app.db.session import dispose_session_provider, get_session_factory
from app.services import cross_domain_case as cross
from app.services import incident_publication as publication
from app.services import incident_work as work
from app.services import probe_incident_assembler as host
from app.services.audit_interpretation import interpret
from app.services.behavior_observation_service import row_to_behavior_observation

Obs, Log, Duty = m.BehaviorObservation, m.IncidentWorkLog, m.IncidentObligation
Probe, Cross = m.ProbeIncident, m.CrossDomainIncident
ACCOUNT = Obs.normalized_attributes["account_id"].astext


def scopes(tenant, family):
    if family == "work":
        return select(Log.incident_id.label("key")).where(Log.source_tenant_id == tenant).distinct()
    if family == "probe":
        existing = select(Probe.device_id.label("key")).where(Probe.source_tenant_id == tenant)
        return existing.union(
            select(Obs.connector_id).where(Obs.source_tenant_id == tenant, host._fact_type())
        )
    if family != "cross":
        raise ValueError("不支持的重算范围")
    existing = select(Cross.account_id.label("key")).where(Cross.source_tenant_id == tenant)
    return existing.union(
        cross._active_audit()
        .with_only_columns(ACCOUNT)
        .where(Obs.source_tenant_id == tenant, ACCOUNT.is_not(None))
    )


async def replay(db, tenant, family, key):
    scope = {(tenant, key)}
    expected = await publication.snapshot(db, family, scope)
    if family == "probe":
        facts, inputs, retired, unknown = [], set(), set(), set()
        query = select(Obs, host._replaced()).where(
            Obs.source_tenant_id == tenant, Obs.connector_id == key, host._fact_type()
        )
        async for row, replaced in await db.stream(query.execution_options(yield_per=256)):
            if replaced:
                retired.add((tenant, key, row.observation_id))
            else:
                inputs.add(row.observation_id)
                if fact := host._fact(row):
                    facts.append(fact)
        cases = host._cases(facts, retired=retired, full=True, unknown=unknown)
        await host._apply_cases(
            db,
            cases,
            scopes=scope,
            complete_scopes=scope,
            expected=expected,
            inputs=inputs,
            retired=retired,
            unknown=unknown,
        )
        await host.sync_pending(db, facts, unknown)
    else:
        query = cross._active_audit().where(Obs.source_tenant_id == tenant, ACCOUNT == key)
        rows = []
        for observation in await db.scalars(query.order_by(Obs.observation_id)):
            try:
                rows.append(row_to_behavior_observation(observation))
            except ValidationError:
                # 整个账号跳过。不能把不可解码的历史记录解释为证据消失，也不打印原文。
                return dict(observation_id=observation.observation_id, reason="invalid_observation")
        await interpret(db, rows)
        matches = cross._matches(rows)
        plan = await cross._candidates(db, matches)
        sessions = {r.normalized_attributes.get("session_id") or "" for r in rows}
        sessions.update(
            await db.scalars(
                select(Cross.session_id).where(
                    Cross.source_tenant_id == tenant, Cross.account_id == key
                )
            )
        )
        await cross._cases(
            db,
            rows,
            matches,
            plan,
            scopes=scope,
            expected=expected,
            incremental=True,
            session_keys={(tenant, key, s) for s in sessions},
        )


async def correct_work(db, tenant, cid):
    # 旧结论只追加修订，不改写原调查人、原文和旧回执。
    if cid.startswith("alert-"):
        row = await db.scalar(
            select(m.SecurityEvent)
            .where(
                m.SecurityEvent.event_id == cid[6:], work.ref["source_tenant_id"].astext == tenant
            )
            .with_for_update()
        )
        version = row.investigation_version if row else None
    else:
        table = Cross if cid.startswith("cdinc-") else Probe
        row = await db.scalar(
            select(table)
            .where(
                table.source_tenant_id == tenant,
                table.incident_id == cid,
                publication.current_evidence(table.observation_ids),
            )
            .with_for_update()
        )
        version = row.publication_version if row else None
    if not version:
        return None
    prior = await db.scalar(
        select(Log)
        .where(
            Log.source_tenant_id == tenant,
            Log.incident_id == cid,
            Log.publication_version <= version,
        )
        .order_by(Log.publication_version.desc(), Log.revision.desc())
        .limit(1)
    )
    if not prior or prior.state != "resolved":
        return None
    pending = await db.scalar(
        select(Duty.command_id)
        .where(Duty.source_tenant_id == tenant, Duty.pending, Duty.incident_ids.contains([cid]))
        .limit(1)
    )
    outcome = prior.details.get("outcome")
    state = "reopened"
    if pending:
        code = "unfulfilled_response"
    elif outcome not in ("response_required", "risk_accepted", "no_action"):
        code = "legacy_outcome"
    elif (
        isinstance(row, Cross)
        and prior.publication_version < version
        and outcome in ("risk_accepted", "no_action")
    ):
        archive = await db.get(m.IncidentRevision, (tenant, cid, prior.publication_version))
        if not archive or archive.reason != "replaced" or archive.retired_by != version:
            return None
        # 只延续能够逐项证明同一判定的原人工结论。多次换版、换人和处置证明缺失都不猜测。
        old = archive.snapshot
        fields = (
            "identity_key",
            "identity_scope",
            "risk_level",
            "risk_score",
            "risk_reasons",
            "observation_ids",
            "candidate_ids",
            "sequence_ids",
            "sequence_hashes",
            "timeline",
        )
        if (
            row.work_owner != prior.owner
            or any(old.get(k) != getattr(row, k) for k in fields)
            or cross._decision_baseline(old.get("baseline_state"))
            != cross._decision_baseline(row.baseline_state)
        ):
            return None
        code, state = "background_only", "resolved"
    else:
        return None
    db.add(
        Log(
            source_tenant_id=tenant,
            incident_id=cid,
            publication_version=version,
            revision=prior.revision + 1 if prior.publication_version == version else 1,
            actor="soc-investigation-audit",
            owner=prior.owner,
            state=state,
            operation="reopen" if state == "reopened" else "resolve",
            reason={
                "unfulfilled_response": "原办结仍有未履行处置，请重新复核",
                "legacy_outcome": "原复核缺少明确结论，请重新复核",
                "background_only": "主证据与判定一致，沿用原人工结论",
            }[code],
            details=dict(
                correction=code,
                source_version=prior.publication_version,
                source_revision=prior.revision,
                response_required=bool(pending),
                outcome=outcome if state == "resolved" else None,
            ),
        )
    )
    await db.flush()
    return code


async def snapshot(db, tenant, family, key):
    table, field = (Probe, Probe.device_id) if family == "probe" else (Cross, Cross.account_id)
    extra = (
        [Probe.recheck_pending]
        if family == "probe"
        else [Cross.context_version, Cross.baseline_state, Cross.observation_ids]
    )
    query = select(table.incident_id, table.publication_version, *extra).where(
        table.source_tenant_id == tenant, field == key
    )
    return {row[0]: tuple(row[1:]) for row in await db.execute(query)}


async def repair_page(factory, tenant, family, *, after="", limit=20, apply=False):
    if not tenant or not 1 <= limit <= 100:
        raise ValueError("请指定组织，每页 1 至 100 个范围")
    q = scopes(tenant, family).subquery()
    async with factory() as db:
        keys = list(
            await db.scalars(
                select(q.c.key).where(q.c.key > after).order_by(q.c.key).limit(limit + 1)
            )
        )
    affected, blocked = [], []
    for key in keys[:limit]:
        async with factory() as db, db.begin():
            await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
            if family == "work":
                if code := await correct_work(db, tenant, key):
                    affected.append(dict(incident_id=key, reason=code))
            else:
                before = await snapshot(db, tenant, family, key)
                if issue := await replay(db, tenant, family, key):
                    blocked.append(issue)
                    await db.rollback()
                    continue
                await db.flush()
                current = await snapshot(db, tenant, family, key)
                for cid in sorted(before.keys() | current.keys()):
                    if before.get(cid) != current.get(cid):
                        reason = (
                            "withdrawn"
                            if cid not in current
                            else "created"
                            if cid not in before
                            else "updated"
                        )
                        if reason == "withdrawn":
                            archive = await db.get(
                                m.IncidentRevision, (tenant, cid, before[cid][0])
                            )
                            reason = archive.reason
                        affected.append(dict(incident_id=cid, reason=reason))
            if not apply:
                await db.rollback()
    return dict(
        mode="apply" if apply else "preview",
        family=family,
        affected=affected,
        blocked=blocked,
        scanned=min(limit, len(keys)),
        next=keys[limit - 1] if len(keys) > limit else None,
    )


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--family", choices=("probe", "cross", "work"), required=True)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--after", default="")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    blocked = False
    try:
        while True:
            result = await repair_page(
                get_session_factory(),
                args.tenant,
                args.family,
                after=args.after,
                limit=args.limit,
                apply=args.apply,
            )
            print(json.dumps(result, ensure_ascii=False), flush=True)
            blocked |= bool(result["blocked"])
            if not args.all or not result["next"]:
                break
            args.after = result["next"]
    finally:
        await dispose_session_provider()
    if blocked:
        raise SystemExit(2)


if __name__ == "__main__":
    asyncio.run(main())
