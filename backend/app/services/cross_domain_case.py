"""Aggregate one account session after the source commit. Baselines never open a case."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, literal, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import models as orm
from app.detection.operators.event_sequence import find_ordered_sequence_matches, sequence_subject
from app.detection.sequences.evidence import current_evidence as _current_evidence
from app.detection.sequences.releases import (
    SEQUENCES,
    SequenceRelease,
    eligible_step,
    execution_policy,
)
from app.ingestion.audit_sources import AUDIT_PRODUCTS
from app.models.detection_rule import (
    CandidateDetectionProvenance,
    DetectionRuleDefinition,
    DetectionRulePackage,
    DetectionRulePackageProvenance,
    DetectionRuleRuntimeState,
    RuleOperatorKind,
)
from app.models.feature_snapshot import FEATURE_CONTRACT_VERSION
from app.services import case_risk
from app.services import cross_context as context
from app.services import incident_publication as publication
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.detection_rule_resolver import build_candidate_detection

_RELEASES = tuple(SEQUENCES.values())
_BASELINE_LIMIT = 32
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
    return select(row).where(row.source_product.in_(AUDIT_PRODUCTS), context.active(row))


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
    slice_row = orm.AuditSessionBaseline
    accounts = set(affected or ())
    if not accounts:
        return
    buckets: dict[tuple[str, str, str, str, str], tuple[int, datetime, datetime]] = {}
    # 升级时一次性补全已有账号的切片，避免第一批新消息把未回放的基线误删。
    if sessions is not None:
        legacy = orm.AuditAccountBaseline
        missing = (
            await session.execute(
                select(legacy.source_tenant_id, legacy.account_id)
                .distinct()
                .where(
                    tuple_(legacy.source_tenant_id, legacy.account_id).in_(sorted(accounts)),
                    ~select(1)
                    .select_from(slice_row)
                    .where(
                        slice_row.source_tenant_id == legacy.source_tenant_id,
                        slice_row.account_id == legacy.account_id,
                    )
                    .exists(),
                )
            )
        ).all()
        if missing:
            obs = orm.BehaviorObservation
            extra = await session.scalars(
                _active_audit().where(
                    tuple_(
                        obs.source_tenant_id, obs.normalized_attributes["account_id"].astext
                    ).in_(missing)
                )
            )
            observations = [
                *observations,
                *(
                    row_to_behavior_observation(row)
                    for row in extra
                    if (
                        row.source_tenant_id,
                        row.normalized_attributes.get("account_id"),
                        row.normalized_attributes.get("session_id") or "",
                    )
                    not in sessions
                ),
            ]

    def _add(tenant: str, account: str, kind: str, fingerprint: str, moment: datetime) -> None:
        key = tenant, account, session_id, kind, fingerprint
        count, first, last = buckets.get(key, (0, moment, moment))
        buckets[key] = count + 1, min(first, moment), max(last, moment)
        accounts.add((tenant, account))

    for observation in observations:
        if observation.source_ref.source_product not in AUDIT_PRODUCTS:
            continue
        attrs = observation.normalized_attributes
        account = attrs.get("account_id")
        if not isinstance(account, str):
            continue
        session_id = attrs.get("session_id") or ""
        accounts.add((observation.source_tenant_id, account))
        moment = observation.observed_at
        if attrs.get("audit_exception"):
            _add(
                observation.source_tenant_id,
                account,
                "exception",
                str(attrs["audit_exception"]),
                moment,
            )
            continue
        for kind, key in (
            ("device", "trusted_device_fingerprint"),
            ("location", "location_fingerprint"),
            ("destination", "destination_fingerprint"),
        ):
            fingerprint = attrs.get(key)
            # 失败的登录或外发只说明尝试，不写成已成功使用的基线。
            if observation.action is None:
                continue
            if observation.source_ref.source_product == "upload_audit" and (
                _current_evidence(observation).action != "egress"
            ):
                continue
            if isinstance(fingerprint, str) and fingerprint:
                _add(observation.source_tenant_id, account, kind, fingerprint, moment)
        if isinstance(attrs.get("quantity"), int) and observation.action in {
            "sensitive_access",
            "bulk_read",
        }:
            _add(
                observation.source_tenant_id,
                account,
                "read_scale",
                _read_bucket(attrs["quantity"]),
                moment,
            )
    scope = tuple_(slice_row.source_tenant_id, slice_row.account_id)
    if sessions is not None:
        target = tuple_(slice_row.source_tenant_id, slice_row.account_id, slice_row.session_id)
        await session.execute(delete(slice_row).where(target.in_(sorted(sessions))))
    else:
        await session.execute(delete(slice_row).where(scope.in_(sorted(accounts))))
    if buckets:
        await session.execute(
            insert(slice_row),
            [
                dict(
                    source_tenant_id=t,
                    account_id=a,
                    session_id=s,
                    kind=k,
                    fingerprint=f,
                    observation_count=n,
                    first_seen=first,
                    last_seen=last,
                )
                for (t, a, s, k, f), (n, first, last) in buckets.items()
            ],
        )
    # 仅返回每个账号各类最近的 32 个指纹。第 33 个在旧证据撤回之后仍能补位。
    tenant_col, account_col = slice_row.source_tenant_id, slice_row.account_id
    kind_col, fp = slice_row.kind, slice_row.fingerprint
    top = (
        select(
            tenant_col,
            account_col,
            kind_col,
            fp,
            func.sum(slice_row.observation_count).label("n"),
            func.min(slice_row.first_seen).label("first"),
            func.max(slice_row.last_seen).label("last"),
            func.row_number()
            .over(
                partition_by=(tenant_col, account_col, kind_col),
                order_by=(func.max(slice_row.last_seen).desc(), fp.desc()),
            )
            .label("position"),
        )
        .where(scope.in_(sorted(accounts)))
        .group_by(tenant_col, account_col, kind_col, fp)
        .subquery()
    )
    kept_pairs = set()
    for tenant, account, kind, fingerprint, n, first, last, _ in await session.execute(
        select(top).where(top.c.position <= _BASELINE_LIMIT)
    ):
        kept_pairs.add((tenant, account, kind, fingerprint))
        await _touch(session, tenant, account, kind, fingerprint, int(n), first, last)
    for tenant, account in accounts:
        stale = list(
            await session.scalars(
                select(orm.AuditAccountBaseline).where(
                    orm.AuditAccountBaseline.source_tenant_id == tenant,
                    orm.AuditAccountBaseline.account_id == account,
                )
            )
        )
        for row in stale:
            if (tenant, account, row.kind, row.fingerprint) not in kept_pairs:
                await session.delete(row)
    await session.flush()
    for tenant, account in accounts:
        established = await session.scalar(
            select(func.count())
            .select_from(orm.AuditAccountBaseline)
            .where(
                orm.AuditAccountBaseline.source_tenant_id == tenant,
                orm.AuditAccountBaseline.account_id == account,
                orm.AuditAccountBaseline.established.is_(True),
            )
        )
        if not established:
            await _note(session, tenant, account, "baseline_unavailable", "account", "account")


async def _touch(
    session: AsyncSession,
    tenant: str,
    account: str,
    kind: str,
    fingerprint: str,
    count: int,
    first: datetime,
    last: datetime,
) -> None:
    existing = await session.scalar(
        select(orm.AuditAccountBaseline).where(
            orm.AuditAccountBaseline.source_tenant_id == tenant,
            orm.AuditAccountBaseline.account_id == account,
            orm.AuditAccountBaseline.kind == kind,
            orm.AuditAccountBaseline.fingerprint == fingerprint,
        )
    )
    established = kind != "exception" and count >= 2
    if existing is None:
        session.add(
            orm.AuditAccountBaseline(
                baseline_id="abl-"
                + hashlib.sha256(f"{tenant}|{account}|{kind}|{fingerprint}".encode()).hexdigest()[
                    :16
                ],
                source_tenant_id=tenant,
                account_id=account,
                kind=kind,
                fingerprint=fingerprint,
                observation_count=count,
                established=established,
                first_seen=first,
                last_seen=last,
            )
        )
        await session.flush()
        if count == 1 and kind in {"location", "destination"}:
            await _note(session, tenant, account, "first_seen_signal", kind, fingerprint)
        return
    existing.observation_count = count
    existing.first_seen = first
    existing.last_seen = last
    existing.established = established


async def _note(
    session: AsyncSession,
    tenant: str,
    account: str,
    status: str,
    kind: str,
    fingerprint: str,
) -> None:
    found = await session.scalar(
        select(orm.AuditBaselineNote.note_id).where(
            orm.AuditBaselineNote.source_tenant_id == tenant,
            orm.AuditBaselineNote.account_id == account,
            orm.AuditBaselineNote.status == status,
            orm.AuditBaselineNote.fingerprint == fingerprint,
        )
    )
    if found is not None:
        return
    session.add(
        orm.AuditBaselineNote(
            note_id="abn-"
            + hashlib.sha256(f"{tenant}|{account}|{status}|{fingerprint}".encode()).hexdigest()[
                :16
            ],
            source_tenant_id=tenant,
            account_id=account,
            status=status,
            kind=kind,
            fingerprint=fingerprint,
        )
    )
    await session.flush()


def _matches(observations: list[Any]) -> list[dict[str, Any]]:
    grouped: dict[_CaseKey, list[Any]] = {}
    for raw in observations:
        observation = _current_evidence(raw)
        subject = _subject(observation)
        if subject is None:
            continue
        attrs = observation.normalized_attributes
        # 不混合历史匿名输入与受信审计。受信业务步骤还必须指向同一授权设备。
        partition = sequence_subject(observation)[2:]
        if attrs.get("audit_issuer") and not partition[-1]:
            continue
        grouped.setdefault((*subject, partition), []).append(observation)
    found = []
    for (tenant, account, session, partition), rows, episode in _episodes(grouped):
        for release in _RELEASES:
            eligible = [item for item in rows if eligible_step(release, item)]
            for matched in find_ordered_sequence_matches(
                eligible,
                [dict(step) for step in release.sequence_steps],
                max_step_gap_seconds=release.max_step_gap_seconds,
                max_window_seconds=release.max_window_seconds,
            ):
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
                    }
                )
    return found


_CaseKey = tuple[str, str, str, tuple[str, ...]]
_Plan = dict[tuple[Any, ...], dict[str, Any]]


def _episodes(grouped: dict[_CaseKey, list[Any]]) -> Iterator[tuple[_CaseKey, list[Any], str]]:
    # 未提供会话实例的旧签发服务可能反复使用相同会话号。只有超过所有规则的
    # 最大相邻间隔才分开，跨午夜及正常续签都保留。固定来源对象 ID 跨修订不变。
    gap = timedelta(seconds=max(r.max_step_gap_seconds for r in _RELEASES))
    for key, rows in grouped.items():
        rows.sort(key=lambda item: (item.observed_at, item.observation_id))
        if key[-1][0] != "trusted" or key[-1][-2]:
            yield key, rows, ""
            continue
        start = 0
        for end in range(1, len(rows) + 1):
            if end < len(rows) and rows[end].observed_at - rows[end - 1].observed_at <= gap:
                continue
            segment = rows[start:end]
            anchor = next(
                (
                    r.source_ref.source_object_id
                    for r in segment
                    if r.action in ("login", "anomalous_login")
                ),
                "",
            )
            if anchor:
                yield key, segment, anchor
            start = end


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
    probe_devices = sorted(
        {
            value
            for item in observations
            if (value := _probe_device(item))
        }
    )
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


async def _candidates(session: AsyncSession, matches: list[dict[str, Any]]) -> _Plan:
    # 仅准备候选。延迟提交到案件、基线及失效回收共用的事务边界。
    planned = {}
    for match in matches:
        release: SequenceRelease = match["release"]
        rule = _rule(release, match["tenant"])
        package = _package(match["tenant"], rule)
        ordered = [
            {
                "observation_id": item.observation_id,
                "source_revision": item.source_ref.source_revision,
                "execution_policy": execution_policy(release),
                "time_policy": "strict",
                "max_window_seconds": release.max_window_seconds,
            }
            for item in match["observations"]
        ]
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
                "case_key": _identity(_case_key(match)),
            },
            matched_value=float(len(match["observations"])),
            provenance=provenance,
        )
        key = (
            match["tenant"],
            match["account"],
            match["session"],
            release.sequence_id,
            tuple(item.observation_id for item in match["observations"]),
        )
        planned[key] = dict(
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
    candidate_ids = {key: item["candidate_detection_id"] for key, item in plan.items()}
    if plan:
        await session.execute(
            insert(orm.CandidateDetection).on_conflict_do_nothing(
                index_elements=["idempotency_key"]
            ),
            list(plan.values()),
        )
    grouped = defaultdict(list)
    for match in matches:
        grouped[_case_key(match)].append(match)
    created = 0
    updated = 0
    live: set[str] = set()
    for key, items in grouped.items():
        tenant, account, session_id, _ = key
        identity = _identity(key)
        live.add(identity)
        chosen = _business_steps(items[0]["context"], items, tenant, account, session_id)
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
        # 范围时钟只仲裁并发。展示版本按案件递进，重算和同账号其他会话不占号。
        if (tenant, account) not in versions:
            raise _StaleSnapshot()
        existing = await session.scalar(
            select(orm.CrossDomainIncident)
            .where(orm.CrossDomainIncident.identity_key == identity)
            .with_for_update()
        )
        # 不把旧时间线拼接到新计算上。按已命中的会话索引补齐全部强证据。
        steps = [_step(item, "同一会话") for item in chosen]
        endpoint = []
        strong = context.context_query(window, strong=True)
        if strong is not None:
            endpoint = [row_to_behavior_observation(row) for row in await session.scalars(strong)]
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
        first = min(o.observed_at for match in items for o in match["observations"])
        prior = await case_risk.historical_reads(session, items[0], first)
        risk_score, risk_level, risk_reasons, baseline_state = case_risk.project(
            items, prior=prior, bound=bool(endpoint)
        )
        body = {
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
            "candidate_ids": sorted(
                {
                    candidate_ids[
                        (
                            tenant,
                            account,
                            session_id,
                            item["release"].sequence_id,
                            tuple(obs.observation_id for obs in item["observations"]),
                        )
                    ]
                    for item in items
                }
            ),
            "first_seen": min(moments),
            "last_seen": max(moments),
        }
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
            session.add(
                orm.CrossDomainIncident(
                    **body,
                    publication_version=(retired or 0) + 1,
                    weak_context=preview,
                )
            )
            created += 1
        else:
            changed = any(
                getattr(existing, field) != value
                for field, value in body.items()
                if field != "incident_id"
            )
            if changed:
                revision = existing.publication_version + 1
                publication.archive(session, existing, revision, "replaced")
                existing.publication_version = revision
                for field, value in body.items():
                    if field != "incident_id":
                        setattr(existing, field, value)
                existing.updated_at = datetime.now(UTC)
            # 有界预览供旧读取方使用。弱线索变更不触发结论版本或修订归档。
            if existing.weak_context != preview:
                existing.weak_context = preview
            updated += 1
        await session.flush()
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
            publication.archive(session, row, revision, "withdrawn")
            await session.delete(row)
        candidates = await session.scalars(
            select(candidate)
            .where(
                candidate.package_id == "cross-domain-shadow",
                candidate.rule_id.in_([release.sequence_id for release in _RELEASES]),
                tuple_(*candidate_scope).in_(scope),
            )
            .with_for_update()
        )
        for item in candidates:
            if item.candidate_detection_id not in referenced:
                await session.delete(item)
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
    observations: list[Any], matches: list[dict[str, Any]], tenant: str, account: str, session: str
) -> list[Any]:
    chosen: dict[str, Any] = {}
    for match in matches:
        for observation in match["observations"]:
            chosen[observation.observation_id] = observation
    partition = matches[0]["partition"]
    if any(_case_key(item) != _case_key(matches[0]) for item in matches):
        raise ValueError("跨域案件分区不一致")
    login_devices = {
        item.normalized_attributes.get("trusted_device_fingerprint")
        for item in chosen.values()
        if item.action in ("login", "anomalous_login")
    }
    match_times = [item.observed_at for item in chosen.values()]
    span_start = min(match_times) - timedelta(days=1) if match_times else None
    span_end = max(match_times) + timedelta(days=1) if match_times else None
    for raw in observations:
        observation = _current_evidence(raw)
        subject = _subject(observation)
        if (
            subject == (tenant, account, session)
            and sequence_subject(observation)[2:] == partition
            # 无绑定的重复普通登录不改变主证据版本。保留原观察、有效声明与全部命中步骤。
            and (
                observation.action != "login"
                or observation.normalized_attributes.get("binding_key")
                or observation.normalized_attributes.get("trusted_device_fingerprint")
                not in login_devices
                or observation.normalized_attributes.get("ohos_user_id") is not None
            )
            and observation.action in _STATEMENTS
            and span_start is not None
            and span_start <= observation.observed_at <= span_end
        ):
            chosen.setdefault(observation.observation_id, observation)
    return list(chosen.values())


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
        for key in (
            "audit_issuer",
            "baseline_samples",
            "object_class",
            "quantity",
            "upload_bytes",
            "object_count",
            "result",
            "destination_trust",
            "review_reason",
        ):
            if key in attrs:
                details[key] = attrs[key]
        if action in ("anomalous_login", "login"):
            details["binding_status"] = "attested" if attrs.get("binding_key") else "unbound"
            if attrs.get("binding"):
                details["binding_until"] = attrs["binding"]["expires_at"]
        if action == "egress_review":
            statement = {
                "result_unconfirmed": "上传结果未确认，待核",
                "quantity_unknown": "上传量未知，待核",
                "minimal_volume": "微量上传，待核",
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
        rule_version=1,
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
    return DetectionRulePackage(
        package_id="cross-domain-shadow",
        source_tenant_id=tenant,
        package_version=1,
        runtime_state=DetectionRuleRuntimeState.SHADOW_ACTIVE,
        rules=[rule],
        provenance=DetectionRulePackageProvenance(author="cross-domain"),
        content_hash="c" * 64,
        idempotency_key=f"{tenant}:cross-domain-shadow",
    )
