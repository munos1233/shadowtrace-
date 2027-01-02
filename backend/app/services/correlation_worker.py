"""用已提交观察驱动增量组装。接入线程只唤醒，不持有任务和工作线程的连接。"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections import Counter, defaultdict, deque
from datetime import UTC, datetime, timedelta
from time import perf_counter
from typing import Any

from sqlalchemy import String, delete, func, literal_column, select, text, tuple_, update
from sqlalchemy.dialects.postgresql import array, insert
from sqlalchemy.exc import DBAPIError, PendingRollbackError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnClause

from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm
from app.ingestion.audit_sources import AUDIT_PRODUCTS, process_key
from app.services import case_risk, cross_context, file_activity_case
from app.services import cross_domain_case as cross
from app.services import incident_publication as publication
from app.services import probe_fact_links as links
from app.services import probe_incident_assembler as probe
from app.services.audit_interpretation import interpret
from app.services.behavior_observation_service import row_to_behavior_observation
from app.services.sequence_shadow_follow import ShadowStats, advance_shadow

logger = logging.getLogger(__name__)
Observation = orm.BehaviorObservation
Entry = orm.CorrelationEntry
BATCH = 64
_WAKE = threading.Event()
_PID: ColumnClause[str] = literal_column(
    "coalesce(normalized_attributes->>'pid', normalized_attributes#>>'{attributes,pid}')"
)
_TICKS: ColumnClause[str] = literal_column(
    "coalesce(normalized_attributes->>'process_start_ticks', "
    "normalized_attributes#>>'{attributes,process_start_ticks}')"
)
_BOOT: ColumnClause[str] = literal_column(
    "coalesce(nullif(normalized_attributes->>'boot_id',''), "
    "normalized_attributes#>>'{attributes,boot_id}')"
)
_LINK: ColumnClause[str] = literal_column(
    "left(coalesce(normalized_attributes#>>'{attributes,conn_id}', "
    "normalized_attributes#>>'{attributes,fileObjectId}'),512)"
)
_FILE_PATH: ColumnClause[str] = literal_column(
    "left(coalesce(normalized_attributes->>'file_path', "
    "normalized_attributes#>>'{attributes,file_path}'),512)"
)
_ACCOUNT: ColumnClause[str] = literal_column("normalized_attributes->>'account_id'")
_SESSION: ColumnClause[str] = literal_column("normalized_attributes->>'session_id'")
_DEVICE: ColumnClause[str] = literal_column("normalized_attributes->>'trusted_device_fingerprint'")


def wake_worker() -> None:
    _WAKE.set()


def _active() -> Any:
    newer = aliased(Observation)
    return (
        ~select(newer.observation_id)
        .where(newer.supersedes_observation_id == Observation.observation_id)
        .exists()
    )


async def _probe_batch(db: AsyncSession, changes: list[Observation], *, rebuild=()):
    facts = [fact for row in changes if (fact := probe._fact(row)) is not None]
    seeds = [
        r
        for r in changes
        if r.supersedes_observation_id
        and (
            r.action == "execute"
            or (r.normalized_attributes or {}).get("source_event_name") == "PROC_EXEC"
        )
    ]
    if not facts and not seeds:
        return {}
    # 先由对象找到执行者，再按出生实例补齐其余步骤。只再扩一次，禁止递归跨进程遍历。
    selected = {}
    loaded: set[tuple[Any, int, int]] = set()
    file_minutes = int(links.OBJECT_WINDOW.total_seconds() // 60)

    async def join_links(inputs: list[dict[str, Any]]) -> None:
        # 以发生时间分桶，晚到或跨重启补传也能命中。首跳和第二跳分别加载所需窗口。
        wanted = {
            (
                k,
                int(row["observed_at"].timestamp()) // 60,
                1 if row["kind"] in ("connect", "owner", "closed") else file_minutes + 1,
            )
            for row in inputs
            if (k := links.key(row))
        } - loaded
        if not wanted:
            return
        loaded.update(wanted)
        # 对象长窗之外补一档改名冲突窗口。按分钟分组，不跨补传空档。
        buckets = defaultdict(list)
        for key, minute, radius in wanted:
            buckets[minute, radius].append(key)
        for (minute, radius), keys in buckets.items():
            begin = datetime.fromtimestamp((minute - radius) * 60, tz=UTC)
            end = begin + timedelta(minutes=1 + 2 * radius)
            for start in range(0, len(keys), 512):
                stmt = probe.fact_query().where(
                    _LINK.is_not(None),
                    Observation.observed_at.between(begin, end),
                    tuple_(
                        Observation.source_tenant_id, Observation.connector_id, _BOOT, _LINK
                    ).in_(keys[start : start + 512]),
                )
                for row in await db.scalars(stmt):
                    if (fact := probe._fact(row)) is not None:
                        selected[row.observation_id] = fact

    scopes = {(f["tenant"], f["device"]) for f in facts}
    scopes.update((r.source_tenant_id, r.connector_id) for r in seeds)
    expected = await publication.snapshot(db, "probe", scopes)
    retired = {
        (r.source_tenant_id, r.connector_id, r.supersedes_observation_id)
        for r in changes
        if r.supersedes_observation_id and (r.source_tenant_id, r.connector_id) in scopes
    }
    # 迁移或补传也可能只唤醒旧版。沿已提交的替代边撤回，不凭本批缺失推测。
    seed_ids = [f["observation_id"] for f in facts]
    if seed_ids:
        retired.update(
            tuple(row)
            for row in await db.execute(
                select(
                    Observation.source_tenant_id,
                    Observation.connector_id,
                    Observation.observation_id,
                ).where(Observation.observation_id.in_(seed_ids), probe._replaced())
            )
        )
    # 文件名只召回可能的反证。按租户、设备、启动实例、路径和分钟窗口查索引，
    # 让同一路径换成另一个 inode 的迟到事件也能定位原对象，不递归扩展。
    seen_paths: set[tuple[int, tuple[Any, ...]]] = set()

    async def path_evidence(inputs: list[dict[str, Any]]) -> None:
        buckets: dict[int, set[tuple[Any, ...]]] = defaultdict(set)
        for item in inputs:
            if (
                item["kind"] not in ("write", "rename", "attribute", "remove")
                or not item["boot_id"]
            ):
                continue
            minute = int(item["observed_at"].timestamp()) // 60
            key = (*links.path_key(item)[:3], item["path"][:512])
            if (minute, key) not in seen_paths:
                seen_paths.add((minute, key))
                buckets[minute].add(key)
        for minute, group in buckets.items():
            start = datetime.fromtimestamp((minute - file_minutes) * 60, tz=UTC)
            keys = sorted(group)
            for offset in range(0, len(keys), 256):
                stmt = probe.fact_query().where(
                    _FILE_PATH.is_not(None),
                    tuple_(
                        Observation.source_tenant_id, Observation.connector_id, _BOOT, _FILE_PATH
                    ).in_(keys[offset : offset + 256]),
                    Observation.observed_at.between(
                        start, start + timedelta(minutes=2 * file_minutes + 1)
                    ),
                )
                for row in await db.scalars(stmt):
                    if (fact := probe._fact(row)) and fact["kind"] in (
                        "write",
                        "rename",
                        "attribute",
                        "remove",
                    ):
                        selected[row.observation_id] = fact

    await path_evidence(facts)
    await join_links([*facts, *selected.values()])
    # 反向查找曾采用该配对的案件。只补齐已发布依赖，再按进程代次寻找替代链。
    if any(f["kind"] == "rename" for f in facts):
        groups = defaultdict(list)
        for item in selected.values():
            if item["kind"] == "rename" and (key := links.key(item)):
                groups[key].append(item)
        invalid = set()
        for group in groups.values():
            if len(group) > 1:
                invalid.update(
                    links.reject_conflicting_moves(sorted(group, key=lambda x: x["observed_at"]))
                )
        if invalid:
            retired.update(
                (selected[oid]["tenant"], selected[oid]["device"], oid) for oid in invalid
            )
            case = orm.ProbeIncident
            dependencies = await probe._select_in_chunks(
                db,
                lambda ids: select(case.observation_ids).where(
                    case.observation_ids.op("?|")(array(ids)),
                    tuple_(case.source_tenant_id, case.device_id).in_(sorted(scopes)),
                ),
                sorted(invalid),
            )
            related = {oid for ids in dependencies for oid in ids} - selected.keys()
            for row in await probe._select_in_chunks(
                db,
                lambda ids: probe.fact_query().where(Observation.observation_id.in_(ids)),
                sorted(related),
            ):
                if (fact := probe._fact(row)) is not None:
                    selected[row.observation_id] = fact
    keys = sorted(
        {
            (f["tenant"], f["device"], str(f["pid"]), str(f["ticks"]), f["boot_id"])
            for f in [*facts, *selected.values()]
            if probe._pid(f["pid"]) and probe._ticks(f["ticks"]) and probe._boot(f["boot_id"])
        }
    )
    for start in range(0, len(keys), 2048):
        query = probe.fact_query().where(
            tuple_(Observation.source_tenant_id, Observation.connector_id, _PID, _TICKS, _BOOT).in_(
                keys[start : start + 2048]
            ),
        )
        for row in await db.scalars(query):
            if (fact := probe._fact(row)) is not None:
                selected[row.observation_id] = fact
    # 第二跳只补充写入、改名与网络证据，不把旁支中尚未展开的执行当成重算目标。
    expanded = {oid for oid, f in selected.items() if f["kind"] == "exec"}
    await join_links(list(selected.values()))
    await path_evidence(list(selected.values()))
    selected = {oid: f for oid, f in selected.items() if f["kind"] != "exec" or oid in expanded}
    missing = {f["observation_id"] for f in facts} - selected.keys()
    if missing:
        for row in await db.scalars(
            select(Observation).where(Observation.observation_id.in_(missing), _active())
        ):
            if (fact := probe._fact(row)) is not None:
                selected[row.observation_id] = fact
    current = list(selected.values())
    unknown, deferred = set(), set()
    cases = probe._cases(
        current, retired=retired, unknown=unknown, deferred=deferred, rebuild=rebuild
    )
    executions = {f["observation_id"] for f in current if f["kind"] == "exec"}
    await probe._apply_cases(
        db,
        cases,
        scopes=scopes,
        expected=expected,
        retired=retired,
        executions=executions,
        unknown=unknown,
        deferred=deferred,
    )
    await probe.sync_pending(
        db, [f for f in current if f["observation_id"] not in deferred], unknown
    )
    return {oid: selected[oid]["tenant"] for oid in deferred}


async def _owners(db: AsyncSession, tenant: str, sessions: set[str]) -> set[tuple[str, str, str]]:
    if not sessions:
        return set()
    return {
        (tenant, account, session)
        for account, session in await db.execute(
            select(_ACCOUNT, _SESSION)
            .select_from(Observation)
            .where(
                Observation.source_tenant_id == tenant,
                Observation.source_product == "account_audit",
                Observation.action.is_not(None),
                _SESSION.in_(sessions),
                _active(),
            )
            .distinct()
        )
    }


async def _refresh_previews(
    db: AsyncSession, tenant: str, probes: list[Observation], devices: set[str]
) -> None:
    """无会话的端侧增量没有发布权。只刷新相交案件的有限预览，不重跑规则。"""
    case = orm.CrossDomainIncident
    pairs = (
        select(_ACCOUNT, _SESSION)
        .select_from(Observation)
        .where(
            Observation.source_tenant_id == tenant,
            Observation.source_product == "account_audit",
            _DEVICE.in_(devices),
            _active(),
        )
    )
    query = (
        select(case)
        .where(
            case.source_tenant_id == tenant,
            tuple_(case.account_id, case.session_id).in_(pairs),
            case.last_seen >= min(r.observed_at for r in probes) - timedelta(days=1),
            case.first_seen <= max(r.observed_at for r in probes) + timedelta(days=1),
        )
        .order_by(case.incident_id)
    )
    for row in await db.scalars(query):
        preview = row.weak_context or []
        if len(preview) == cross_context.PREVIEW_SIZE:
            tail = datetime.fromisoformat(preview[-1]["observed_at"]), preview[-1]["source_id"]
            if all((r.observed_at, r.observation_id) > tail for r in probes):
                continue
        window = await cross_context.published_window(db, row)
        if not any(
            window.start <= r.observed_at <= window.end and cross._probe_device(r) in window.devices
            for r in probes
        ):
            continue
        items, _ = await cross.weak_page(db, window, cross_context.PREVIEW_SIZE)
        if items != preview:
            await db.execute(
                update(case)
                .where(
                    case.incident_id == row.incident_id,
                    case.publication_version == row.publication_version,
                )
                .values(weak_context=items)
            )


# 独立会话共用一页。不把同一会话截成两次不完整的发布。
SESSION_PAGE_ROWS = 256
LOOKAHEAD = BATCH * 8
# 标记不确认队列，不触碰影子消费。只对参与当前完整组装的首版，最多记八段。
COVERAGE_SEGMENTS = 8


def _pair(row: Observation) -> tuple[Any, Any]:
    attrs = row.normalized_attributes
    return attrs.get("account_id"), attrs.get("session_id") or ""


_Lane = tuple[str | None, str | None]


def _fair_ids(ready: dict[str, str], lanes: dict[str, _Lane]) -> list[str]:
    # 至少半批按最老就绪顺序前进。其余名额先在租户间轮转，再优先该租户
    # 本批领取最少的会话（计入保底名额）。同一会话内始终先处理更早的记录。
    selected: list[str] = []
    waiting: dict[str, dict[_Lane, deque[str]]] = {}
    served: Counter[tuple[str, _Lane]] = Counter()
    for oid, tenant in ready.items():
        lane = lanes.get(oid, (None, None))
        if len(selected) < max(1, BATCH // 2):
            selected.append(oid)
            served[tenant, lane] += 1
        else:
            waiting.setdefault(tenant, {}).setdefault(lane, deque()).append(oid)
    while waiting and len(selected) < BATCH:
        for tenant in tuple(waiting):
            streams = waiting[tenant]
            lane = min(streams, key=lambda key: served[tenant, key])
            selected.append(streams[lane].popleft())
            served[tenant, lane] += 1
            if not streams[lane]:
                del streams[lane]
            if not streams:
                del waiting[tenant]
            if len(selected) == BATCH:
                break
    return selected


async def _claim(db: AsyncSession) -> list[Any]:
    # 利用 ix_correlation_ready 正反向各读一小段，不在整个积压上排序或加锁。
    # 队尾刚到的冷会话可越过热点积压，队中记录仍由队首保底推进。
    due = Entry.ready_at <= func.now()
    order = (Entry.ready_at, Entry.observation_id)
    window = select(Entry.observation_id, Entry.source_tenant_id).where(due).limit(LOOKAHEAD)
    head = (await db.execute(window.order_by(*order))).all()
    if not head:
        return []
    locked = (
        select(Entry.observation_id, Entry.attempts, Entry.source_tenant_id, Entry.queued_at)
        .where(due)
        .order_by(*order)
        .with_for_update(skip_locked=True)
    )
    if len(head) <= BATCH:
        return list(await db.execute(locked.limit(BATCH)))
    ready = {oid: tenant for oid, tenant in head}
    if len(head) == LOOKAHEAD:
        tail = (await db.execute(window.order_by(*(col.desc() for col in order)))).all()
        ready.update((oid, tenant) for oid, tenant in reversed(tail))
    # 仅用作调度分组，不存储身份、不作为关联或授权依据。
    lanes = {
        oid: (account, sid)
        for oid, account, sid in await db.execute(
            select(Observation.observation_id, _ACCOUNT, _SESSION).where(
                Observation.observation_id.in_(list(ready))
            )
        )
    }
    ids = _fair_ids(ready, lanes)
    batch = list(await db.execute(locked.where(Entry.observation_id.in_(ids))))
    if len(batch) < BATCH:
        # 候选读取和领取之间可能发生清理或其他行锁。按原顺序跳过锁行补齐。
        batch.extend(
            await db.execute(
                locked.where(Entry.observation_id.not_in(ids)).limit(BATCH - len(batch))
            )
        )
    return batch


async def _publish_sessions(
    db: AsyncSession,
    tenant: str,
    block: list[tuple[str, str]],
    probes: list[Observation] | None,
    upcoming: set[str],
    stats: dict[str, int],
) -> None:
    scopes = {(tenant, account) for account, _ in block}
    expected = await publication.snapshot(db, "cross", scopes)
    sid = literal_column("coalesce(normalized_attributes->>'session_id','')", type_=String())
    query = (
        cross._active_audit()
        .where(
            Observation.source_tenant_id == tenant,
            tuple_(_ACCOUNT, sid).in_(block),
        )
        .order_by(_ACCOUNT, sid, Observation.observed_at, Observation.observation_id)
    )
    missing = set(block)
    keys: set[tuple[str, str, str]] = set()
    inputs: list[Any] = []
    covered: dict[str, list[str]] = defaultdict(list)

    async def flush() -> None:
        if not keys:
            return
        current = {(t, a) for t, a, _ in keys}
        await interpret(db, inputs)
        matches = cross._matches(inputs)
        plan = await cross._candidates(db, matches)
        await cross._cases(
            db,
            inputs,
            matches,
            plan,
            scopes=current,
            expected=expected,
            incremental=True,
            session_keys=keys,
            probe_delta=probes,
        )
        # 同一事务内下一页可能仍属于该账号。沿用原快照，仅计入自己刚保留的一次发布。
        for scope in current:
            expected[scope] = expected.get(scope, 0) + 1
        stats["session_rows"] += len(inputs)
        stats["session_pages"] += 1
        stats["peak_page_rows"] = max(stats["peak_page_rows"], len(inputs))
        inputs.clear()
        keys.clear()

    rows = await db.stream_scalars(query.execution_options(yield_per=SESSION_PAGE_ROWS))
    try:
        async for row in rows:
            account, session_id = _pair(row)
            key = tenant, account, session_id
            if key not in keys and len(inputs) >= SESSION_PAGE_ROWS:
                await flush()
            keys.add(key)
            missing.discard((account, session_id))
            inputs.append(row_to_behavior_observation(row))
            # 只标记实际参与本次在线组装的排队首版。影子规则、确认、重试仍逐项执行。
            if (
                probes is None
                and row.observation_id in upcoming
                and row.source_revision == 1
                and not row.supersedes_observation_id
            ):
                covered[account].append(row.observation_id)
    finally:
        await rows.close()
    # 撤回最后一条观察后也必须发布空范围，回收旧案和旧候选。
    keys.update((tenant, account, session_id) for account, session_id in missing)
    await flush()
    # 整个块原子提交。后页的同账号短会话也会推进范围时钟，若逐页写标记，
    # 首页面刚组装过的长会话在重启后会立刻判为过期。仅标记有界前瞻内的首版。
    for account, ids in covered.items():
        for offset in range(0, len(ids), LOOKAHEAD):
            markable = (
                select(Entry.observation_id)
                .where(
                    Entry.source_tenant_id == tenant,
                    Entry.observation_id.in_(ids[offset : offset + LOOKAHEAD]),
                    Entry.ready_at <= func.now(),
                    Entry.attempts == 0,
                    Entry.rebuild.is_(False),
                )
                .with_for_update(skip_locked=True)
            )
            await db.execute(
                update(Entry)
                .where(Entry.observation_id.in_(markable))
                .values(covered_revision=expected[tenant, account])
            )


async def _cross_batch(
    db: AsyncSession,
    tenant: str,
    changes: list[Observation],
    already: set[str],
    upcoming: set[str],
    stats: dict[str, int],
) -> None:
    audit = [r for r in changes if r.source_product in AUDIT_PRODUCTS]
    probes = [r for r in changes if r.source_product in PROBE_PRODUCTS]
    if not (audit or probes):
        return
    # 批内同时包含旧版和新版。主体、设备、会话发生变更时两端都必须重算。
    pairs = {_pair(r) for r in audit if r.observation_id not in already}
    seen_pairs = {_pair(r) for r in audit if r.observation_id in already}
    stats["coalesced_rows"] = sum(r.observation_id in already for r in audit)
    # 迟到、撤销和更正的读取同时影响后续案件的历史分布。旧、新范围一并唤醒。
    history = [
        r
        for r in audit
        if r.source_product == "business_audit"
        and r.action in ("sensitive_access", "bulk_read")
        and r.normalized_attributes.get("audit_issuer")
    ]
    if history:
        case = orm.CrossDomainIncident
        scope = {
            (
                r.normalized_attributes.get("account_id"),
                r.normalized_attributes.get("trusted_device_fingerprint"),
            )
            for r in history
        }
        pairs.update(
            tuple(pair)
            for pair in await db.execute(
                select(case.account_id, case.session_id)
                .where(
                    case.source_tenant_id == tenant,
                    tuple_(
                        case.account_id, case.identity_scope["trusted_device_fingerprint"].astext
                    ).in_(scope),
                    case.last_seen >= min(r.observed_at for r in history),
                    case.first_seen
                    <= max(r.observed_at for r in history) + timedelta(days=case_risk.HISTORY_DAYS),
                )
                .distinct()
            )
        )
    sessions = {
        r.normalized_attributes.get("session_id")
        for r in audit
        if r.source_product == "account_audit"
    }
    owners = await _owners(db, tenant, {x for x in sessions if isinstance(x, str)})
    # 各账号的覆盖时钟互相独立。错峰组装过的两个账号即使均已覆盖，也可能
    # 在先前发布后才出现归属冲突，必须重查各自的设备、签发域和会话实例。
    owner_count = Counter(sid for _, _, sid in owners)
    changed_sessions = {
        _pair(r)[1]
        for r in audit
        if r.source_product == "account_audit" and r.observation_id not in already
    }
    pairs.update(
        (account, sid)
        for _, account, sid in owners
        if owner_count[sid] > 1 or (account, sid) not in seen_pairs or sid in changed_sessions
    )
    devices = {cross._probe_device(r) for r in probes} - {""}
    # 无业务会话字符串的常规探针帧，也可由已签发的进程代次绑定唤醒。
    keys = {r.normalized_attributes.get("binding_key") for r in audit}
    keys.update(process_key(r.connector_id, r.normalized_attributes) for r in probes)
    keys.discard(None)
    if keys:
        bound = await db.execute(
            select(_ACCOUNT, _SESSION)
            .select_from(Observation)
            .where(
                Observation.source_tenant_id == tenant,
                Observation.source_product == "account_audit",
                literal_column("normalized_attributes->>'binding_key'").in_(keys),
                _active(),
            )
            .distinct()
        )
        pairs.update((account, session_id) for account, session_id in bound)
    legacy = {r.normalized_attributes.get("account_session_id") for r in probes}
    pairs.update(
        (account, sid)
        for _, account, sid in await _owners(
            db, tenant, {s for s in legacy if isinstance(s, str) and s}
        )
    )
    selected = sorted(
        {
            (account, sid)
            for account, sid in pairs
            if isinstance(account, str) and isinstance(sid, str)
        }
    )
    # 每个变更只重算相关会话。包括重签、撤回、账号切换及旧版观察所指向的会话。
    for start in range(0, len(selected), BATCH):
        await _publish_sessions(
            db, tenant, selected[start : start + BATCH], None if audit else probes, upcoming, stats
        )
    if devices:
        await _refresh_previews(db, tenant, probes, devices)


async def _apply(db: AsyncSession, ids: list[str]) -> dict[str, dict[str, int]]:
    clock = orm.IncidentPublication
    batch = await db.execute(
        select(Observation, Entry.covered_revision, clock.revision, Entry.rebuild, Entry.attempts)
        .join(Entry, Entry.observation_id == Observation.observation_id)
        .outerjoin(
            clock,
            (clock.family == "cross")
            & (clock.source_tenant_id == Observation.source_tenant_id)
            & (clock.scope_key == _ACCOUNT),
        )
        .where(Observation.observation_id.in_(ids))
    )
    rows = []
    already = set()
    rebuild = set()
    for row, covered, current, is_rebuild, attempts in batch:
        rows.append(row)
        if is_rebuild:
            rebuild.add(row.observation_id)
        if (
            not is_rebuild
            and not attempts
            and covered
            and covered == current
            and row.source_revision == 1
            and not row.supersedes_observation_id
        ):
            already.add(row.observation_id)
    # 更正和旧版可能同批出队，旧账号也必须重算，即使旧版已经参与过历史组装。
    already.difference_update(
        r.supersedes_observation_id for r in rows if r.supersedes_observation_id
    )
    upcoming: set[str] = set()
    if len(ids) == BATCH and any(
        r.source_product in AUDIT_PRODUCTS and r.observation_id not in already for r in rows
    ):
        queued = await db.scalars(
            select(Entry.observation_id)
            .where(Entry.ready_at <= func.now())
            .order_by(Entry.ready_at, Entry.observation_id)
            .limit(LOOKAHEAD * COVERAGE_SEGMENTS + BATCH)
        )
        claimed = set(ids)
        for oid in queued:
            if oid not in claimed:
                upcoming.add(oid)
                if len(upcoming) >= LOOKAHEAD * COVERAGE_SEGMENTS:
                    break
    stats: dict[str, dict[str, int]] = {}
    previous = {r.supersedes_observation_id for r in rows if r.supersedes_observation_id} - set(ids)
    if previous:
        rows.extend(
            await db.scalars(select(Observation).where(Observation.observation_id.in_(previous)))
        )
    tenants = defaultdict(list)
    for row in rows:
        tenants[row.source_tenant_id].append(row)
    for tenant, changes in sorted(tenants.items()):
        stats[tenant] = dict(session_rows=0, session_pages=0, peak_page_rows=0, coalesced_rows=0)
        await _cross_batch(db, tenant, changes, already, upcoming, stats[tenant])
    deferred = await _probe_batch(db, rows, rebuild=rebuild)
    # 文件活动案件与强执行案件同一事务提交。缺少可信 PID 时保留对象调查，
    # 不把文件案件升级成进程处置资格。
    await file_activity_case.sync(db, rows)
    from app.core.config import get_settings

    if get_settings().probe_autonomy_enabled:
        from app.services.autonomy_work import reverse_facts

        await reverse_facts(db, rows)
    # 与案件同事务完成。只确认本批 ID，处理期间到达的其他观察仍然就绪。
    await db.execute(delete(Entry).where(Entry.observation_id.in_(ids), Entry.device_key.is_(None)))
    await db.execute(
        update(Entry)
        .where(Entry.observation_id.in_(ids))
        .values(ready_at=None, attempts=0, rebuild=False, covered_revision=None)
    )
    # 超过实时元数据预算时只挂起当前执行。续算与批次确认原子提交，重启可继续。
    for oid, tenant in deferred.items():
        await db.execute(
            insert(Entry)
            .values(observation_id=oid, source_tenant_id=tenant, ready_at=func.now(), rebuild=True)
            .on_conflict_do_update(
                index_elements=["observation_id"],
                set_={"ready_at": func.now(), "rebuild": True, "covered_revision": None},
            )
        )
    return stats


def _restart_transaction(exc: Exception) -> bool:
    # 断链、数据库重启或事务冲突必须整体重试。原事务不能再二分定位或回写单条退避。
    if isinstance(exc, (PendingRollbackError, ConnectionError)):
        return True
    if not isinstance(exc, DBAPIError):
        return False
    state = getattr(exc.orig, "sqlstate", None) or ""
    return (
        exc.connection_invalidated
        or state.startswith("08")
        or state
        in {
            "57P01",
            "57P02",
            "57P03",
            "40001",
            "40P01",
        }
    )


async def drain_once(factory: async_sessionmaker[AsyncSession], *, tick: bool = False) -> int:
    """多个网关实例通过事务锁选出一个消费者。重启只需再取未完成项。"""
    async with factory() as db, db.begin():
        if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(3599, 53)")):
            return 0
        batch = await _claim(db)
        if not batch and not tick:
            return 0
        retry = orm.ShadowRetry
        retries = (
            await db.execute(
                select(retry.observation_id, retry.source_tenant_id)
                .order_by(retry.queued_at, retry.observation_id)
                .limit(BATCH)
            )
        ).all()
        pending = {row.observation_id: row.source_tenant_id for row in retries}
        pending.update((row.observation_id, row.source_tenant_id) for row in batch)
        progress: dict[str, ShadowStats] = {}
        shadow_start = perf_counter()
        shadow_failed = False
        try:
            async with db.begin_nested():
                await advance_shadow(
                    db, factory, datetime.now(UTC), tuple(pending), progress=progress
                )
                if retries:
                    await db.execute(delete(retry).where(retry.observation_id.in_(pending)))
        except Exception as exc:
            if _restart_transaction(exc):
                raise
            logger.exception("影子序列推进失败，保留游标和本批晚到引用")
            shadow_failed = True
            if batch:
                await db.execute(
                    insert(retry)
                    .values(
                        [
                            dict(
                                observation_id=item.observation_id,
                                source_tenant_id=item.source_tenant_id,
                            )
                            for item in batch
                        ]
                    )
                    .on_conflict_do_nothing()
                )
        online_start = perf_counter()
        failed = set()
        load: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

        # 出错时二分隔离，保留失败项和退避时间，不让单条坏数据阻塞后续批次。
        async def consume(items: Any) -> None:
            try:
                for attempt in range(3):
                    try:
                        async with db.begin_nested():
                            usage = await _apply(db, [item.observation_id for item in items])
                        for org, measures in usage.items():
                            for key, value in measures.items():
                                if key == "peak_page_rows":
                                    load[org][key] = max(load[org][key], value)
                                else:
                                    load[org][key] += value
                        break
                    except publication.StaleSnapshot:
                        # 并发重建已前移范围，撤销本次全部写入并重新读事实。
                        if attempt == 2:
                            raise
            except Exception as exc:
                if _restart_transaction(exc):
                    raise
                if len(items) > 1:
                    middle = len(items) // 2
                    await consume(items[:middle])
                    await consume(items[middle:])
                    return
                item = items[0]
                failed.add(item.observation_id)
                delay = min(300, 2 ** min(9, item.attempts))
                logger.exception("关联组装失败，%d 秒后重试，观察 %s", delay, item.observation_id)
                await db.execute(
                    update(Entry)
                    .where(Entry.observation_id == item.observation_id)
                    .values(
                        attempts=item.attempts + 1,
                        ready_at=datetime.now(UTC) + timedelta(seconds=delay),
                    )
                )

        if batch:
            await consume(batch)
        online_ms = round((perf_counter() - online_start) * 1000, 2)
        now = datetime.now(UTC)
        for tenant in set(pending.values()) | set(progress):
            done = [
                row
                for row in batch
                if row.source_tenant_id == tenant and row.observation_id not in failed
            ]
            count = sum(row.source_tenant_id == tenant for row in batch)
            current = await db.get(orm.CorrelationProgress, tenant)
            if current is None:
                current = orm.CorrelationProgress(source_tenant_id=tenant)
                db.add(current)
            current.sampled_at = now
            stats = dict(current.stats or {})
            detail: ShadowStats = progress.get(tenant, {})
            inputs = detail.get("processed", 0) + detail.get("replayed", 0)
            stats.update(
                shadow_failed=shadow_failed,
                shadow_ms=round((online_start - shadow_start) * 1000, 2),
                shadow=progress.get(tenant, {}),
                shadow_run_at=now.isoformat(),
                shadow_run_status="failed"
                if shadow_failed or detail.get("errors")
                else "succeeded"
                if inputs
                else "empty",
                shadow_input_count=inputs,
            )
            if count:
                stats.update(
                    online_ms=online_ms,
                    processed=len(done),
                    failed=count - len(done),
                    session_load=dict(load[tenant]),
                )
            if done:
                current.completed_at = now
                stats["max_queue_to_completion_ms"] = max(
                    0, round((now - min(r.queued_at for r in done)).total_seconds() * 1000)
                )
            current.stats = stats
        return len(batch)


class CorrelationWorker:
    """每个进程一个消费线程，独立事件循环及连接池，不把 asyncpg 连接跨线程传递。"""

    def __init__(self, url: str, *, connect_args: dict[str, Any] | None = None) -> None:
        self.url = url
        self.connect_args = connect_args or {}
        self.stop_requested = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True, name="soc-correlation")
        self.loop: asyncio.AbstractEventLoop | None = None
        self.task: asyncio.Task[Any] | None = None

    def start(self) -> None:
        self.thread.start()

    async def stop(self) -> None:
        self.stop_requested.set()
        _WAKE.set()
        if self.loop and self.task and not self.task.done():
            try:
                self.loop.call_soon_threadsafe(self.task.cancel)
            except RuntimeError:
                if not self.loop.is_closed():
                    raise
        await asyncio.to_thread(self.thread.join)

    def _run(self) -> None:
        try:
            asyncio.run(self._serve())
        except asyncio.CancelledError:
            pass

    async def _serve(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.task = asyncio.current_task()
        engine = create_async_engine(
            self.url,
            connect_args=self.connect_args,
            pool_size=1,
            max_overflow=0,
            pool_pre_ping=True,
        )
        factory = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
        try:
            shadow_at = 0.0
            while not self.stop_requested.is_set():
                _WAKE.clear()
                try:
                    tick = self.loop.time() >= shadow_at
                    count = await drain_once(factory, tick=tick)
                    if tick:
                        shadow_at = self.loop.time() + 30
                except Exception:
                    logger.exception("增量关联批次异常，保留持久化进度")
                    await asyncio.sleep(1)
                    continue
                if count < BATCH:
                    _WAKE.wait(0.5)
                    await asyncio.sleep(0.05)
        finally:
            await engine.dispose()
