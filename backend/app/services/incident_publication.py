"""案件发布只在重算端争用范围行，观察入库和 ACK 不等待这些锁。"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import case, func, literal_column, or_, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.db import models as orm

Scope = tuple[str, str]
Versions = dict[Scope, int]
Clock = orm.IncidentPublication


class StaleSnapshot(Exception):
    """旧计算必须回滚整次发布，再从当前事实重算。"""


async def snapshot(db: AsyncSession, family: str, scopes: set[Scope] | None = None) -> Versions:
    # 仅显式重建读取已发布范围。实时路径只触碰本批设备或账号。
    stmt = select(Clock.source_tenant_id, Clock.scope_key, Clock.revision).where(
        Clock.family == family
    )
    if scopes is None:
        return {(t, k): rev for t, k, rev in await db.execute(stmt)}
    result = {}
    keys = sorted(scopes)
    for start in range(0, len(keys), 4000):
        rows = await db.execute(
            stmt.where(
                tuple_(Clock.source_tenant_id, Clock.scope_key).in_(keys[start : start + 4000])
            )
        )
        result.update({(t, k): rev for t, k, rev in rows})
    return result


async def reserve(
    db: AsyncSession,
    family: str,
    scopes: set[Scope],
    *,
    expected: Versions,
) -> Versions:
    """批量按固定顺序锁行，首次插入也互斥。序号和实际案件在同一事务提交。"""
    result = {}
    keys = sorted(scopes)
    for start in range(0, len(keys), 4000):
        stmt = insert(Clock).values(
            [
                {"family": family, "source_tenant_id": tenant, "scope_key": key, "revision": 1}
                for tenant, key in keys[start : start + 4000]
            ]
        )
        rows = await db.execute(
            stmt.on_conflict_do_update(
                index_elements=[Clock.family, Clock.source_tenant_id, Clock.scope_key],
                set_={"revision": Clock.revision + 1},
            ).returning(Clock.source_tenant_id, Clock.scope_key, Clock.revision)
        )
        for tenant, key, revision in rows:
            if expected.get((tenant, key), 0) != revision - 1:
                raise StaleSnapshot()
            result[tenant, key] = revision
    return result


def current_evidence(ids):
    """即使消费者尚未赶上，更正已提交的旧证据也不能用于当前研判。"""
    evidence = func.jsonb_array_elements_text(ids).table_valued("value")
    row = orm.BehaviorObservation
    replaced = (
        select(1)
        .select_from(evidence)
        .join(row, row.supersedes_observation_id == evidence.c.value)
        .exists()
    )
    # 新来源版本已提交、投影尚未成功时，没有 supersedes 边也要阻止使用旧结论。
    source = orm.SourceObject
    pending = (
        select(1)
        .select_from(evidence)
        .join(row, row.observation_id == evidence.c.value)
        .join(source, source.source_record_id == row.provenance["source_record_id"].astext)
        .where(
            source.source_tenant_id == row.source_tenant_id,
            source.connector_id == row.connector_id,
            source.current_state_version > row.source_revision,
        )
        .exists()
    )
    active = ~replaced & ~pending
    if ids is orm.ProbeIncident.observation_ids:
        # 旧版没有执行判词。迁移触发重算，完成前不允许用旧版研判或读取当前详情。
        timeline = orm.ProbeIncident.timeline
        checked = timeline.contains(
            [{"relation_code": "execution", "execution_status": "observed"}]
        )
        renamed = timeline.contains([{"relation_code": "object_rename"}])
        active &= checked & case((renamed, ~_move_conflict(evidence)), else_=True)
    return active


def _move_conflict(evidence):
    """反证已提交而消费者尚未发布时也隐藏失效对象链，只对改名步骤做索引探测。"""
    obs = orm.BehaviorObservation
    peer = aliased(obs, name="other_move")
    newer = aliased(obs)
    # 与 ix_probe_fact_link 的表达式相同，索引召回后仍比较完整对象、观察者和配对。
    boot = literal_column(
        "coalesce(nullif(other_move.normalized_attributes->>'boot_id',''),"
        "other_move.normalized_attributes#>>'{attributes,boot_id}')"
    )
    link = literal_column(
        "left(coalesce(other_move.normalized_attributes#>>'{attributes,conn_id}',"
        "other_move.normalized_attributes#>>'{attributes,fileObjectId}'),512)"
    )
    a, b = obs.normalized_attributes, peer.normalized_attributes

    def value(data, field):
        return func.coalesce(data[field].astext, data[("attributes", field)].astext)

    return (
        select(1)
        .select_from(evidence)
        .join(obs, obs.observation_id == evidence.c.value)
        .join(
            peer,
            (peer.source_tenant_id == obs.source_tenant_id)
            & (peer.connector_id == obs.connector_id),
        )
        .where(
            a["source_event_name"].astext == "FILE_MOVED_TO",
            b["source_event_name"].astext == "FILE_MOVED_TO",
            boot == value(a, "boot_id"),
            link.is_not(None),
            link == value(a, "fileObjectId"),
            peer.observed_at.between(
                obs.observed_at - literal_column("interval '60 seconds'"),
                obs.observed_at + literal_column("interval '60 seconds'"),
            ),
            value(b, "fileObjectId") == value(a, "fileObjectId"),
            value(b, "process_observer_id").is_not_distinct_from(value(a, "process_observer_id")),
            value(b, "inotify_move_id") == value(a, "inotify_move_id"),
            or_(
                *(
                    value(b, k).is_distinct_from(value(a, k))
                    for k in (
                        "file_path",
                        "fromPath",
                        "fileContentStamp",
                        "fileChangeStamp",
                        "rename_paired",
                    )
                )
            ),
            ~select(1).where(newer.supersedes_observation_id == peer.observation_id).exists(),
        )
        .exists()
    )


def current_candidate():
    # 两种来源引用都要检查。旧候选可能没有有序列表，JSON null 不当作数组展开。
    provenance = orm.CandidateDetection.provenance

    def check(key):
        ids = provenance[key]
        array = case((func.jsonb_typeof(ids) == "array", ids))
        refs = func.jsonb_array_elements_text(array).table_valued("value")
        obs = orm.BehaviorObservation
        missing = (
            select(1)
            .select_from(refs)
            .outerjoin(
                obs,
                (obs.observation_id == refs.c.value)
                & (obs.source_tenant_id == orm.CandidateDetection.source_tenant_id),
            )
            .where(obs.observation_id.is_(None))
            .exists()
        )
        return current_evidence(array) & ~missing

    return check("observation_ids") & check("ordered_observation_ids")


def archive(
    db: AsyncSession, row: orm.ProbeIncident | orm.CrossDomainIncident, revision: int, reason: str
) -> None:
    from app.services.incident_model_review import case_version

    if row.publication_version >= revision:
        raise StaleSnapshot()
    probe = isinstance(row, orm.ProbeIncident)
    # 仅冻结已公开的案件字段和证据引用。原始观察、人工结论保留各自的访问边界。
    snapshot_body = {}
    for field in row.__table__.columns:
        if field.name == "weak_context":
            continue
        value = getattr(row, field.name)
        snapshot_body[field.name] = value.isoformat() if isinstance(value, datetime) else value
    db.add(
        orm.IncidentRevision(
            source_tenant_id=row.source_tenant_id,
            incident_id=row.incident_id,
            revision=row.publication_version,
            family="probe" if probe else "cross",
            scope_key=row.device_id if probe else row.account_id,
            retired_by=revision,
            reason=reason,
            case_version=case_version(row) if probe else None,
            snapshot=snapshot_body,
        )
    )
