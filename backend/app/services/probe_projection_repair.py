"""定向修复探针缺动作投影。只写观察、关联进度及命中的失败行。"""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Literal

import orjson
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.db.models import BehaviorObservationProjectionFailure as Failure
from app.db.models import SourceObject as Source
from app.ingestion.probe_telemetry import PROBE_EVENT_NAMES, REPAIRABLE_EVENTS
from app.services.behavior_observation_service import BehaviorObservationService


class RepairScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    tenant: str = Field(min_length=1, max_length=128)
    connector: str = Field(min_length=1, max_length=128)
    product: Literal["ohos_edr_probe", "ohos_probe"] = "ohos_edr_probe"
    schema_version: Literal["1.0", "1.1"]
    revision: int = Field(ge=1, le=2**31 - 1)
    since: AwareDatetime
    until: AwareDatetime
    event: str | None = Field(default=None, min_length=1, max_length=128)
    unmapped: bool = False
    after: str | None = Field(default=None, min_length=1, max_length=128)
    limit: int = Field(default=64, ge=1, le=64)

    @model_validator(mode="after")
    def check_window(self) -> RepairScope:
        if self.since >= self.until:
            raise ValueError("起始时间必须早于结束时间")
        if self.event and not self.unmapped and self.event not in REPAIRABLE_EVENTS:
            raise ValueError("该事件不属于本次回填目录")
        return self


def _query(scope: RepairScope):
    name = Source.normalized["source_event_name"].astext
    stmt = (
        select(Source, Failure)
        .options(defer(Source.raw_payload, raiseload=True))
        .join(Failure, Failure.source_record_id == Source.source_record_id)
        .where(
            Failure.source_tenant_id == scope.tenant,
            Failure.status == "dead_letter",
            Failure.error_category.in_(("projection_non_retryable", "probe_mapping_required")),
            Failure.detail["message"].astext == "empty_probe_action",
            Source.source_tenant_id == scope.tenant,
            Source.connector_id == scope.connector,
            Source.source_product == scope.product,
            Source.source_kind == "alert",
            Source.schema_version == scope.schema_version,
            Source.current_state_version == scope.revision,
            Source.ingested_at >= scope.since,
            Source.ingested_at < scope.until,
        )
        .order_by(Failure.failure_id)
        .limit(scope.limit)
    )
    # 旧失败行没有版本字段，只能证明首版。更正后的来源必须有对应版本的失败证据。
    revision = Failure.detail["source_revision"].astext
    version = Failure.detail["source_schema"].astext
    proof = (revision == str(scope.revision)) & (version == scope.schema_version)
    if scope.revision == 1:
        proof |= revision.is_(None) & version.is_(None)
    stmt = stmt.where(proof)
    if scope.unmapped:
        stmt = stmt.where(name.is_(None) | name.not_in(sorted(PROBE_EVENT_NAMES)))
    else:
        stmt = stmt.where(
            name.in_(sorted(REPAIRABLE_EVENTS)),
            Source.normalized["action"].astext.is_(None)
            | (Source.normalized["action"].astext == ""),
            Source.normalized["event_action"].astext.is_(None)
            | (Source.normalized["event_action"].astext == ""),
        )
    if scope.event:
        stmt = stmt.where(name == scope.event)
    if scope.after:
        stmt = stmt.where(Failure.failure_id > scope.after)
    return stmt


async def repair_batch(
    factory: async_sessionmaker[AsyncSession], scope: RepairScope, *, apply: str | None = None
) -> dict[str, Any]:
    """默认只读。执行前在同一事务中再次核对预览内容，失败整批回滚。"""
    if apply is not None and scope.unmapped:
        raise ValueError("待映射记录只支持查询")
    statement = _query(scope)
    if apply is not None:
        statement = statement.with_for_update(of=(Source, Failure))
    async with factory() as db, db.begin():
        rows = (await db.execute(statement)).all()
        snapshot = hashlib.sha256(scope.model_dump_json().encode())
        counts: Counter[str] = Counter()
        ids = []
        for source, failure in rows:
            name = str(source.normalized.get("source_event_name") or "")[:128]
            counts[name] += 1
            ids.append(
                {
                    "source_record_id": source.source_record_id,
                    "failure_id": failure.failure_id,
                    "event": name,
                }
            )
            snapshot.update(
                orjson.dumps(
                    [
                        failure.failure_id,
                        failure.updated_at,
                        failure.error_category,
                        failure.detail,
                        source.source_record_id,
                        source.source_object_id,
                        source.current_state_version,
                        source.raw_payload_hash,
                        source.normalized,
                        source.source_updated_at,
                        source.current_concurrency_token,
                        source.ingested_at,
                    ],
                    option=orjson.OPT_SORT_KEYS,
                )
            )
        digest = snapshot.hexdigest()
        if apply is not None and rows and apply != digest:
            raise ValueError("预览范围或来源版本已变更，请重新预览")
        resolved = 0
        if apply is not None:
            service = BehaviorObservationService(factory)
            for source, failure in rows:
                observation = await service.project_source_object(
                    source.source_record_id, session=db, repair_failure_id=failure.failure_id
                )
                expected = REPAIRABLE_EVENTS[source.normalized["source_event_name"]]
                if (
                    observation is None
                    or (observation.category, observation.action) != expected
                    or observation.provenance.source_record_id != source.source_record_id
                    or observation.source_ref.source_revision != scope.revision
                    or observation.source_ref.connector_id != scope.connector
                ):
                    raise ValueError("投影与来源版本不一致")
                resolved += 1
        return {
            "mode": "unmapped" if scope.unmapped else "preview" if apply is None else "apply",
            "selected": len(rows),
            "resolved": resolved,
            "events": dict(counts),
            "rows": ids,
            "cursor": rows[-1][1].failure_id if len(rows) == scope.limit else None,
            "digest": digest if rows and not scope.unmapped else None,
        }
