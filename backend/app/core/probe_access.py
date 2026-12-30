"""单组织探针部署的设备授权。所有授权来自只读服务端清单。"""

from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import and_, select

from app.db import models as orm
from app.db.session import get_session_factory

PROBE_PRODUCTS = ("ohos_edr_probe", "ohos_probe")


def probe_action_digest(action: Any) -> str:
    body = [
        action.action_id, action.event_id, action.plan_revision,
        action.tool_name, action.target_type, action.target, action.parameters,
    ]
    encoded = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


class DeviceGrants(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    read: frozenset[str] = frozenset()
    investigate: frozenset[str] = frozenset()
    respond: frozenset[str] = frozenset()
    evidence: frozenset[str] = frozenset()
    ops: bool = False


class ProbeAccessPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant_id: str = Field(min_length=1, max_length=128)
    devices: frozenset[str] = Field(min_length=1, max_length=10000)
    independent_review: bool = Field(default=False, strict=True)
    subjects: dict[str, DeviceGrants] = Field(min_length=1, max_length=10000)

    @model_validator(mode="after")
    def check_grants(self) -> ProbeAccessPolicy:
        if self.tenant_id != self.tenant_id.strip() or not self.tenant_id.strip():
            raise ValueError("invalid tenant identity")
        for subject, grant in self.subjects.items():
            if not subject.strip() or subject != subject.strip() or len(subject) > 256:
                raise ValueError("invalid subject identity")
            if not grant.read <= self.devices or not (grant.investigate | grant.respond | grant.evidence) <= grant.read:
                raise ValueError("device grants must reference enrolled devices with read access")
        if any(
            not device.strip() or device != device.strip() or len(device) > 128
            for device in self.devices
        ):
            raise ValueError("invalid device identity")
        return self

    def grants_for(self, principal: Any) -> DeviceGrants:
        if principal.tenant_id != self.tenant_id:
            return DeviceGrants()
        return self.subjects.get(principal.subject, DeviceGrants())

    def can(self, principal: Any, capability: str, device: str) -> bool:
        return device in getattr(self.grants_for(principal), capability)


def _version(st: os.stat_result) -> tuple[int, ...]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@lru_cache(maxsize=4)
def _load(path: str, version: tuple[int, ...]) -> ProbeAccessPolicy:
    # 同名原子替换和原地修改均使缓存失效。读取期间变化时拒绝使用旧授权。
    with Path(path).open("rb") as stream:
        if _version(os.fstat(stream.fileno())) != version:
            raise ValueError("probe access policy changed while opening")
        data = stream.read(1024 * 1024 + 1)
        if _version(os.fstat(stream.fileno())) != version:
            raise ValueError("probe access policy changed while reading")
    if len(data) > 1024 * 1024:
        raise ValueError("probe access policy exceeds 1 MiB")
    return ProbeAccessPolicy.model_validate(json.loads(data))


def probe_access_policy() -> ProbeAccessPolicy | None:
    path = os.environ.get("OHOS_PROBE_ACCESS_POLICY", "").strip()
    if not path:
        return None
    version = _version(os.stat(path))
    policy = _load(path, version)
    if _version(os.stat(path)) != version:
        raise ValueError("probe access policy changed during validation")
    return policy


def policy_version() -> str:
    # 同一份挂载文件的修订号。重启稳定，撤销后恢复相同授权也需要重新送审。
    path = os.environ.get("OHOS_PROBE_ACCESS_POLICY", "").strip()
    if not path:
        return ""
    before = _version(os.stat(path))
    result = _policy_digest(path, before)
    if _version(os.stat(path)) != before:
        raise ValueError("probe access policy changed")
    return result


@lru_cache(maxsize=4)
def _policy_digest(path, version):
    policy = _load(path, version)
    body = [policy.tenant_id, sorted(policy.devices), version[3], [
        [key, sorted(g.read), sorted(g.respond), sorted(g.evidence), g.ops,
         *([sorted(g.investigate)] if g.investigate else [])]
        for key, g in sorted(policy.subjects.items())
    ]]
    if policy.independent_review:
        body.append("independent_review")
    return hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()


def high_risk_dependency_ok(policy: ProbeAccessPolicy | None, *, production: bool) -> bool:
    """P1-17：生产模式下缺少访问策略依赖时拒绝高风险动作（respond/evidence/ops）。

    单组织隔离部署首发；共享多租户须先逐项跨组织拒绝测试并接入实际 IdP（框架/板验待）。
    """
    return not (production and policy is None)


def cross_org_grants(principal: Any, policy: ProbeAccessPolicy) -> DeviceGrants:
    """P1-17：跨组织主体一律空授权（注册/查询/处置/证据/审批/重放/导出逐项拒绝的基础）。"""
    return policy.grants_for(principal)


def event_scope_filter(tenant: str, devices: frozenset[str]):
    ref = orm.SecurityEvent.creation_source_ref
    return and_(
        ref["source_product"].as_string().in_(PROBE_PRODUCTS),
        ref["source_tenant_id"].as_string() == tenant,
        ref["connector_id"].as_string().in_(devices),
    )


def event_is_in_scope(ref: Any, policy: ProbeAccessPolicy, devices: frozenset[str]) -> bool:
    return (
        isinstance(ref, dict)
        and ref.get("source_product") in PROBE_PRODUCTS
        and (ref.get("source_tenant_id") == policy.tenant_id and ref.get("connector_id") in devices)
    )


async def subscription_sources(event_ids: set[str]) -> dict[str, Any]:
    """只加载已订阅事件的归属，每批查询最多 128 项。"""
    if not event_ids:
        return {}
    ids = sorted(event_ids)
    result = {}
    async with get_session_factory()() as db:
        for start in range(0, len(ids), 128):
            rows = await db.execute(
                select(orm.SecurityEvent.event_id, orm.SecurityEvent.creation_source_ref).where(
                    orm.SecurityEvent.event_id.in_(ids[start : start + 128])
                )
            )
            result.update(rows.all())
    return result


async def event_read_allowed(event_id: str, principal: Any) -> bool:
    policy = probe_access_policy()
    if policy is None:
        from app.core.config import get_settings

        return not get_settings().is_production()
    async with get_session_factory()() as db:
        ref = await db.scalar(
            select(orm.SecurityEvent.creation_source_ref).where(
                orm.SecurityEvent.event_id == event_id
            )
        )
    return event_is_in_scope(ref, policy, policy.grants_for(principal).read)


async def probe_dispatch_allowed(
    db, event_id: str, action_id: str, revision: int, device_id: str, source_locator: Any,
    *, action_digest: str | None = None, approval_id: str | None = None,
) -> bool:
    policy = probe_access_policy()
    if policy is None:
        from app.core.config import get_settings

        # P1-17：生产缺访问策略依赖 → 拒绝高风险派发；非生产仅允许无摘要的只读路径。
        if not high_risk_dependency_ok(None, production=get_settings().is_production()):
            return False
        return action_digest is None
    ref = await db.scalar(
        select(orm.SecurityEvent.creation_source_ref).where(orm.SecurityEvent.event_id == event_id)
    )
    target_scope = frozenset({device_id})
    if not event_is_in_scope(ref, policy, target_scope) or not event_is_in_scope(
        source_locator, policy, target_scope
    ):
        return False
    if any(ref.get(key) != source_locator.get(key) for key in
           ("source_product", "source_kind", "source_object_id")):
        return False
    # 冻结告警用于历史解释。最新执行反证对批准和排队后的实际下发同样有效。
    from app.adapters.contracts import get_telemetry_evidence_port

    evidence_port = get_telemetry_evidence_port()

    source = orm.SourceObject
    latest = (await db.execute(select(source.normalized, source.raw_payload).where(
        *(getattr(source, k) == ref.get(k) for k in (
            "source_product", "source_tenant_id", "connector_id", "source_kind", "source_object_id"
        )),
        source.normalized["source_event_name"].astext == "PROC_EXEC",
    ))).first()
    recovery = False
    if approval_id:
        record = await db.get(orm.ApprovalRecordORM, approval_id)
        detail = (record.detail or {}).get("autonomy") if record else None
        if detail:
            from app.services.probe_autonomy import still_allowed

            action = await db.get(orm.Action, action_id)
            if not action or not await still_allowed(db, action, detail):
                return False
            if action.action_category == "rollback":
                from app.services.probe_compensation import can_deliver

                recovery = await can_deliver(db, action, device_id)
                if not recovery:
                    return False
    if latest and not recovery and (
        evidence_port.projection_denial(latest[0])
        or evidence_port.withdrawn(evidence_port.current_frame(latest[0]) or latest[1])
    ):
        return False
    approval = orm.ApprovalRecordORM
    decision = (
        await db.execute(
            select(approval.operator, approval.detail["idempotency"]["operation"].as_string(),
                   approval.detail["probe_action_sha256"].as_string(), approval.decided_at,
                   approval.detail["manual_draft"], approval.approval_id, approval.detail["approval_freeze"])
            .where(
                approval.action_id == action_id,
                approval.event_id == event_id,
                approval.plan_revision == revision,
            )
            .order_by(approval.approval_cycle.desc())
            .limit(1)
        )
    ).first()
    grants = policy.subjects.get(decision[0]) if decision and decision[1] == "approve" and decision[3] else None
    if action_digest is not None and not approval_id:
        return False
    if approval_id is not None and (decision is None or decision[5] != approval_id):
        return False
    if approval_id is not None:
        freeze = decision[6]
        if (not isinstance(freeze, dict) or freeze.get("approval_id") != approval_id
                or not freeze.get("target_state_version")
                or freeze.get("revocation_version") != policy_version()
                or policy is not probe_access_policy()):
            return False
    if action_digest is not None and (decision is None or decision[2] != action_digest):
        return False
    if grants is None or device_id not in grants.respond:
        return False
    draft = decision[4]
    if draft is not None:
        if not isinstance(draft, dict) or draft.get("device_id") != device_id:
            return False
        creator = policy.subjects.get(draft.get("requester"))
        if creator is None or device_id not in creator.respond:
            return False
        if draft.get("operation_code") == "COLLECT_EVIDENCE" and (
            device_id not in creator.evidence or device_id not in grants.evidence
        ):
            return False
    return True
