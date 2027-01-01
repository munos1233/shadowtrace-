"""按当前操作者、设备和事件证据计算调查能力。公开健康接口不承载这些字段。"""

from __future__ import annotations

from typing import Any

from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal
from app.core.config import Settings
from app.core.probe_access import ProbeAccessPolicy
from app.models.enums import EventStatus
from app.services.action_approval_policy import APPROVAL_POLICY_VERSION
from app.services.investigation_guidance import full_loop_available

_CLOSED = {EventStatus.CLOSED, EventStatus.FAILED}


def _device_id(event: Any) -> str | None:
    ref = getattr(event, "creation_source_ref", None)
    if ref is None:
        return None
    return getattr(ref, "connector_id", None) or (
        ref.get("connector_id") if isinstance(ref, dict) else None
    )


def _grant(
    policy: ProbeAccessPolicy | None, principal: Principal, capability: str, device: str | None
) -> bool:
    if policy is None:
        return True
    if not device:
        return False
    return policy.can(principal, capability, device)


def investigation_capability(
    *,
    principal: Principal,
    event: Any,
    settings: Settings,
    policy: ProbeAccessPolicy | None,
    evidence_version: int | None = None,
) -> dict[str, Any]:
    device = _device_id(event)
    status = getattr(event, "status", None)
    closed = status in _CLOSED or getattr(status, "value", status) in {"closed", "failed"}
    analyst = principal.has_any_role([ROLE_ANALYST])
    reviewer = principal.has_any_role([ROLE_ANALYST, ROLE_APPROVER])
    can_read = reviewer and _grant(policy, principal, "read", device)
    can_investigate = analyst and _grant(policy, principal, "investigate", device)
    can_respond = analyst and _grant(policy, principal, "respond", device)
    orchestration = (settings.orchestration_mode or "graph").strip().lower()
    loop = full_loop_available(orchestration)
    llm_mode = (settings.llm_mode or "mock").strip().lower()
    reasons: list[str] = []
    if not can_read:
        reasons.append("当前账号不能读取该事件")
    if not analyst:
        reasons.append("当前账号没有调查角色")
    elif not can_investigate:
        reasons.append("当前账号没有该设备的调查授权")
    if closed:
        reasons.append("事件已结束，不能重新发起调查")
    primary_conflict = bool(getattr(event, "primary_conflict", False))
    if primary_conflict:
        reasons.append("主来源存在冲突，需人工核对")
    if llm_mode not in {"mock", "live", "openai", "compatible"}:
        reasons.append("模型当前不可用")
    can_analyze = bool(can_investigate and not closed and not primary_conflict)
    can_propose = bool(can_analyze and can_respond and loop)
    if can_analyze and not can_respond:
        reasons.append("可以分析，但不能提交处置方案")
    if can_analyze and can_respond and not loop:
        reasons.append("当前部署为仅分析模式，不能生成处置方案")
    version = evidence_version
    if version is None:
        version = getattr(event, "investigation_version", None) or 1
    return {
        "event_id": getattr(event, "event_id", None),
        "can_analyze": can_analyze,
        "can_review_evidence": bool(can_read),
        "can_propose_response": can_propose,
        "analysis_mode": "analysis_only" if not loop else "full_loop",
        "model_state": "mock" if llm_mode == "mock" else "configured",
        "task_mode": (settings.task_mode or "background").strip().lower(),
        "disabled_reasons": reasons,
        "evidence_version": int(version),
        "policy_version": APPROVAL_POLICY_VERSION,
        "generate_report_default": True,
        "will_request_response": False,
    }
