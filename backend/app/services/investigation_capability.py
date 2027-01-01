"""按当前操作者、设备和事件证据计算调查能力。公开健康接口不承载这些字段。"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal
from app.core.config import Settings
from app.core.probe_access import PROBE_PRODUCTS, ProbeAccessPolicy
from app.models.enums import EventStatus
from app.services.action_approval_policy import APPROVAL_POLICY_VERSION
from app.services.analysis_admission import model_issue, pipeline_issue
from app.services.evidence_query_plan_service import (
    _ALLOWED_EVIDENCE_QUERY_TOOLS,
    order_tools,
    published_baseline,
)
from app.services.investigation_guidance import full_loop_available

_CLOSED = {EventStatus.CLOSED, EventStatus.FAILED}


def _source_ref(event: Any) -> Any:
    return getattr(event, "creation_source_ref", None)


def _ref_field(ref: Any, key: str) -> str | None:
    if ref is None:
        return None
    val = getattr(ref, key, None)
    if val is None and isinstance(ref, dict):
        val = ref.get(key)
    return str(val) if val else None


def _device_id(event: Any) -> str | None:
    return _ref_field(_source_ref(event), "connector_id")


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
    available_queries: frozenset[str] | set[str] | list[str] | None = None,
    source_confirmed: bool | None = None,
) -> dict[str, Any]:
    ref = _source_ref(event)
    device = _ref_field(ref, "connector_id")
    is_probe = _ref_field(ref, "source_product") in PROBE_PRODUCTS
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
    task_mode = (settings.task_mode or "background").strip().lower()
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

    is_real_settings = isinstance(settings, Settings)
    issue = model_issue(settings) if is_real_settings else None
    runtime = pipeline_issue(settings) if is_real_settings else None
    if issue:
        reasons.append(
            {"budget_disabled": "调查预算未启用", "price_unknown": "调查模型价格未登记"}.get(
                issue, "调查模型未配置或不可用"
            )
        )
    elif llm_mode not in {"mock", "live", "openai", "openai_compatible", "custom", "compatible"}:
        reasons.append("模型当前不可用")
    if runtime:
        reasons.append("当前配置不满足模拟分析管线要求。真实来源请配置 graph 并使用只读调查")

    required = published_baseline(event)
    if available_queries is not None:
        queries = order_tools(frozenset(available_queries) & _ALLOWED_EVIDENCE_QUERY_TOOLS)
        missing = order_tools(required.difference(queries))
    else:
        queries = []
        missing = order_tools(required) if required else []

    if available_queries is None and not required:
        evidence_mode = "simulated" if llm_mode == "mock" else "existing_only"
    elif not queries:
        evidence_mode = "existing_only"
    elif missing:
        evidence_mode = "partial"
    elif (
        str(getattr(settings, "tool_mode", "mock") or "mock").strip().lower() == "mock"
        and bool(getattr(settings, "simulation_enabled", False))
    ):
        evidence_mode = "simulated"
    else:
        evidence_mode = "active"

    can_analyze = bool(
        can_investigate and not closed and not primary_conflict and not issue and not runtime
    )
    can_propose = bool(can_analyze and can_respond and loop)
    if source_confirmed is False:
        can_propose = False
        reasons.append("主来源与当前发布证据不一致，需重新核对")
    if missing:
        can_propose = False
        reasons.append("必查证据域不完整，仅允许分析")
    elif available_queries is not None and not queries:
        reasons.append("仅使用已有证据，当前来源未提供可用的主动补证")
        if not is_probe:
            can_propose = False
    if can_analyze and not can_respond:
        reasons.append("可以分析，但不能提交处置方案")
    if can_analyze and can_respond and not loop:
        reasons.append("当前部署为仅分析模式，不能生成处置方案")

    version = evidence_version
    if version is None:
        version = getattr(event, "investigation_version", None) or 1
    required_list = order_tools(required)
    if available_queries is not None or is_real_settings:
        policy_material = [
            APPROVAL_POLICY_VERSION,
            orchestration,
            task_mode,
            llm_mode,
            issue,
            runtime,
            queries,
            required_list,
            source_confirmed,
            device,
            principal.subject,
            principal.tenant_id,
        ]
        policy_version = hashlib.sha256(
            json.dumps(policy_material, sort_keys=True).encode("utf-8")
        ).hexdigest()
    else:
        policy_version = APPROVAL_POLICY_VERSION
    return {
        "event_id": getattr(event, "event_id", None),
        "can_analyze": can_analyze,
        "can_review_evidence": bool(can_read),
        "can_propose_response": can_propose,
        "evidence_mode": evidence_mode,
        "available_queries": list(queries),
        "required_queries": required_list,
        "missing_queries": missing,
        "analysis_mode": "full_loop" if (loop and can_propose) or (loop and not missing and not (available_queries is not None and not queries and not is_probe) and source_confirmed is not False) else "analysis_only",
        "model_state": issue or ("mock" if llm_mode == "mock" else "configured"),
        "task_mode": task_mode,
        "disabled_reasons": reasons,
        "evidence_version": int(version),
        "policy_version": policy_version,
        "generate_report_default": True,
        "will_request_response": False,
    }
