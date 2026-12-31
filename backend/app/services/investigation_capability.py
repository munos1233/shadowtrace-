"""按事件来源、站点授权和操作者权限计算调查与响应能力。"""

import hashlib
import json

from pydantic import BaseModel

from app.adapters.factory import adapter_view
from app.core.auth import ROLE_ANALYST, Principal
from app.core.config import Settings, TaskMode
from app.core.errors import InvestigationInProgressError
from app.db.models import SecurityEvent
from app.models.enums import EventStatus
from app.services.action_approval_policy import APPROVAL_POLICY_VERSION
from app.services.analysis_admission import model_issue, pipeline_issue, price_binding
from app.services.event_evidence import current_reference
from app.services.investigation_guidance import full_loop_available
from app.services.investigation_progress import TaskResponse, may_read_event


class InvestigationCapability(BaseModel):
    event_id: str
    connector_id: str | None = None
    configured: bool = False
    online: bool = False
    simulated: bool = False
    response_operations: list[dict[str, str]]
    can_analyze: bool
    can_review_evidence: bool
    can_propose_response: bool
    analysis_mode: str
    model_state: str
    task_mode: TaskMode
    orchestration_mode: str
    approval_policy_version: str
    auto_response_enabled: bool
    disabled_reasons: list[str]
    evidence_version: int
    policy_version: str
    active_task: TaskResponse | None = None


def capability(
    event: SecurityEvent, actor: Principal, settings: Settings
) -> InvestigationCapability:
    current = current_reference(event)
    ref = current or event.creation_source_ref or {}
    mode = settings.orchestration_mode.strip().lower()
    tenant = ref.get("source_tenant_id")
    in_scope = may_read_event(actor, settings, tenant)
    issue = model_issue(settings)
    runtime = pipeline_issue(settings)
    analyst = actor.has_any_role([ROLE_ANALYST]) and in_scope
    analyze = (
        analyst
        and event.status == EventStatus.NEW.value
        and not event.closed_at
        and not issue
        and not runtime
    )
    view = adapter_view(settings, ref)
    simulated = view.simulated
    operations = (
        view.operations()
        if in_scope
        and current is not None
        and not event.closed_at
        and actor.has_any_role(["analyst", "approver", "disposition_operator", "admin"])
        else []
    )
    available = full_loop_available(mode) and bool(operations)
    reasons = []
    if not analyst:
        reasons.append("无调查权限")
    if issue:
        reasons.append(
            {"budget_disabled": "调查预算未启用", "price_unknown": "调查模型价格未登记"}.get(
                issue, "调查模型未配置或不可用"
            )
        )
    if runtime:
        reasons.append("当前配置不满足模拟分析管线要求。真实来源请配置 graph 并使用只读调查")
    if event.status != EventStatus.NEW.value or event.closed_at:
        reasons.append("事件已进入调查或终态")
    if event.primary_conflict:
        reasons.append("主来源存在冲突，需人工核对")
    if not full_loop_available(mode):
        reasons.append("部署仅允许分析")
    elif not operations:
        reasons.append("此来源没有已验证的处置能力")
    # 策略和证据分开校验。无关的运行状态变化不改变预览依据。
    policy = [
        APPROVAL_POLICY_VERSION,
        mode,
        settings.task_mode,
        settings.llm_mode,
        settings.llm_primary_model,
        settings.llm_fallback_models,
        settings.llm_api_base_url,
        price_binding(settings),
        issue,
        settings.adapter_version,
        settings.budget_enabled,
        settings.app_env,
        settings.source_mode,
        settings.disposition_mode,
        settings.disposition_adapter_kind,
        settings.tool_mode,
        settings.auto_response_enabled,
        settings.auto_investigate_enabled,
        settings.allow_live_side_effects,
        settings.allow_xdr_writeback,
        runtime,
        simulated,
        view.binding(settings, ref),
        view.manifest.model_dump(mode="json"),
        analyst,
        actor.subject,
        actor.tenant_id,
        event.event_id,
        ref.get("source_product"),
        ref.get("connector_id"),
    ]
    return InvestigationCapability(
        event_id=event.event_id,
        connector_id=ref.get("connector_id") if in_scope else None,
        configured=in_scope and view.configured,
        online=in_scope and view.online,
        simulated=in_scope and simulated,
        response_operations=operations,
        can_analyze=analyze,
        can_review_evidence=actor.has_read_access() and in_scope,
        can_propose_response=analyze and available,
        analysis_mode="full_loop" if available and analyst else "analysis_only",
        model_state=issue
        or ("simulated" if settings.llm_mode.strip().lower() == "mock" else "configured"),
        task_mode=settings.task_mode,
        orchestration_mode=mode,
        approval_policy_version=APPROVAL_POLICY_VERSION,
        auto_response_enabled=bool(
            settings.auto_response_enabled
            and settings.auto_investigate_enabled
            and simulated
            and available
            and analyze
        ),
        disabled_reasons=reasons,
        evidence_version=event.investigation_version,
        policy_version=hashlib.sha256(json.dumps(policy).encode()).hexdigest(),
    )


def check_versions(
    value: InvestigationCapability, evidence_version: int | None, policy_version: str | None
) -> None:
    if (evidence_version is not None or policy_version is not None) and (
        evidence_version != value.evidence_version or policy_version != value.policy_version
    ):
        raise InvestigationInProgressError(
            "调查证据或策略已变更，请重新预览", error_code="investigation_preview_changed"
        )
