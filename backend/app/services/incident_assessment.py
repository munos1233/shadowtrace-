"""案件复核的只读模型边界。模型只接收封闭的证据投影，返回值只用于人工阅读。"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.guardrails import OutputGuard
from app.core.llm.base import BaseLLMClient, LLMMessage, SQLAlchemyLLMCallAuditRecorder
from app.core.llm.factory import get_llm_client
from app.core.llm.mock_client import MockLLMClient
from app.core.sanitization import redact_sensitive_text
from app.orchestration.convergence_guard import ConvergenceGuard
from app.services.budget_service import BudgetService
from app.services.incident_review_evidence import CATEGORIES, GAPS, MAX_STEPS

AGENT = "incident_model_review"
PROMPT_KEY = "incident_model_review_v2"


class _Boundary(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        revalidate_instances="always",
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )


class _Step(_Boundary):
    index: int = Field(ge=1, le=MAX_STEPS)
    category: str
    seconds: float = Field(ge=0)


class _Projection(_Boundary):
    steps: list[_Step] = Field(min_length=2, max_length=MAX_STEPS)
    gaps: list[str] = Field(max_length=len(GAPS))

    def check(self) -> None:
        if self.steps[0].seconds != 0 or not set(self.gaps) <= GAPS:
            raise ValueError("案件复核投影无效")
        previous = 0.0
        for index, step in enumerate(self.steps, 1):
            if step.index != index or step.category not in CATEGORIES or step.seconds < previous:
                raise ValueError("案件复核步骤无效")
            previous = step.seconds


# 中文说明在服务端生成。模型无权补写来源原文、授权事实、执行指令或链接。
_EXPLANATIONS = {
    "needs_context": "现有步骤不足以区分授权活动和异常使用，需要补证。",
    "login_access": "异常登录后出现敏感读取，需要确认操作是否属于同一项业务。",
    "login_transfer": "异常登录后出现传输记录，需要核实发起者和传输目的。",
    "access_transfer": "读取后出现传输记录，先后顺序无法证明传输了所读内容。",
    "privilege_access": "权限变化后出现敏感读取，需核对授权范围与生效时间。",
    "repeated_transfer": "会话中存在多笔传输记录，应核对分片、重试和接收端结果。",
}
_ALTERNATIVES = {
    "authorized_activity": "可能属于已授权的日常业务，需与审批记录比对。",
    "scheduled_export": "计划内导出、备份或同步任务也可能出现这组步骤。",
    "session_misuse": "也需考虑同一会话被其他主体使用的可能。",
}
_CHECKS = {
    "verify_authorization": "查阅审批记录，核对业务范围、操作者与授权时段。",
    "verify_login": "核对登录判异依据与会话归属。",
    "verify_privilege": "核对授权生效、使用和撤销的时间顺序。",
    "trace_content": "核对读取对象和接收端记录是否有独立的内容关联证据。",
    "confirm_receipt": "核对接收端回执，合并分片并排除重复传输。",
}
_READ = {"sensitive_access", "bulk_read"}
_TRANSFER = {"egress"}
_CHAINS = {
    "login_access": ({"anomalous_login"}, _READ),
    "login_transfer": ({"anomalous_login"}, _TRANSFER),
    "access_transfer": (_READ, _TRANSFER),
    "privilege_access": ({"privilege_change"}, _READ),
    "repeated_transfer": (_TRANSFER, _TRANSFER),
}


class Assessment(_Boundary):
    conclusion: Literal["insufficient", "suspicious", "likely_benign"]
    explanation: Literal[
        "needs_context",
        "login_access",
        "login_transfer",
        "access_transfer",
        "privilege_access",
        "repeated_transfer",
    ]
    alternative: Literal["authorized_activity", "scheduled_export", "session_misuse"]
    next_check: Literal[
        "verify_authorization",
        "verify_login",
        "verify_privilege",
        "trace_content",
        "confirm_receipt",
    ]
    references: list[Annotated[int, Field(ge=1, le=MAX_STEPS)]] = Field(
        min_length=1, max_length=MAX_STEPS
    )

    def checked_references(self, projection: _Projection) -> list[int]:
        refs = sorted(set(self.references))
        if len(refs) != len(self.references) or refs[-1] > len(projection.steps):
            raise ValueError("复核引用与案件步骤不符")
        actions = [projection.steps[i - 1].category for i in refs]
        if self.explanation == "needs_context":
            if self.conclusion != "insufficient":
                raise ValueError("证据不足不能给出确定性结论")
        else:
            before, after = _CHAINS[self.explanation]
            if not any(
                first in before and last in after
                for i, first in enumerate(actions)
                for last in actions[i + 1 :]
            ):
                raise ValueError("复核依据与引用顺序不符")
        return refs


_PROMPT = (
    "你是案件只读复核员。steps 中 index 是证据序号，category 是动作，seconds 是相对秒数。"
    "gaps 代表已知限制。登录判异来自签发方，时序不证明因果，传输不证明内容或未授权，"
    "权限变更不证明权限被使用。只输出一个 JSON 对象，且仅使用以下字段与枚举。"
    "conclusion 取 insufficient、suspicious 或 likely_benign。"
    "references 为不重复的现有步骤序号整数数组，必须引用支持说明的完整顺序。"
    "证据不足时使用 insufficient 和 needs_context，至少引用一步。"
    "其他结论须引用至少两步，不可推断操作已获授权或建议自动处置。"
    "explanation、alternative、next_check 各选一个下列对应对象的英文键。"
    + json.dumps(
        {"explanation": _EXPLANATIONS, "alternative": _ALTERNATIVES, "next_check": _CHECKS},
        ensure_ascii=False,
    )
)


async def build_client(
    factory: async_sessionmaker[AsyncSession], settings: Settings
) -> BaseLLMClient:
    # 使用本次请求的审计工厂和应用已有的 Redis 池。收敛计数不写入事件工作记忆。
    from app.api.v1.deps import _get_redis

    live = settings.llm_mode.strip().lower() != "mock"
    if settings.is_production() and not live:
        raise ValueError("生产环境禁用模拟模型")
    budget = BudgetService(
        redis=_get_redis(),
        settings=settings,
        require_redis_reservation=live,
        attempt_redis_recovery=settings.budget_attempt_redis_recovery,
        recovery_interval_seconds=settings.budget_redis_recovery_interval_seconds,
    )
    return get_llm_client(
        settings=settings,
        require_usage=live,
        budget_service=budget,
        convergence_guard=ConvergenceGuard(),
        audit_recorder=SQLAlchemyLLMCallAuditRecorder(factory),
    )


async def assess(incident_id: str, projection: dict[str, Any], client: Any) -> dict[str, Any]:
    snapshot = _Projection.model_validate(projection)
    snapshot.check()
    response = await client.chat(
        [
            LLMMessage(role="system", content=_PROMPT),
            LLMMessage(role="user", content=snapshot.model_dump_json()),
        ],
        event_id=incident_id,
        agent_name=AGENT,
        prompt_key=PROMPT_KEY,
        temperature=0.1,
        max_tokens=2048,
        response_model=Assessment,
        # 案件复核的单次调用不能覆盖站点配置的更短时限。
        timeout=min(55, getattr(client, "timeout_seconds", 55)),
    )
    parsed = Assessment.model_validate(response.parsed)
    guarded = await OutputGuard(mode="enforce").validate(AGENT, parsed, {"event_id": incident_id})
    if not guarded.passed:
        raise ValueError("复核未通过输出校验")
    verdict = Assessment.model_validate(guarded.sanitized_output)
    model = response.model_name
    if (
        not isinstance(model, str)
        or not re.fullmatch(r"[\w][\w.:+/-]{0,127}", model)
        or (redact_sensitive_text(model) != model)
    ):
        raise ValueError("复核模型标识无效")
    return {
        "conclusion": verdict.conclusion,
        "explanation": _EXPLANATIONS[verdict.explanation],
        "alternative": _ALTERNATIVES[verdict.alternative],
        "next_check": _CHECKS[verdict.next_check],
        "references": verdict.checked_references(snapshot),
        "model_name": model,
        "simulated": isinstance(client, MockLLMClient) or model.casefold() == "mock-model",
    }
