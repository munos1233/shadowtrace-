"""Rule-based default investigation plans per EventType (ISSUE-049).

These are used when LLM is unavailable. Each plan provides a minimal but safe
investigation path that keeps the main pipeline running (降级策略) for the 9
OpenHarmony EDR probe categories.
"""

from __future__ import annotations

from collections.abc import Callable

from app.models.agent_io import ExecutionPlan, PlanBudget, PlanStep
from app.models.enums import EventType

PlanBuilder = Callable[[str, str, bool], ExecutionPlan]

# Probe categories aggregate local device session events within 10 minutes;
# no external query_* tools are required.
SEVEN_EVIDENCE_TOOLS: list[str] = []

MIN_PLAN_STEPS = 4


def _build_standard_plan(
    event_id: str,
    plan_id: str,
    evidence_steps: list[tuple[str, str, list[str], str]],
    *,
    include_rag: bool = False,
    include_graph: bool = True,
) -> ExecutionPlan:
    """Build a standard plan from evidence step specs plus graph, rag, risk + response."""
    steps: list[PlanStep] = []
    for idx, (goal, agent, tools, criteria) in enumerate(evidence_steps, start=1):
        steps.append(
            PlanStep(
                step_order=idx,
                step_goal=goal,
                assigned_agent=agent,  # type: ignore[arg-type]
                required_tools=tools,
                success_criteria=criteria,
            )
        )
    offset = len(steps)

    if include_graph:
        offset += 1
        steps.append(
            PlanStep(
                step_order=offset,
                step_goal="构建实体关系图：从探针事件与同设备关联证据中派生节点与边",
                assigned_agent="graph_agent",
                required_tools=[],
                success_criteria="产出单事件实体关系图（进程/文件/IP/应用）",
            )
        )

    if include_rag:
        offset += 1
        steps.append(
            PlanStep(
                step_order=offset,
                step_goal="匹配ATT&CK技术与历史案例：检索五类知识库",
                assigned_agent="rag_agent",
                required_tools=[],
                success_criteria="返回至少1条技术匹配、误报/历史案例或剧本引用",
            )
        )

    offset += 1
    steps.append(
        PlanStep(
            step_order=offset,
            step_goal="综合风险评估：基于探针事件及关联证据计算风险分数",
            assigned_agent="risk_agent",
            required_tools=[],
            success_criteria="产出risk_score >= 0且包含风险因子",
        )
    )
    offset += 1
    steps.append(
        PlanStep(
            step_order=offset,
            step_goal="生成处置方案：根据风险等级规划 OpenHarmony 探针真实处置动作",
            assigned_agent="response_agent",
            required_tools=[],
            success_criteria="产出合法探针操作码处置Action或人工复核建议",
        )
    )

    return ExecutionPlan(
        plan_id=plan_id,
        event_id=event_id,
        steps=steps,
        budget=PlanBudget(),
        revision=0,
        degraded=True,
    )


def _make_probe_plan_builder(category_label: str, evidence_goal: str) -> PlanBuilder:
    def _builder(event_id: str, plan_id: str, rag_enabled: bool) -> ExecutionPlan:
        return _build_standard_plan(
            event_id,
            plan_id,
            evidence_steps=[
                (
                    evidence_goal,
                    "evidence_agent",
                    [],
                    f"完成 {category_label} 当前事件与同设备10分钟关联证据聚合",
                ),
            ],
            include_graph=True,
            include_rag=True if rag_enabled else True,
        )

    return _builder


DEFAULT_PLANS: dict[EventType, PlanBuilder] = {
    EventType.A1_PROCESS: _make_probe_plan_builder(
        "A1_PROCESS",
        "进程取证：聚合当前设备10分钟内同pid/bundle_name/file_path的进程与行为事件",
    ),
    EventType.A2_FILE: _make_probe_plan_builder(
        "A2_FILE",
        "文件变更取证：聚合当前设备10分钟内同file_path/pid/bundle_name的文件监控与进程事件",
    ),
    EventType.A3_NETWORK: _make_probe_plan_builder(
        "A3_NETWORK",
        "网络外联取证：聚合当前设备10分钟内同remote_ip/pid/bundle_name的外联流与进程事件",
    ),
    EventType.A4_MEM_INJECT: _make_probe_plan_builder(
        "A4_MEM_INJECT",
        "内存注入取证：聚合当前设备10分钟内同pid/bundle_name的内存注入与调试行为事件",
    ),
    EventType.A5_PERSISTENCE: _make_probe_plan_builder(
        "A5_PERSISTENCE",
        "持久化与包变更取证：聚合当前设备10分钟内同bundle_name/file_path的包安装与驻留事件",
    ),
    EventType.A7_BASELINE: _make_probe_plan_builder(
        "A7_BASELINE",
        "安全基线取证：聚合当前设备10分钟内的基线核查与配置异常事件",
    ),
    EventType.A8_HAP_PERM: _make_probe_plan_builder(
        "A8_HAP_PERM",
        "敏感权限监听取证：聚合当前设备10分钟内同bundle_name/pid的相机与麦克风活跃事件",
    ),
    EventType.A9_SYS_LOG: _make_probe_plan_builder(
        "A9_SYS_LOG",
        "系统安全日志取证：聚合当前设备10分钟内同bundle_name/pid的HiSysEvent安全事件",
    ),
    EventType.B1_DSOFTBUS: _make_probe_plan_builder(
        "B1_DSOFTBUS",
        "分布式软总线取证：聚合当前设备10分钟内同remote_ip/bundle_name/pid的软总线事件",
    ),
}


def get_default_plan(
    event_id: str,
    event_type: EventType,
    plan_id: str,
    *,
    rag_enabled: bool = False,
) -> ExecutionPlan:
    """Return the rule-based default plan for the given OpenHarmony probe category."""
    builder = DEFAULT_PLANS.get(event_type, DEFAULT_PLANS[EventType.A1_PROCESS])
    return builder(event_id, plan_id, rag_enabled)


def get_revised_default_plan(
    event_id: str,
    event_type: EventType,
    plan_id: str,
    revision: int,
    failure_reason: str,
    *,
    rag_enabled: bool = False,
) -> ExecutionPlan:
    """Deterministic revised plan when LLM revision fails."""
    base = get_default_plan(event_id, event_type, plan_id, rag_enabled=rag_enabled)
    expansion = PlanStep(
        step_order=1,
        step_goal=f"Revised probe evidence correlation (rev {revision}): {failure_reason[:120]}",
        assigned_agent="evidence_agent",
        required_tools=[],
        success_criteria="Same-device 10-minute probe evidence correlation re-executed",
    )
    steps: list[PlanStep] = [expansion]
    order = 2
    for step in base.steps:
        if step.assigned_agent == "evidence_agent":
            continue
        steps.append(
            PlanStep(
                step_order=order,
                step_goal=step.step_goal,
                assigned_agent=step.assigned_agent,
                required_tools=list(step.required_tools),
                success_criteria=step.success_criteria,
            )
        )
        order += 1
    return ExecutionPlan(
        plan_id=plan_id,
        event_id=event_id,
        steps=steps,
        budget=PlanBudget(),
        revision=revision,
        revise_reason=failure_reason,
        degraded=True,
    )


__all__ = [
    "DEFAULT_PLANS",
    "MIN_PLAN_STEPS",
    "SEVEN_EVIDENCE_TOOLS",
    "get_default_plan",
    "get_revised_default_plan",
]
