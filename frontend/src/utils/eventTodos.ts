/** Event detail todo computation (ISSUE-210). */

import type { Action } from "../types/action";
import type { EventDetailResponse, EventEvidenceResponse } from "../types/event";
import type { EventWriteback } from "../hooks/useEventDetail";
import { isSideEffectProjectionDegraded } from "./sideEffectLabels";

export type EventTodoKind =
  | "approval_pending"
  | "report_pending"
  | "memory_review"
  | "writeback_resolve"
  | "effect_review"
  | "side_effects_pending"
  | "close_blocked"
  | "close_ready"
  | "decision_basis"
  | "evidence_conflicts"
  | "evidence_gaps";

export interface EventTodoItem {
  id: string;
  kind: EventTodoKind;
  label: string;
  description?: string;
  tabKey?: string;
  externalHref?: string;
  priority: number;
}

const POST_ANALYSIS_STATUSES = new Set([
  "scoring",
  "planning_response",
  "waiting_approval",
  "executing_response",
  "verifying",
  "reporting",
  "closed",
  "failed",
]);

export function hasInvestigationReport(detail: EventDetailResponse): boolean {
  const snap = detail.event.event_context_snapshot;
  if (snap?.report_generated === true) return true;
  const report = snap?.report;
  return Boolean(report && typeof report === "object" && Object.keys(report).length > 0);
}

export function isAnalysisComplete(detail: EventDetailResponse): boolean {
  if (detail.analysis_only_complete) {
    return true;
  }
  const phase = detail.response_phase_state;
  if (phase && phase !== "not_started" && phase !== "analysis_in_progress") {
    return true;
  }
  return POST_ANALYSIS_STATUSES.has(detail.event.status);
}

export function hasWaitingApproval(actions: Action[]): boolean {
  return actions.some((action) => action.status === "waiting_approval");
}

export function unknownActions(actions: Action[]): Action[] {
  return actions.filter((action) => action.status === "unknown" && !action.effect_review_since);
}

export function unknownWritebacks(writebacks: EventWriteback[]): EventWriteback[] {
  return writebacks.filter((item) => item.status === "unknown");
}

export function needsWritebackResolve(
  detail: EventDetailResponse,
  actions: Action[],
  writebacks: EventWriteback[],
): boolean {
  if (detail.execution_substate === "waiting_writeback") {
    return true;
  }
  if (detail.execution_substate === "manual_resolution") {
    return true;
  }
  if ((detail.pending_writeback_count ?? 0) > 0 && detail.writeback_overall_status === "unknown") {
    return true;
  }
  return unknownActions(actions).length > 0 || unknownWritebacks(writebacks).length > 0;
}

export function canCloseEvent(detail: EventDetailResponse): boolean {
  if (detail.event.status === "closed") {
    return false;
  }
  if (detail.next_recommended_action !== "close") {
    return false;
  }
  // Mirror backend CLOSED side-effect gate: do not advertise close_ready while
  // gate-applicable outstanding remains or projection counts are degraded (-1).
  if (
    isSideEffectProjectionDegraded(
      detail.gate_applicable_outstanding_count,
      detail.outstanding_side_effect_count,
    )
  ) {
    return false;
  }
  if ((detail.gate_applicable_outstanding_count ?? 0) > 0) {
    return false;
  }
  return true;
}

export interface BuildEventTodosInput {
  detail: EventDetailResponse;
  actions: Action[];
  writebacks: EventWriteback[];
  evidenceDetail: EventEvidenceResponse | null;
  pendingMemoryReviewCount?: number;
}

export function buildEventTodos(input: BuildEventTodosInput): EventTodoItem[] {
  const { detail, actions, writebacks, evidenceDetail, pendingMemoryReviewCount = 0 } = input;
  const todos: EventTodoItem[] = [];
  const hasReport = hasInvestigationReport(detail);
  const analysisComplete = isAnalysisComplete(detail);
  const closeAllowed = canCloseEvent(detail);

  if (hasWaitingApproval(actions)) {
    todos.push({
      id: "approval-pending",
      kind: "approval_pending",
      label: "审批待处理",
      description: "存在 waiting_approval 动作，请前往审批中心或动作表处理。",
      tabKey: "actions",
      externalHref: `/approvals?event_id=${encodeURIComponent(detail.event.event_id)}`,
      priority: 10,
    });
  }

  if (analysisComplete && !hasReport && detail.event.status !== "closed") {
    todos.push({
      id: "report-pending",
      kind: "report_pending",
      label: "待生成报告",
      description: "分析已完成但尚无报告快照，请打开报告 Tab 确认或触发生成。",
      tabKey: "report",
      priority: 20,
    });
  }

  if (pendingMemoryReviewCount > 0) {
    todos.push({
      id: "memory-review",
      kind: "memory_review",
      label: "待知识审核",
      description: `${pendingMemoryReviewCount} 条与本事件相关的 pending 候选待审核。`,
      externalHref: `/knowledge/reviews?event_id=${encodeURIComponent(detail.event.event_id)}`,
      priority: 30,
    });
  }

  if (actions.some(action => action.effect_review_since && action.status === "unknown")) {
    todos.push({
      id: "effect-review",
      kind: "effect_review",
      label: "实体效果读回超期",
      description: "外部已受理，执行结果未知。请在审批中心复核，后台只查单。",
      tabKey: "actions",
      externalHref: `/approvals?event_id=${encodeURIComponent(detail.event.event_id)}`,
      priority: 39,
    });
  }
  if (needsWritebackResolve(detail, actions, writebacks)) {
    todos.push({
      id: "writeback-resolve",
      kind: "writeback_resolve",
      label: "写回待处理",
      description: "存在 UNKNOWN 写回或需人工裁决的处置状态。",
      tabKey: "writeback",
      priority: 40,
    });
  }

  const gateOutstanding = detail.gate_applicable_outstanding_count ?? 0;
  const sideEffectDegraded = isSideEffectProjectionDegraded(
    detail.gate_applicable_outstanding_count,
    detail.outstanding_side_effect_count,
  );
  if (
    detail.event.status !== "closed" &&
    (gateOutstanding > 0 || sideEffectDegraded)
  ) {
    const outstandingCount = detail.outstanding_side_effects?.length ?? gateOutstanding;
    todos.push({
      id: "side-effects-pending",
      kind: "side_effects_pending",
      label: sideEffectDegraded
        ? "关单受阻：副作用投影不可用"
        : `关单受阻：${gateOutstanding} 项门禁副作用待收敛`,
      description: sideEffectDegraded
        ? "副作用计数降级（-1），请刷新事件详情或查看运营要素中的收敛明细。"
        : outstandingCount > 0
          ? `结构化 outstanding 列表已展示在运营要素区（${outstandingCount} 条）。`
          : "存在未收敛的门禁副作用，请查看运营要素中的 outstanding 列表。",
      // Panel lives in 运营要素 (above tabs); no Actions-tab jump.
      priority: 45,
    });
  }

  if (closeAllowed && !hasReport) {
    todos.push({
      id: "close-blocked",
      kind: "close_blocked",
      label: "结案受阻：先生成报告",
      description: "当前 guidance 允许结案，但缺少报告快照。",
      tabKey: "report",
      priority: 50,
    });
  } else if (closeAllowed && hasReport) {
    todos.push({
      id: "close-ready",
      kind: "close_ready",
      label: "可结案",
      description: detail.phase_message ?? "报告已就绪，可执行结案。",
      priority: 60,
    });
  }

  const gapCount =
    evidenceDetail?.gaps?.length ??
    detail.event.event_context_snapshot?.evidence_output?.gaps?.length ??
    0;
  const conflictCount =
    evidenceDetail?.conflicts?.length ??
    detail.event.event_context_snapshot?.evidence_output?.conflicts?.length ??
    0;

  if (conflictCount > 0) {
    todos.push({
      id: "evidence-conflicts",
      kind: "evidence_conflicts",
      label: `证据冲突（${conflictCount}）`,
      description: "存在相互矛盾的证据条目，请查看证据 Tab 核对来源。",
      tabKey: "evidence",
      priority: 69,
    });
  }

  if (gapCount > 0) {
    todos.push({
      id: "evidence-gaps",
      kind: "evidence_gaps",
      label: `证据缺口（${gapCount}）`,
      description: "存在未补齐的证据来源，请查看证据 Tab。",
      tabKey: "evidence",
      priority: 70,
    });
  }

  todos.push({
    id: "decision-basis",
    kind: "decision_basis",
    label: "查看决策依据",
    description: "跳转到审计 Tab 查看决策链（默认仅 Agent 执行：结论、证据引用、置信度）。",
    tabKey: "audit",
    priority: 80,
  });

  return todos.sort((left, right) => left.priority - right.priority);
}
