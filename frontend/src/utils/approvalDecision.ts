import type { Action, ActionOperationResponse } from "../types/action";

export type ApprovalMode = "approve" | "reject";

export function hasApprovalId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128 && value.trim() === value;
}

// 仅绑定本次审阅的对象。其他动作的审批进度变化不应作废当前确认。
export function approvalPreview(action?: Action): string | null {
  if (action?.status !== "waiting_approval" || !hasApprovalId(action.approval_id)) return null;
  return JSON.stringify([
    action.event_id, action.action_id, action.approval_id, action.plan_revision,
    action.action_fingerprint, action.action_name, action.tool_name, action.action_level,
    action.action_category, action.execution_phase, action.activation_condition,
    action.target_type, action.target, action.parameters, action.provider_name,
    action.execution_owner, action.disposition_source_ref, action.reason,
  ]);
}

export const UNKNOWN_APPROVAL = "审批结果尚未确认，请核对刷新后的状态，避免重复提交。";
export const STALE_APPROVAL = "审批对象或轮次已变化，请重新确认。";

export class ApprovalReceiptError extends Error {
  constructor() {
    super(UNKNOWN_APPROVAL);
  }
}

// 回包证明的是本轮投票结果。人工草案没有调查恢复状态，不能推断动作已执行。
export function matchesDecision(
  actionId: string, mode: ApprovalMode, result?: ActionOperationResponse,
): result is ActionOperationResponse {
  return result?.action_id === actionId
    && result.status === (mode === "approve" ? "approved" : "rejected")
    && typeof result.message === "string"
    && (result.degraded == null || typeof result.degraded === "boolean")
    && (result.resume_status == null || ["ok", "failed", "skipped", "deferred"].includes(result.resume_status));
}
