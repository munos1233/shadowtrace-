/** Approval decision feedback helpers (ISSUE-207). */

import { message } from "antd";
import { ApiError } from "../services/apiClient";
import type { ActionOperationResponse } from "../types/action";
import { ApprovalReceiptError, matchesDecision, UNKNOWN_APPROVAL } from "./approvalDecision";

// 传输失败既可能发生在提交前，也可能发生在持久化后。
export function isApprovalTransportTimeout(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    (err.error_code === "timeout" || err.error_code === "network_error")
  );
}

export function isApprovalOutcomeUnknown(err: unknown): boolean {
  return err instanceof ApprovalReceiptError || isApprovalTransportTimeout(err)
    || (err instanceof ApiError && (err.status === 408 || (err.status ?? 0) >= 500));
}

function resumeFailureDetail(result: ActionOperationResponse): string {
  const detail = result.message?.trim();
  if (!detail) return "";
  // Skip generic echoes of the HTTP status field.
  if (detail === result.status) return "";
  return `：${detail}`;
}

export type ApprovalFeedback = Record<"success" | "info" | "warning" | "error", (text: string) => void>;

/**
 * Surface resume_status / degraded to the operator after approve/reject.
 * resume "failed" must not pretend the investigation continued.
 */
export function showResumeFeedback(
  actionId: string,
  mode: "approve" | "reject",
  result?: ActionOperationResponse,
  feedback: ApprovalFeedback = message,
): void {
  const verb = mode === "approve" ? "已批准" : "已拒绝";
  if (!matchesDecision(actionId, mode, result)) {
    feedback.warning(UNKNOWN_APPROVAL);
    return;
  }
  const degradedSuffix = result.degraded ? "（降级模式运行）" : "";
  switch (result.resume_status) {
    case "ok":
      feedback.success(`动作 ${actionId} ${verb}，调查流程已继续${degradedSuffix}`);
      break;
    case "skipped":
      feedback.info(`动作 ${actionId} ${verb}（当前无待继续的调查流程）${degradedSuffix}`);
      break;
    case "deferred":
      feedback.warning(
        `动作 ${actionId} ${verb}，调查流程暂未继续（租约占用，将自动重试）${degradedSuffix}`,
      );
      break;
    case "failed":
      feedback.error(
        `动作 ${actionId} ${verb}，但调查流程继续失败，请查看事件状态${resumeFailureDetail(result)}${degradedSuffix}`,
      );
      break;
    default:
      feedback.success(`动作 ${actionId} ${verb}${degradedSuffix}`);
  }
}
