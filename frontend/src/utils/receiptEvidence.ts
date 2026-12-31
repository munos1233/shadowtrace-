import type { TargetWritebackResult, WritebackStatus } from "../types/event";

export interface ReceiptEvidence {
  status: WritebackStatus | null;
  confirmation_evidence: string | null;
  simulated?: boolean;
  lookupFailed?: boolean;
  target_results?: TargetWritebackResult[];
}

/** 写回回执仅覆盖自身操作，不能用模型信心、任务执行成功或适配器受理替代外部读回。 */
export function receiptEvidence(receipt: ReceiptEvidence) {
  const { status, confirmation_evidence: evidence, simulated, lookupFailed, target_results } = receipt;
  const verified = !lookupFailed && simulated === false && status === "confirmed" &&
    evidence === "readback_verified" && (target_results ?? []).every(target => target.status === "confirmed");
  const label = lookupFailed ? "读回失败，保留历史记录"
    : simulated === true ? "模拟回执"
    : status === "accepted" ? "已受理，待核验"
    : status === "conflict" ? "写回冲突"
    : status === "failed" ? "写回失败"
    : status === "partial" ? "部分成功，待复核"
    : status === "unknown" ? "结果未知"
    : verified ? "外部写回已核验"
    : status === "confirmed" && simulated !== false ? "回执来源待核"
    : status === "confirmed" && evidence === "manual_confirmed" ? "人工确认"
    : status === "confirmed" ? "已收到确认，读回待核"
    : "尚无核验结论";
  return { verified, label };
}
