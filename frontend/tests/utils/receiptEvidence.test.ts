import { describe, expect, it } from "vitest";
import { receiptEvidence, type ReceiptEvidence } from "../../src/utils/receiptEvidence";

const complete: ReceiptEvidence = {
  status: "confirmed",
  confirmation_evidence: "readback_verified",
  simulated: false,
  target_results: [{ canonical_target: "subject-1", status: "confirmed" }],
};

describe("receiptEvidence", () => {
  it("requires live confirmation and complete matching targets", () => {
    expect(receiptEvidence(complete)).toEqual({ verified: true, label: "外部写回已核验" });
    expect(receiptEvidence({ ...complete, target_results: [
      ...complete.target_results!, { canonical_target: "subject-2", status: "unknown" },
    ] }).verified).toBe(false);
  });

  it.each<[Partial<ReceiptEvidence>, string]>([
    [{ simulated: true }, "模拟回执"],
    [{ simulated: undefined }, "回执来源待核"],
    [{ lookupFailed: true }, "读回失败，保留历史记录"],
    [{ status: "accepted" }, "已受理，待核验"],
    [{ status: "conflict" }, "写回冲突"],
    [{ status: "unknown" }, "结果未知"],
    [{ status: "failed" }, "写回失败"],
    [{ status: "partial" }, "部分成功，待复核"],
    [{ confirmation_evidence: "manual_confirmed" }, "人工确认"],
    [{ confirmation_evidence: "adapter_acknowledged" }, "已收到确认，读回待核"],
    [{ confirmation_evidence: "status_queried" }, "已收到确认，读回待核"],
  ])("keeps weak or conflicting receipt %j out of verified state", (change, label) => {
    expect(receiptEvidence({ ...complete, ...change })).toEqual({ verified: false, label });
  });
});
