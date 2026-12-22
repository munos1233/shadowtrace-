import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ProbeReviewPanel from "../../src/components/event/ProbeReviewPanel";
import { getProbeReview, submitProbeReview, type ReviewState } from "../../src/services/probeReviewApi";
import { getProbeOperations, createActionDraft } from "../../src/services/fleetApi";

vi.mock("../../src/services/probeReviewApi", () => ({ getProbeReview: vi.fn(), submitProbeReview: vi.fn() }));
vi.mock("../../src/services/fleetApi", () => ({ getProbeOperations: vi.fn(), createActionDraft: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

const state: ReviewState = {
  fingerprint: "a".repeat(64), revision: 0, can_review: true, can_request: false, model: "fixture",
  attestable: [], history: [], gap_labels: { single: "仅有触发记录" },
  current: {
    facts: [{ id: "ref-1", name: "FILE_CREATE", category: "A2_FILE", time: "2026-12-13T00:00:00Z",
      seal: "1", dimensions: [], relation: "anchor" }],
    gaps: ["single"], collections: [],
  },
  delta: { added: [], removed: [], changed: [], resolved: [], new_gaps: [], collection_changed: false },
};
const saved = {
  ...state, revision: 1,
  history: [{ revision: 1, principal: "user", created_at: "2026-12-13T00:01:00Z",
    fingerprint: state.fingerprint, snapshot: state.current, delta: null, assessment: null }],
};
function mount() {
  render(<ProbeReviewPanel eventId="event" deviceId="device" onNavigate={vi.fn()} onCreated={vi.fn()} />);
}

it("does not submit or request the device operation catalog as a reader", async () => {
  vi.mocked(getProbeReview).mockResolvedValue({ ...state, can_review: false });
  mount();
  expect(await screen.findByText("仅有触发记录")).toBeVisible();
  expect(screen.queryByText("手动 AI 复核")).toBeNull();
  expect(screen.queryByText("保存证据基线")).toBeNull();
  expect(getProbeOperations).not.toHaveBeenCalled();
  expect(submitProbeReview).not.toHaveBeenCalled();
});

it("records a checkpoint separately, requires model confirmation, and blocks duplicate analysis", async () => {
  const assessment = { conclusion: "insufficient" as const, explanation: "无法确认", alternative: "正常操作",
    next_check: "核对来源", references: [1], model: "fixture" };
  vi.mocked(getProbeReview).mockResolvedValueOnce(state).mockResolvedValueOnce(saved)
    .mockResolvedValue({ ...saved, history: [{ ...saved.history[0]!, assessment }] });
  mount();
  fireEvent.click(await screen.findByText("保存证据基线"));
  expect(await screen.findByText(/与版本 1 一致/)).toBeVisible();
  expect(submitProbeReview).toHaveBeenCalledWith("event", state, "checkpoint", {});
  expect(screen.getByText("保存证据变更").closest("button")).toBeDisabled();
  fireEvent.click(screen.getByText("手动 AI 复核"));
  expect(submitProbeReview).toHaveBeenCalledTimes(1);
  fireEvent.click(await screen.findByText("确认复核"));
  await waitFor(() => expect(submitProbeReview).toHaveBeenLastCalledWith("event", saved, "analyse", {}));
  expect(await screen.findByText("已引用")).toBeVisible();
  expect(screen.getByText("根据新证据复核").closest("button")).toBeDisabled();
});

it("requires a fresh view after an error, then shows changed sources and eligible annotations only", async () => {
  vi.mocked(getProbeReview).mockResolvedValueOnce(saved).mockRejectedValueOnce(Error("offline"))
    .mockResolvedValue({ ...saved, fingerprint: "b".repeat(64), delta: { ...saved.delta, changed: ["ref-1"] },
      attestable: ["mine"], current: { ...saved.current, collections: [
        { id: "mine", command_id: "A", status: "reported", digest_verified: true },
        { id: "other", command_id: "B", status: "reported", digest_verified: true },
      ] } });
  mount();
  fireEvent.click(await screen.findByText("刷新证据"));
  expect(await screen.findByText(/无法更新证据/)).toBeVisible();
  expect(screen.getByText("手动 AI 复核").closest("button")).toBeDisabled();
  fireEvent.click(screen.getByText("刷新证据"));
  expect(await screen.findByText("更新：ref-1")).toBeVisible();
  expect(screen.getByRole("combobox", { name: "制品判断 A" })).toBeInTheDocument();
  expect(screen.queryByLabelText("制品判断 B")).toBeNull();
});

it("uses a saved checkpoint for a prefilled collection preview, never auto-approves", async () => {
  vi.mocked(getProbeReview).mockResolvedValue({ ...saved, can_request: true });
  vi.mocked(getProbeOperations).mockResolvedValue({
    operations: [{ op: "COLLECT_EVIDENCE", available: true, manual_approval: true },
      { op: "ISOLATE_HOST", available: true }],
  } as Awaited<ReturnType<typeof getProbeOperations>>);
  vi.mocked(createActionDraft).mockResolvedValue({
    action_id: "", idempotent: false,
    preview: { preview_hash: "hash", impact_users: [], validity_seconds: 60, parameters: {},
      requester: "user", device_id: "device", operation_code: "COLLECT_EVIDENCE", target_type: "host",
      target: "device", current_readback: {}, expected_outcome: "log", reversibility: "readonly", recovery_plan: "" },
  });
  mount();
  fireEvent.click(await screen.findByText("准备补证草案"));
  expect(screen.queryByText("ISOLATE_HOST")).toBeNull();
  expect(await screen.findByText("probe_events")).toBeInTheDocument();
  expect(createActionDraft).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("预览影响"));
  expect(await screen.findByText("确认送审")).toBeInTheDocument();
  expect(createActionDraft).toHaveBeenCalledTimes(1);
  expect(createActionDraft).toHaveBeenCalledWith("event", expect.objectContaining({
    preview_only: true, device_id: "device", operation_code: "COLLECT_EVIDENCE",
    parameters: { kind: "log", log: "probe_events" }, reason: expect.stringContaining("核对告警"),
  }));
});
