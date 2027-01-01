/** DetectionGovernancePage tests. */

import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App as AntApp } from "antd";
import { MemoryRouter } from "react-router-dom";
import DetectionGovernancePage, {
  DEFAULT_ARTIFACT_PATH,
} from "../../src/pages/DetectionGovernancePage";
import { ApiError } from "../../src/services/apiClient";
import type {
  DetectionCandidate,
  DetectionEvaluationArtifact,
  DetectionGovernanceDecision,
  DetectionPromotionRecord,
} from "../../src/types/detectionGovernance";

const mockGetArtifact = vi.fn();
const mockListCandidates = vi.fn();
const mockAssessEligibility = vi.fn();
const mockRecordDecision = vi.fn();
const mockListDecisions = vi.fn();
const mockRevoke = vi.fn();
const mockEvaluateGate = vi.fn();
const mockListPromotions = vi.fn();
const mockCreatePromotion = vi.fn();
const mockCanDecide = vi.fn(() => true);

const STAMP = "v1." + "b".repeat(64);

async function scoped(pending: Promise<object>) {
  return { headers: { "x-soc-scope": STAMP }, ...await pending };
}

vi.mock("../../src/services/detectionGovernanceApi", () => ({
  getEvaluationArtifactByPath: (...args: unknown[]) => scoped(mockGetArtifact(...args)),
  listDetectionCandidates: (...args: unknown[]) => scoped(mockListCandidates(...args)),
  assessEligibility: (...args: unknown[]) => mockAssessEligibility(...args),
  recordDecisionFromPath: (...args: unknown[]) => mockRecordDecision(...args),
  listGovernanceDecisions: (...args: unknown[]) => scoped(mockListDecisions(...args)),
  revokeGovernanceDecision: (...args: unknown[]) => mockRevoke(...args),
  evaluatePromotionGate: (...args: unknown[]) => mockEvaluateGate(...args),
  listPromotions: (...args: unknown[]) => scoped(mockListPromotions(...args)),
  createPromotion: (...args: unknown[]) => mockCreatePromotion(...args),
}));

vi.mock("../../src/config/auth", () => ({
  canDecideDetectionGovernance: () => mockCanDecide(),
}));

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../../src/services/apiClient")>(
    "../../src/services/apiClient",
  );
  return {
    ...actual,
    showApiErrorToast: () => {},
    setApiErrorToastHandler: () => {},
  };
});

function makeArtifact(
  overrides: Partial<DetectionEvaluationArtifact> = {},
): DetectionEvaluationArtifact {
  return {
    evaluation_id: "deval-demo",
    tenant_id: "tenant-detection-eval",
    dataset_id: "detection_shadow_v1",
    dataset_version: "2026.08.02",
    status: "completed",
    artifact_hash: "a".repeat(64),
    aggregates: {
      case_count: 5,
      pass_count: 4,
      fail_count: 0,
      pass_rate: 1,
    },
    gate: { verdict: "pass", reason_codes: [] },
    config: {
      candidate_refs: { package_id: "drpkg-det-dup-v1", package_version: 1 },
    },
    ...overrides,
  };
}

function makeCandidate(overrides: Partial<DetectionCandidate> = {}): DetectionCandidate {
  return {
    candidate_detection_id: "cdet-1",
    source_tenant_id: "tenant-detection-eval",
    detection_scope_id: "dscope-1",
    package_id: "drpkg-det-dup-v1",
    package_version: 1,
    rule_id: "rule-dup-count",
    rule_version: 1,
    operator: "event_count",
    severity: "medium",
    shadow_only: true,
    cutoff_at: "2026-08-01T15:30:00Z",
    matched_value: 3,
    ...overrides,
  };
}

function makeDecision(
  overrides: Partial<DetectionGovernanceDecision> = {},
): DetectionGovernanceDecision {
  return {
    decision_id: "dgov-1",
    schema_version: "1.0",
    tenant_id: "tenant-detection-eval",
    decision: "approve",
    candidate_binding: { candidate_refs: { package_id: "drpkg-det-dup-v1" } },
    evaluation_binding: {},
    threshold_binding: {},
    binding_hash: "b".repeat(64),
    decision_hash: "c".repeat(64),
    policy_version: "issue125_v1",
    reviewer_subject: "approver",
    reviewer_roles: ["approver"],
    reason_codes: [],
    reason_note: "",
    decided_at: "2026-08-05T10:00:00Z",
    ...overrides,
  };
}

function makePromotion(
  overrides: Partial<DetectionPromotionRecord> = {},
): DetectionPromotionRecord {
  return {
    promotion_id: "dprom-1",
    tenant_id: "tenant-detection-eval",
    promotion_key: "pk-1",
    status: "completed",
    decision_id: "dgov-1",
    candidate_detection_id: "cdet-1",
    candidate_content_hash: "d".repeat(64),
    package_id: "drpkg-det-dup-v1",
    package_version: 1,
    package_content_hash: "e".repeat(64),
    detection_scope_id: "dscope-1",
    event_id: "evt-promoted",
    reason_codes: [],
    reason_message: "",
    ...overrides,
  };
}

function renderPage() {
  return render(
    <AntApp>
      <MemoryRouter>
        <DetectionGovernancePage />
      </MemoryRouter>
    </AntApp>,
  );
}

function pages<T>(items: T[], size: number) {
  return ({ page = 1, page_size = size } = {}) => ({
    data: {
      page, page_size, total: items.length,
      items: items.slice((page - 1) * page_size, page * page_size),
    },
  });
}

function pendingRead() {
  let resolve!: (result: object) => void;
  const promise = new Promise<object>(settle => { resolve = settle; });
  return { promise, resolve };
}

function selectPath(value: string) {
  fireEvent.change(screen.getByLabelText("制品相对路径"), { target: { value } });
  fireEvent.click(screen.getByTestId("load-artifact"));
}

describe("DetectionGovernancePage", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockCanDecide.mockReturnValue(true);
    mockGetArtifact.mockResolvedValue({
      data: { path: DEFAULT_ARTIFACT_PATH, artifact: makeArtifact() },
    });
    mockListCandidates.mockResolvedValue({ data: { total: 0, page: 1, page_size: 50, items: [] } });
    mockListDecisions.mockResolvedValue({ data: { total: 0, page: 1, page_size: 20, items: [] } });
    mockListPromotions.mockResolvedValue({ data: { total: 0, page: 1, page_size: 20, items: [] } });
    mockAssessEligibility.mockResolvedValue({
      data: { eligible: true, reason_codes: [], messages: [] },
    });
    mockEvaluateGate.mockResolvedValue({
      data: { allowed: false, reason_codes: ["no_active_approval"], messages: [] },
    });
    mockRecordDecision.mockResolvedValue({ data: makeDecision() });
    mockCreatePromotion.mockResolvedValue({
      data: {
        promotion_id: "dprom-1",
        status: "completed",
        record: makePromotion(),
      },
    });
  });

  it("B8 traverses 21 decisions, 51 candidates and 21 promotions independently", async () => {
    mockCanDecide.mockReturnValue(false);
    mockListDecisions.mockImplementation(pages(Array.from({ length: 21 }, (_, i) =>
      makeDecision({ decision_id: `decision-${i + 1}` })), 20));
    mockListCandidates.mockImplementation(pages(Array.from({ length: 51 }, (_, i) =>
      makeCandidate({ candidate_detection_id: `candidate-${i + 1}` })), 50));
    mockListPromotions.mockImplementation(pages(Array.from({ length: 21 }, (_, i) =>
      makePromotion({ promotion_id: `promotion-${i + 1}` })), 20));
    renderPage();
    expect(await screen.findByText("candidate-50")).toBeVisible();
    expect(screen.getByText("decision-20")).toBeVisible();
    expect(screen.getByText("promotion-20")).toBeVisible();
    for (const [title, id, total, service] of [
      ["决策", "decision", 21, mockListDecisions],
      ["候选", "candidate", 51, mockListCandidates],
      ["升进", "promotion", 21, mockListPromotions],
    ] as const) {
      const nav = within(screen.getByLabelText(title + "分页"));
      fireEvent.click(nav.getByTitle("2"));
      expect(await screen.findByText(`${id}-${total}`)).toBeVisible();
      expect(screen.queryByText(`${id}-1`)).not.toBeInTheDocument();
      expect(service).toHaveBeenLastCalledWith(expect.objectContaining({
        tenant_id: "tenant-detection-eval", package_id: "drpkg-det-dup-v1", page: 2,
        page_size: total - 1,
      }), expect.any(AbortSignal));
    }
    for (const service of [mockListDecisions, mockListCandidates, mockListPromotions]) {
      expect(service).toHaveBeenCalledTimes(2);
    }
    expect(screen.getByText("decision-21")).toBeVisible();
    expect(screen.getByText("candidate-51")).toBeVisible();
  });

  it("B8 discards old tenant, package and artifact responses even when cancellation is ignored", async () => {
    const oldPage = pendingRead();
    const oldArtifact = pendingRead();
    const oldPackage = pendingRead();
    const nextTenant = makeArtifact({ tenant_id: "tenant-two" });
    const nextPackage = makeArtifact({
      tenant_id: "tenant-two", evaluation_id: "current",
      config: { candidate_refs: { package_id: "pkg-new", package_version: 1 } },
    });
    mockGetArtifact
      .mockResolvedValueOnce({ data: { path: DEFAULT_ARTIFACT_PATH, artifact: makeArtifact() } })
      .mockReturnValueOnce(oldArtifact.promise)
      .mockResolvedValueOnce({ data: { path: "other.json", artifact: nextTenant } })
      .mockResolvedValueOnce({ data: { path: "new.json", artifact: nextPackage } });
    const old = Array.from({ length: 21 }, (_, i) => makeDecision({ decision_id: `old-${i}` }));
    mockListDecisions
      .mockImplementationOnce(pages(old, 20))
      .mockReturnValueOnce(oldPage.promise)
      .mockReturnValueOnce(oldPackage.promise)
      .mockImplementationOnce(pages([makeDecision({
        decision_id: "fresh", tenant_id: "tenant-two",
        candidate_binding: { candidate_refs: { package_id: "pkg-new" } },
      })], 20));
    renderPage();
    await screen.findByText("old-0");
    fireEvent.click(within(screen.getByLabelText("决策分页")).getByTitle("2"));
    selectPath("intermediate.json");
    expect(screen.queryByTestId("artifact-summary")).toBeNull();
    selectPath("other.json");
    await screen.findByText("tenant-two");
    selectPath("new.json");
    expect(await screen.findByText("fresh")).toBeVisible();
    expect(mockListDecisions.mock.calls[1][1].aborted).toBe(true);
    expect(mockGetArtifact.mock.calls[1][1].aborted).toBe(true);
    expect(mockListDecisions.mock.calls[2][1].aborted).toBe(true);
    await act(async () => {
      oldPage.resolve(pages(old, 20)({ page: 2 }));
      oldPackage.resolve(pages([makeDecision({ tenant_id: "tenant-two" })], 20)());
      oldArtifact.resolve({ data: { path: "intermediate.json", artifact: makeArtifact() } });
    });
    expect(screen.getByText("current")).toBeInTheDocument();
    expect(screen.getByText("fresh")).toBeVisible();
    expect(screen.queryByText("old-20")).toBeNull();
    expect(screen.queryByText("dgov-1")).toBeNull();
    for (const service of [mockListDecisions, mockListCandidates, mockListPromotions]) {
      expect(service).toHaveBeenLastCalledWith(expect.objectContaining({
        tenant_id: "tenant-two", package_id: "pkg-new", page: 1,
      }), expect.any(AbortSignal));
    }
  });

  it("B8 retries only the failed table and resets history without mixing candidate packages", async () => {
    mockListDecisions.mockRejectedValueOnce(new Error("retry me"))
      .mockImplementationOnce(pages([makeDecision()], 20))
      .mockImplementationOnce(pages([makeDecision({
        decision_id: "other-decision", candidate_binding: { candidate_refs: { package_id: "other" } },
      })], 20));
    mockListCandidates.mockImplementation(pages([makeCandidate()], 50));
    mockListPromotions.mockImplementation(pages([makePromotion()], 20));
    renderPage();
    fireEvent.click(await screen.findByText("重新获取决策"));
    expect(await screen.findByText("dgov-1")).toBeVisible();
    expect(screen.getByText("dprom-1")).toBeVisible();
    expect(mockListPromotions).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("checkbox", { name: /全部策略包/ }));
    expect(await screen.findByText("other-decision")).toBeVisible();
    expect(screen.queryByText("dgov-1")).toBeNull();
    for (const service of [mockListDecisions, mockListPromotions]) {
      expect(service).toHaveBeenLastCalledWith(expect.objectContaining({
        package_id: undefined, tenant_id: "tenant-detection-eval", page: 1,
      }), expect.any(AbortSignal));
    }
    expect(mockListCandidates).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("promote-cdet-1")).toBeInTheDocument();
  });

  it("B8 updates decisions from page one after a write on page two", async () => {
    const rows = Array.from({ length: 21 }, (_, i) => makeDecision({ decision_id: `older-${i}` }));
    mockListDecisions.mockImplementation(pages(rows, 20));
    renderPage();
    await screen.findByText("older-0");
    fireEvent.click(within(screen.getByLabelText("决策分页")).getByTitle("2"));
    expect(await screen.findByText("older-20")).toBeVisible();
    rows.unshift(makeDecision({ decision_id: "new-decision" }));
    fireEvent.click(screen.getByTestId("approve-decision"));
    expect(await screen.findByText("new-decision")).toBeVisible();
    expect(mockListDecisions.mock.calls.map(([query]) => query.page)).toEqual([1, 2, 1]);
    expect(screen.queryByText("older-20")).toBeNull();
    expect(mockListCandidates).toHaveBeenCalledTimes(2);
    expect(mockListPromotions).toHaveBeenCalledTimes(2);
  });

  it("B8 clears records and write controls when the actor scope changes between pages", async () => {
    const rows = Array.from({ length: 21 }, (_, i) => makeDecision({ decision_id: `scoped-${i}` }));
    mockListDecisions.mockImplementationOnce(pages(rows, 20))
      .mockResolvedValueOnce({
        ...pages(rows, 20)({ page: 2 }), headers: { "x-soc-scope": "v1." + "e".repeat(64) },
      });
    mockListPromotions.mockImplementation(pages([makePromotion()], 20));
    renderPage();
    await screen.findByText("scoped-0");
    fireEvent.click(within(screen.getByLabelText("决策分页")).getByTitle("2"));
    expect(await screen.findByText(/授权范围已变化/)).toBeVisible();
    expect(screen.queryByText("dprom-1")).toBeNull();
    expect(screen.queryByText("scoped-20")).toBeNull();
    expect(screen.queryByTestId("approve-decision")).toBeNull();
  });

  it("B8 returns to the last valid page when current candidates are withdrawn", async () => {
    const rows = Array.from({ length: 51 }, (_, i) =>
      makeCandidate({ candidate_detection_id: `c-${i}` }));
    mockListCandidates.mockImplementation(pages(rows, 50));
    mockCanDecide.mockReturnValue(false);
    renderPage();
    await screen.findByText("c-0");
    rows.splice(0, 50);
    fireEvent.click(within(screen.getByLabelText("候选分页")).getByTitle("2"));
    expect(await screen.findByText("c-50")).toBeVisible();
    expect(mockListCandidates.mock.calls.map(([query]) => query.page)).toEqual([1, 2, 1]);
    expect(mockListDecisions).toHaveBeenCalledTimes(1);
    expect(mockListPromotions).toHaveBeenCalledTimes(1);
  });

  it("B8 clears a denied write and prevents simultaneous assessment and promotion", async () => {
    const pending = pendingRead();
    mockListCandidates.mockImplementation(pages([makeCandidate()], 50));
    mockAssessEligibility.mockReturnValueOnce(pending.promise);
    mockRecordDecision.mockRejectedValueOnce(new ApiError({
      error_code: "not_found", error_message: "not found", details: { reason: "tenant_scope_denied" },
    }, 404));
    renderPage();
    await screen.findByTestId("promote-cdet-1");
    fireEvent.click(screen.getByTestId("assess-eligibility"));
    expect(screen.getByTestId("promote-cdet-1")).toBeDisabled();
    await act(async () => pending.resolve({ data: { eligible: true } }));
    fireEvent.click(screen.getByTestId("approve-decision"));
    expect(await screen.findByText(/授权范围已变化/)).toBeVisible();
    expect(screen.queryByTestId("artifact-summary")).toBeNull();
    expect(screen.queryByTestId("promote-cdet-1")).toBeNull();
  });

  it("loads the default artifact and shows aggregates", async () => {
    renderPage();
    expect(screen.getByText("影子治理")).toBeInTheDocument();
    expect(await screen.findByTestId("artifact-summary")).toBeInTheDocument();
    expect(mockGetArtifact).toHaveBeenCalledWith(DEFAULT_ARTIFACT_PATH, expect.any(AbortSignal));
    expect(screen.getByText("deval-demo")).toBeInTheDocument();
    expect(screen.getByText("tenant-detection-eval")).toBeInTheDocument();
    expect(screen.getByText("100%")).toBeInTheDocument();
  });

  it("keeps the artifact when decision list is tenant-denied", async () => {
    mockListDecisions.mockRejectedValue(
      new ApiError({
        error_code: "not_found",
        error_message: "detection governance decision not found",
        details: { tenant_id: "tenant-detection-eval", reason: "tenant_scope_denied" },
      }),
    );
    renderPage();
    expect(await screen.findByTestId("artifact-summary")).toBeInTheDocument();
    expect(await screen.findByTestId("related-load-error")).toHaveTextContent(
      "当前账号租户无权访问制品租户 tenant-detection-eval",
    );
    expect(screen.queryByText("制品加载失败")).not.toBeInTheDocument();
  });

  it("assesses eligibility", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("artifact-summary");
    await user.click(screen.getByTestId("assess-eligibility"));
    expect(await screen.findByTestId("eligibility-result")).toHaveTextContent("具备治理资格");
    expect(screen.getByTestId("promotion-gate-result")).toHaveTextContent("升进门禁关闭");
  });

  it("blocks approve without threshold_manifest_path", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("artifact-summary");
    await user.clear(screen.getByLabelText("threshold_manifest_path"));
    await user.click(screen.getByTestId("approve-decision"));
    expect(mockRecordDecision).not.toHaveBeenCalled();
    expect(await screen.findByText("批准必须填写 threshold_manifest_path")).toBeInTheDocument();
  });

  it("hides write actions for analyst-only role", async () => {
    mockCanDecide.mockReturnValue(false);
    mockListCandidates.mockResolvedValue({
      data: { total: 1, page: 1, page_size: 50, items: [makeCandidate()] },
    });
    renderPage();
    await screen.findByTestId("artifact-summary");
    expect(screen.queryByTestId("approve-decision")).not.toBeInTheDocument();
    expect(screen.queryByTestId("promote-cdet-1")).not.toBeInTheDocument();
    expect(screen.getByText(/仅可查看制品与决策/)).toBeInTheDocument();
  });

  it("hides write actions after 403", async () => {
    const user = userEvent.setup();
    mockListCandidates.mockResolvedValue({
      data: { total: 1, page: 1, page_size: 50, items: [makeCandidate()] },
    });
    mockCreatePromotion.mockRejectedValue(
      new ApiError({
        error_code: "forbidden",
        error_message: "requires one of roles: approver",
      }),
    );
    renderPage();
    await user.click(await screen.findByTestId("promote-cdet-1"));
    await user.click(await screen.findByRole("button", { name: "升 进" }));
    await waitFor(() =>
      expect(screen.queryByTestId("promote-cdet-1")).not.toBeInTheDocument(),
    );
    expect(screen.getByText(/仅可查看制品与决策/)).toBeInTheDocument();
  });

  it("promotes a candidate and links the resulting event", async () => {
    const user = userEvent.setup();
    mockListCandidates.mockResolvedValue({
      data: { total: 1, page: 1, page_size: 50, items: [makeCandidate()] },
    });
    mockListPromotions
      .mockResolvedValueOnce({ data: { total: 0, page: 1, page_size: 20, items: [] } })
      .mockResolvedValueOnce({
        data: { total: 1, page: 1, page_size: 20, items: [makePromotion()] },
      });
    renderPage();
    await user.click(await screen.findByTestId("promote-cdet-1"));
    await user.click(await screen.findByRole("button", { name: "升 进" }));
    await waitFor(() =>
      expect(mockCreatePromotion).toHaveBeenCalledWith({
        tenant_id: "tenant-detection-eval",
        candidate_detection_id: "cdet-1",
        artifact_path: DEFAULT_ARTIFACT_PATH,
      }),
    );
    expect(await screen.findByTestId("promotion-status-dprom-1")).toHaveTextContent("completed");
    const eventLink = await screen.findByTestId("promotion-event-dprom-1");
    expect(eventLink).toHaveAttribute("href", "/events/evt-promoted");
  });

  it("shows gate-closed error on promote", async () => {
    const user = userEvent.setup();
    mockListCandidates.mockResolvedValue({
      data: { total: 1, page: 1, page_size: 50, items: [makeCandidate()] },
    });
    mockCreatePromotion.mockRejectedValue(
      new ApiError({
        error_code: "validation_error",
        error_message: "promotion blocked: governance gate closed",
        details: { reason_codes: ["no_active_approval"] },
      }),
    );
    renderPage();
    await user.click(await screen.findByTestId("promote-cdet-1"));
    await user.click(await screen.findByRole("button", { name: "升 进" }));
    await waitFor(() => expect(mockCreatePromotion).toHaveBeenCalled());
    expect(
      await screen.findByText(/promotion blocked: governance gate closed/),
    ).toBeInTheDocument();
    expect(screen.getByTestId("promote-cdet-1")).toBeInTheDocument();
  });

  it("warns about projection failure and retains the reason in the Saga table", async () => {
    const user = userEvent.setup();
    const error = { reason: "context_projection_failed", message: "事件上下文写入失败" };
    mockListCandidates.mockResolvedValue({
      data: { total: 1, page: 1, page_size: 50, items: [makeCandidate()] },
    });
    mockCreatePromotion.mockResolvedValue({
      data: {
        promotion_id: "dprom-1",
        status: "completed",
        record: makePromotion(),
        context_projection_error: error,
      },
    });
    mockListPromotions
      .mockResolvedValueOnce({ data: { total: 0, page: 1, page_size: 20, items: [] } })
      .mockResolvedValue({
        data: {
          total: 1, page: 1, page_size: 20,
          items: [makePromotion({ context_projection_error: error })],
        },
      });
    renderPage();
    await user.click(await screen.findByTestId("promote-cdet-1"));
    await user.click(await screen.findByRole("button", { name: "升 进" }));
    expect(await screen.findByText("升进上下文投影失败：事件上下文写入失败")).toBeInTheDocument();
    expect(await screen.findByTestId("projection-error-dprom-1")).toHaveTextContent("事件上下文写入失败");
    await waitFor(
      () => expect(screen.queryByText("升进已提交（completed）")).not.toBeInTheDocument(),
      { timeout: 5000 },
    );
  });
});
