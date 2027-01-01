/** EventListPage tests — render, filters, socket updates, trigger (ISSUE-068). */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp } from "antd";
import type { EventListItem, EventListResponse } from "../../src/types/event";

// --- Mocks -------------------------------------------------------------

const mockListEvents = vi.fn();
const mockTriggerInvestigation = vi.fn();
const mockGetInvestigationCapability = vi.fn();
const mockGetTask = vi.fn();

vi.mock("../../src/services/eventApi", () => ({
  listEvents: (...args: unknown[]) => mockListEvents(...args),
  triggerInvestigation: (...args: unknown[]) => mockTriggerInvestigation(...args),
  getInvestigationCapability: (...args: unknown[]) => mockGetInvestigationCapability(...args),
  getTask: (...args: unknown[]) => mockGetTask(...args),
}));

const capable = {
  event_id: "evt-1",
  can_analyze: true,
  can_review_evidence: true,
  can_propose_response: true,
  analysis_mode: "full_loop",
  model_state: "mock",
  disabled_reasons: [] as string[],
  evidence_version: 1,
  policy_version: "issue109_v1",
};

// Capture socket handler so tests can emit synthetic events.
let socketHandler: ((evt: unknown) => void) | undefined;
const mockSocketConnect = vi.fn();
const mockSocketDisconnect = vi.fn();
const mockSocketSubscribe = vi.fn();
const mockSocketIsConnected = { current: true };

vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    connect: () => mockSocketConnect(),
    ensureGlobalRoom: () => mockSocketConnect(),
    disconnect: () => mockSocketDisconnect(),
    subscribe: (id: string) => mockSocketSubscribe(id),
    onEvent: (h: (evt: unknown) => void) => {
      socketHandler = h;
      return () => {
        socketHandler = undefined;
      };
    },
    get isConnected() {
      return mockSocketIsConnected.current;
    },
  },
}));

// Suppress the global error toast from apiClient interceptor during tests.
vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<
    typeof import("../../src/services/apiClient")
  >("../../src/services/apiClient");
  return {
    ...actual,
    showApiErrorToast: () => {},
    setApiErrorToastHandler: () => {},
  };
});

// --- Fixtures ----------------------------------------------------------

function makeItem(over: Partial<EventListItem> = {}): EventListItem {
  return {
    event_id: "evt-1",
    event_type: "A9_SYS_LOG",
    title: "Suspicious login",
    status: "new",
    severity: "high",
    risk_score: 65,
    final_verdict: "none",
    writeback_required: false,
    writeback_readiness: "not_required",
    writeback_overall_status: null,
    pending_writeback_count: 0,
    created_at: "2026-07-20T08:00:00Z",
    updated_at: null,
    occurred_at: null,
    ...over,
  };
}

function listResponse(items: EventListItem[], total?: number): EventListResponse {
  return {
    items,
    total: total ?? items.length,
    page: 1,
    page_size: 20,
  };
}

function renderPage(initialPath = "/events?view=events") {
  return render(
    <AntApp>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/events" element={<EventListPage />} />
          <Route path="/events/:eventId" element={<div>detail</div>} />
        </Routes>
      </MemoryRouter>
    </AntApp>,
  );
}

// Lazy import after mocks are registered.
let EventListPage: typeof import("../../src/pages/EventListPage").default;
beforeEach(async () => {
  ({ default: EventListPage } = await import("../../src/pages/EventListPage"));
});

const SCOPE_HEADER = { "x-soc-scope": "v1." + "a".repeat(64) };

describe("EventListPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sessionStorage.clear();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockListEvents.mockResolvedValue({ data: listResponse([makeItem()]), headers: SCOPE_HEADER });
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "triaging",
        task_id: "evt-1",
      },
    });
    mockGetTask.mockResolvedValue({
      data: { task_id: "task-celery-1", state: "STARTED", event_id: "evt-1" },
    });
    mockSocketIsConnected.current = true;
    socketHandler = undefined;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders events from mocked API", async () => {
    renderPage();
    // Wait for list to load
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    expect(screen.getByText("evt-1")).toBeInTheDocument();
  });

  it("passes filter params to listEvents", async () => {
    renderPage(
      "/events?view=events&status=closed&severity=critical&event_type=A9_SYS_LOG&page=2&page_size=10",
    );
    await waitFor(() => {
      expect(mockListEvents).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "closed",
          severity: "critical",
          event_type: "A9_SYS_LOG",
          page: 2,
          page_size: 10,
        }),
        expect.any(AbortSignal),
      );
    });
  });

  it("updates filter when event_type changed", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());

    const typeSelect = screen.getByTestId("filter-event-type");
    await user.click(within(typeSelect).getByRole("combobox"));
    await waitFor(() => {
      expect(screen.getByText("A4_MEM_INJECT (内存注入)", { exact: true })).toBeInTheDocument();
    });
    await user.click(screen.getByText("A4_MEM_INJECT (内存注入)", { exact: true }));

    await waitFor(() => {
      expect(mockListEvents).toHaveBeenLastCalledWith(
        expect.objectContaining({ event_type: "A4_MEM_INJECT", page: 1 }),
        expect.any(AbortSignal),
      );
    });
  });

  it("updates filter when severity changed", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());

    // Open severity filter
    const severitySelect = screen.getByTestId("filter-severity");
    await user.click(within(severitySelect).getByRole("combobox"));
    // click the "紧急" option
    await waitFor(() => {
      expect(screen.getByText("紧急", { exact: true })).toBeInTheDocument();
    });
    await user.click(screen.getByText("紧急", { exact: true }));

    // Should call listEvents with severity=critical and page reset to 1
    await waitFor(() => {
      expect(mockListEvents).toHaveBeenLastCalledWith(
        expect.objectContaining({ severity: "critical", page: 1 }),
        expect.any(AbortSignal),
      );
    });
  });

  it("updates filter when status changed", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());

    const statusSelect = screen.getByTestId("filter-status");
    await user.click(within(statusSelect).getByRole("combobox"));
    await waitFor(() => {
      expect(screen.getByText("待审批", { exact: true })).toBeInTheDocument();
    });
    await user.click(screen.getByText("待审批", { exact: true }));

    await waitFor(() => {
      expect(mockListEvents).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: "waiting_approval", page: 1 }),
        expect.any(AbortSignal),
      );
    });
  });

  it("reconciles list from server on event_created socket event", async () => {
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    mockListEvents.mockResolvedValueOnce({
      data: listResponse([makeItem({ event_id: "evt-new", title: "New server event" }), makeItem()]),
      headers: SCOPE_HEADER,
    });
    expect(socketHandler).toBeDefined();
    socketHandler?.({
      type: "event_created",
      event_id: "evt-new",
      payload: {
        event_id: "evt-new",
        severity: "critical",
        event_type: "A4_MEM_INJECT",
        created_at: "2026-07-26T10:00:00Z",
      },
    });
    // Does not fabricate an unverified row before server reconciliation.
    expect(screen.queryByText("evt-new")).not.toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(450);
    await waitFor(() => {
      expect(screen.getByText("evt-new")).toBeInTheDocument();
    });
  });

  it("reconciles status from server on state_change", async () => {
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    // Initially shows "新建"
    expect(screen.getByText("新建")).toBeInTheDocument();

    mockListEvents.mockResolvedValueOnce({
      data: listResponse([makeItem({ status: "triaging" })]),
      headers: SCOPE_HEADER,
    });
    socketHandler?.({
      type: "state_change",
      event_id: "evt-1",
      payload: { from_status: "new", to_status: "triaging" },
    });

    await vi.advanceTimersByTimeAsync(450);
    await waitFor(() => {
      expect(screen.getByText("研判中")).toBeInTheDocument();
    });
  });

  it("shows unsynced hints after server reconciles CLOSED external_unsynced", async () => {
    const item = makeItem({
      status: "reporting",
      writeback_required: true,
      writeback_overall_status: "pending",
    });
    mockListEvents.mockResolvedValue({ data: listResponse([item]), headers: SCOPE_HEADER });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    mockListEvents.mockResolvedValueOnce({
      data: listResponse([{ ...item, status: "closed" }]),
      headers: SCOPE_HEADER,
    });
    socketHandler?.({
      type: "state_change",
      event_id: "evt-1",
      payload: {
        from_status: "reporting",
        to_status: "closed",
        external_unsynced: true,
      },
    });

    await vi.advanceTimersByTimeAsync(450);
    await waitFor(() => {
      expect(screen.getAllByText("本地已关/外部未确认").length).toBeGreaterThan(0);
    });
  });

  it("does not rewrite overall writeback status from a single writeback_updated", async () => {
    const item = makeItem({
      writeback_required: true,
      writeback_overall_status: "pending",
    });
    mockListEvents.mockResolvedValue({ data: listResponse([item]), headers: SCOPE_HEADER });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    expect(screen.getByText("待发送")).toBeInTheDocument();

    socketHandler?.({
      type: "writeback_updated",
      event_id: "evt-1",
      payload: {
        disposition_id: "disp-1",
        writeback_id: "wb-1",
        status: "CONFIRMED",
      },
    });

    // A single writeback_updated is not event-level overall status.
    await waitFor(() => {
      expect(screen.getByText("待发送")).toBeInTheDocument();
    });
    expect(screen.queryByText("已同步（弱证据）")).not.toBeInTheDocument();
  });

  it("calls triggerInvestigation and reconciles row from server", async () => {
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    mockListEvents.mockResolvedValueOnce({
      data: listResponse([makeItem({ status: "triaging" })]),
      headers: SCOPE_HEADER,
    });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const btn = screen.getByTestId("trigger-investigation-evt-1");
    await user.click(btn);
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    // ISSUE-204: report-generation toggle defaults ON so investigate can CLOSED.
    const toggle = screen.getByTestId("investigate-generate-report");
    expect(toggle).toBeChecked();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 1,
        policyVersion: "issue109_v1",
      }),
    );
    await waitFor(() => {
      expect(screen.getByText("研判中")).toBeInTheDocument();
    });
  });

  it("shows in-progress hint on 409 investigation_in_progress", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(
      new ApiError({
        error_code: "investigation_in_progress",
        error_message: "Already in progress",
      }),
    );
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 1,
        policyVersion: "issue109_v1",
      }),
    );
    // Warning hint should appear
    await waitFor(() => {
      expect(screen.getByText(/已在研判流程中/)).toBeInTheDocument();
    });
    // Dedicated branch only — the catch fallback must not fire a second toast.
    expect(screen.queryByText("Already in progress")).not.toBeInTheDocument();
  });

  it("shows warning toast on 409 conflict", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(
      new ApiError({ error_code: "conflict", error_message: "Conflict" }),
    );
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => {
      expect(screen.getByText(/已在研判流程中/)).toBeInTheDocument();
    });
    // Dedicated branch only — the catch fallback must not fire a second toast.
    expect(screen.queryByText("Conflict")).not.toBeInTheDocument();
  });

  it("shows dedicated error toast on full_loop_unavailable", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(
      new ApiError({
        error_code: "full_loop_unavailable",
        error_message: "analysis_only mode",
      }),
    );
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => {
      expect(screen.getByText(/analysis_only 模式/)).toBeInTheDocument();
    });
    expect(screen.queryByText("analysis_only mode")).not.toBeInTheDocument();
  });

  it("shows error toast with backend message on 503 task_unavailable", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(
      new ApiError({
        error_code: "task_unavailable",
        error_message: "Task unavailable",
      }),
    );
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => {
      expect(screen.getByText("Task unavailable")).toBeInTheDocument();
    });
  });

  it("shows fallback toast on unknown error_code", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(
      new ApiError({
        error_code: "unknown_error",
        error_message: "",
      }),
    );
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    // Empty backend message -> falls back to error_code.
    await waitFor(() => {
      expect(screen.getByText("unknown_error")).toBeInTheDocument();
    });
  });

  it("shows fallback toast on unexpected non-API error", async () => {
    mockTriggerInvestigation.mockRejectedValueOnce(new Error("boom"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => {
      expect(screen.getByText("调查触发失败")).toBeInTheDocument();
    });
  });

  it("triggers full-loop investigation when selected", async () => {
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    const fullLoop = screen.getByTestId("investigate-mode-full-loop");
    await waitFor(() => expect(fullLoop).not.toBeDisabled());
    await user.click(fullLoop);
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: true,
        generateReport: true,
        evidenceVersion: 1,
        policyVersion: "issue109_v1",
      }),
    );
  });

  it("disables full-loop option when deployment is analysis_only", async () => {
    mockGetInvestigationCapability.mockResolvedValue({
      data: {
        ...capable,
        can_propose_response: false,
        analysis_mode: "analysis_only",
        disabled_reasons: ["当前部署为仅分析模式，不能生成处置方案"],
      },
    });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    const fullLoop = screen.getByTestId("investigate-mode-full-loop");
    expect(fullLoop).toBeDisabled();
    await waitFor(() => {
      expect(screen.getByText(/ORCHESTRATION_MODE=analysis_only/)).toBeInTheDocument();
    });
  });

  it("disables full-loop with health-check copy when health fails", async () => {
    mockGetInvestigationCapability.mockRejectedValue(new Error("health down"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    const fullLoop = screen.getByTestId("investigate-mode-full-loop");
    expect(fullLoop).toBeDisabled();
    await waitFor(() => {
      expect(screen.getByText(/当前事件调查能力读取失败/)).toBeInTheDocument();
    });
  });

  it("shows approval policy version in investigate modal", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    expect(screen.getByTestId("investigation-policy-version")).toHaveTextContent(
      "issue109_v1",
    );
    expect(screen.getByTestId("investigation-policy-version")).toHaveTextContent(
      "仅分析，不提交审批",
    );
  });

  it("disables trigger button when event already in-progress", async () => {
    const item = makeItem({ status: "triaging" });
    mockListEvents.mockResolvedValue({ data: listResponse([item]), headers: SCOPE_HEADER });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    const btn = screen.getByTestId("trigger-investigation-evt-1") as HTMLButtonElement;
    expect(btn).toBeDisabled();
  });

  it("disables trigger button when event is waiting for approval", async () => {
    const item = makeItem({ status: "waiting_approval" });
    mockListEvents.mockResolvedValue({ data: listResponse([item]), headers: SCOPE_HEADER });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    const btn = screen.getByTestId("trigger-investigation-evt-1") as HTMLButtonElement;
    expect(btn).toBeDisabled();
  });

  it("polls listEvents when socket stays disconnected", async () => {
    mockSocketIsConnected.current = false;
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalledTimes(1));

    await vi.advanceTimersByTimeAsync(5_000);
    await vi.advanceTimersByTimeAsync(10_000);

    await waitFor(() => expect(mockListEvents.mock.calls.length).toBeGreaterThan(1));
  });

  it("tracks celery task_id/intent_id and polls GET /tasks in celery mode", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-celery-1",
        intent_id: "iin-evt-1",
      },
    });
    let resolveFirstGetTask: (value: {
      data: { task_id: string; state: string; event_id: string };
    }) => void;
    const firstGetTask = new Promise<{
      data: { task_id: string; state: string; event_id: string };
    }>((resolve) => {
      resolveFirstGetTask = resolve;
    });
    mockGetTask
      .mockReturnValueOnce(firstGetTask)
      .mockResolvedValue({
        data: { task_id: "task-celery-1", state: "SUCCESS", event_id: "evt-1" },
      });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 1,
        policyVersion: "issue109_v1",
      }),
    );
    expect(await screen.findByTestId("celery-task-evt-1")).toHaveTextContent(
      "Celery 排队中",
    );

    resolveFirstGetTask!({
      data: { task_id: "task-celery-1", state: "STARTED", event_id: "evt-1" },
    });
    await waitFor(() => expect(mockGetTask).toHaveBeenCalledWith("task-celery-1"));
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 执行中"),
    );

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 已完成"),
    );
  });

  it("registers celery track after delayed health load", async () => {
    let resolveHealth: (value: { data: typeof capable }) => void;
    mockGetInvestigationCapability.mockReturnValue(
      new Promise((resolve) => {
        resolveHealth = resolve;
      }),
    );
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-early-1",
        intent_id: "iin-early-1",
      },
    });
    mockGetTask.mockResolvedValue({
      data: { task_id: "task-early-1", state: "STARTED", event_id: "evt-1" },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(screen.getByText("开始调查").closest("button")).toBeDisabled();

    resolveHealth!({ data: capable });
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => expect(mockTriggerInvestigation).toHaveBeenCalled());

    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent(/Celery/),
    );

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() => expect(mockGetTask).toHaveBeenCalledWith("task-early-1"));
  });

  it("does not promote event row status when celery task reaches SUCCESS", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-no-fake-success",
        intent_id: null,
      },
    });
    mockGetTask.mockResolvedValue({
      data: {
        task_id: "task-no-fake-success",
        state: "SUCCESS",
        event_id: "evt-1",
      },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 已完成"),
    );
    expect(screen.getByText("新建")).toBeInTheDocument();
    expect(screen.queryByText("已关闭")).not.toBeInTheDocument();
  });

  it("shows FAILURE celery badge when task fails", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-fail-1",
        intent_id: "iin-evt-1",
      },
    });
    mockGetTask.mockResolvedValue({
      data: { task_id: "task-fail-1", state: "FAILURE", event_id: "evt-1" },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 失败"),
    );
  });

  it("surfaces intent_id in celery task tooltip when present", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: capable });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-celery-1",
        intent_id: "iin-evt-1",
      },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    const tag = await screen.findByTestId("celery-task-evt-1");
    await user.hover(tag);
    expect(
      await screen.findByText("task_id: task-celery-1 · intent_id: iin-evt-1"),
    ).toBeInTheDocument();
  });

  it("tracks accepted task_id even when capability reports background mode", async () => {
    mockGetInvestigationCapability.mockResolvedValue({ data: { ...capable, task_mode: "background" } });
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "triaging",
        task_id: "task-bg-1",
        intent_id: "iin-evt-1",
      },
    });
    mockGetTask.mockResolvedValue({
      data: { task_id: "task-bg-1", state: "STARTED", event_id: "evt-1" },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => expect(mockTriggerInvestigation).toHaveBeenCalled());
    expect(await screen.findByTestId("celery-task-evt-1")).toBeInTheDocument();
    await waitFor(() => expect(mockGetTask).toHaveBeenCalledWith("task-bg-1"));
  });

  it("readonly capability cannot submit investigation", async () => {
    mockGetInvestigationCapability.mockResolvedValue({
      data: {
        ...capable,
        can_analyze: false,
        can_propose_response: false,
        disabled_reasons: ["当前账号没有调查角色"],
      },
    });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByText("当前账号没有调查角色")).toBeInTheDocument();
    expect(screen.getByText("开始调查").closest("button")).toBeDisabled();
    expect(mockTriggerInvestigation).not.toHaveBeenCalled();
  });

  it("restores accepted task tracking after refresh", async () => {
    sessionStorage.setItem("soc.investigation.tracks", JSON.stringify([{
      event_id: "evt-1", task_id: "task-restored", intent_id: "iin-restored",
      state: "STARTED", poll_interrupted: false,
    }]));
    mockGetTask.mockResolvedValue({
      data: { task_id: "task-restored", state: "SUCCESS", event_id: "evt-1" },
    });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    expect(await screen.findByTestId("celery-task-evt-1")).toBeInTheDocument();
    await waitFor(() => expect(mockGetTask).toHaveBeenCalledWith("task-restored"));
  });

  it("does not submit investigation when capability cannot be read", async () => {
    mockGetInvestigationCapability.mockRejectedValue(new Error("health unavailable"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-full-loop")).toBeDisabled();
    expect(await screen.findByText(/无法读取该事件的调查能力/)).toBeInTheDocument();
    expect(screen.getByText("开始调查").closest("button")).toBeDisabled();
    expect(mockTriggerInvestigation).not.toHaveBeenCalled();
  });
});
