/** EventListPage tests — render, filters, socket updates, trigger (ISSUE-068). */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp, ConfigProvider } from "antd";
import type { InvestigationCapability } from "../../src/services/eventApi";
import type { EventListItem, EventListResponse } from "../../src/types/event";

// --- Mocks -------------------------------------------------------------

const mockListEvents = vi.fn();
const mockTriggerInvestigation = vi.fn();
const mockCapability = vi.fn();
const mockGetTask = vi.fn();
const mockIntent = vi.fn();

function taskReply(task_id:string, state:string, intent_id="iin-evt-1", task_mode="celery") {
  const intent_status = state === "STARTED" ? "started" : state === "SUCCESS" ? "terminal" : "dead";
  return { data: { task_id, state, intent_id, task_mode, revision:1, intent_status, event_id:"evt-1",event_status:"new" } };
}

vi.mock("../../src/services/eventApi", () => ({
  listEvents: (...args: unknown[]) => mockListEvents(...args),
  triggerInvestigation: (...args: unknown[]) => mockTriggerInvestigation(...args),
  getInvestigationCapability: (...args: unknown[]) => mockCapability(...args),
  getInvestigationIntent: (...args:unknown[]) => mockIntent(...args),
  getTask: (...args: unknown[]) => mockGetTask(...args),
}));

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

function capability(overrides: Partial<InvestigationCapability> = {}) {
  return {
    data: {
      event_id: "evt-1",
      task_mode: "background",
      can_analyze: true,
      can_review_evidence: true,
      evidence_mode: "simulated" as const,
      available_queries: ["query_account_login", "query_file_access"],
      required_queries: ["query_account_login", "query_file_access"],
      missing_queries: [],
      can_propose_response: true,
      analysis_mode: "full_loop",
      orchestration_mode: "graph",
      model_state: "simulated",
      configured: true,
      simulated: true,
      online: false,
      evidence_version: 7,
      policy_version: "scope-v1",
      disabled_reasons: [],
      active_task: null,
      ...overrides,
    } satisfies InvestigationCapability,
  };
}

// --- Fixtures ----------------------------------------------------------

function makeItem(over: Partial<EventListItem> = {}): EventListItem {
  return {
    event_id: "evt-1",
    event_type: "other",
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

const headers = { "x-soc-scope": "v1." + "a".repeat(64) };

function listResponse(items: EventListItem[], total?: number): EventListResponse {
  return {
    items,
    total: total ?? items.length,
    page: 1,
    page_size: 20,
  };
}

function renderPage(initialPath = "/events") {
  return render(
    <ConfigProvider theme={{ token: { motion: false } }} wave={{ disabled: true }}>
      <AntApp>
        <MemoryRouter initialEntries={[initialPath]}>
          <Routes>
            <Route path="/events" element={<EventListPage />} />
            <Route path="/events/:eventId" element={<div>detail</div>} />
          </Routes>
        </MemoryRouter>
      </AntApp>
    </ConfigProvider>,
  );
}

// Lazy import after mocks are registered.
let EventListPage: typeof import("../../src/pages/EventListPage").default;
beforeEach(async () => {
  ({ default: EventListPage } = await import("../../src/pages/EventListPage"));
});

describe("EventListPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sessionStorage.clear();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockListEvents.mockResolvedValue({ headers, data: listResponse([makeItem()]) });
    mockCapability.mockResolvedValue(capability());
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "triaging",
        task_id: "evt-1", task_mode: "background", revision: 1, intent_id: "iin-evt-1",
      },
    });
    mockIntent.mockResolvedValue(taskReply("evt-1","STARTED","iin-evt-1","background"));
    mockGetTask.mockResolvedValue(taskReply("task-celery-1","STARTED"));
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
    mockListEvents.mockResolvedValue({ headers, data: {
      ...listResponse([makeItem({ status: "closed", severity: "critical" })], 11), page: 2, page_size: 10,
    } });
    renderPage(
      "/events?status=closed&severity=critical&event_type=other&page=2&page_size=10",
    );
    await waitFor(() => {
      expect(mockListEvents).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "closed",
          severity: "critical",
          event_type: "other",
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
      expect(screen.getByText("恶意进程", { exact: true })).toBeInTheDocument();
    });
    await user.click(screen.getByText("恶意进程", { exact: true }));

    await waitFor(() => {
      expect(mockListEvents).toHaveBeenLastCalledWith(
        expect.objectContaining({ event_type: "malicious_process", page: 1 }),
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

  it("shows the authorized server row after event_created", async () => {
    renderPage();
    await waitFor(() => expect(mockListEvents).toHaveBeenCalled());
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    mockListEvents.mockResolvedValue({ headers, data: listResponse([
      makeItem({ event_id: "evt-new", event_type: "malicious_process", title: "已核实的新事件", severity:"critical" }),
      makeItem(),
    ]) });
    expect(socketHandler).toBeDefined();
    socketHandler?.({
      type: "event_created",
      event_id: "evt-new",
      payload: {
        event_id: "evt-new",
        severity: "critical",
        event_type: "malicious_process",
        created_at: "2026-07-26T10:00:00Z",
      },
    });

    expect(screen.queryByText("evt-new")).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(450); });
    await waitFor(() => {
      expect(screen.getByText("已核实的新事件")).toBeInTheDocument();
      expect(screen.getByText("evt-new")).toBeInTheDocument();
    });
  });

  it("updates status from the authorized page after state_change", async () => {
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    mockListEvents.mockResolvedValue({ headers, data: listResponse([makeItem({status:"triaging"})]) });
    expect(screen.getByText("新建")).toBeInTheDocument();

    socketHandler?.({
      type: "state_change",
      event_id: "evt-1",
      payload: { from_status: "new", to_status: "triaging" },
    });

    await act(async () => { await vi.advanceTimersByTimeAsync(450); });
    await waitFor(() => {
      expect(screen.getByText("研判中")).toBeInTheDocument();
    });
  });

  it("shows unsynced hints when state_change marks CLOSED external_unsynced", async () => {
    const item = makeItem({
      status: "reporting",
      writeback_required: true,
      writeback_overall_status: "pending",
    });
    mockListEvents.mockResolvedValue({ headers, data: listResponse([item]) });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    mockListEvents.mockResolvedValue({ headers, data: listResponse([
      { ...item, status: "closed" },
    ]) });
    socketHandler?.({
      type: "state_change",
      event_id: "evt-1",
      payload: {
        from_status: "reporting",
        to_status: "closed",
        external_unsynced: true,
      },
    });

    await act(async () => { await vi.advanceTimersByTimeAsync(450); });
    await waitFor(() => {
      expect(screen.getAllByText("本地已关/外部未确认").length).toBeGreaterThan(0);
    });
  });

  it("does not rewrite overall writeback status from a single writeback_updated", async () => {
    const item = makeItem({
      writeback_required: true,
      writeback_overall_status: "pending",
    });
    mockListEvents.mockResolvedValue({ headers, data: listResponse([item]) });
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

    await act(async () => { await vi.advanceTimersByTimeAsync(450); });
    expect(mockListEvents).toHaveBeenCalledTimes(2);
    // A single writeback_updated is not event-level overall status.
    await waitFor(() => {
      expect(screen.getByText("待发送")).toBeInTheDocument();
    });
    expect(screen.queryByText("已同步（弱证据）")).not.toBeInTheDocument();
  });

  it("calls triggerInvestigation and moves row to TRIAGING", async () => {
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const btn = screen.getByTestId("trigger-investigation-evt-1");
    await user.click(btn);
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    mockListEvents.mockResolvedValue({ headers, data: listResponse([makeItem({ status:"triaging" })]) });
    // ISSUE-204: report-generation toggle defaults ON so investigate can CLOSED.
    const toggle = screen.getByTestId("investigate-generate-report");
    expect(toggle).toBeChecked();
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 7,
        policyVersion: "scope-v1",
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
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 7,
        policyVersion: "scope-v1",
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
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => {
      expect(screen.getByText(/analysis_only 模式/)).toBeInTheDocument();
    });
    expect(screen.queryByText("analysis_only mode")).not.toBeInTheDocument();
  });

  it("requires a new preview when the investigation policy changed", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    mockTriggerInvestigation.mockRejectedValueOnce(new ApiError({
      error_code: "investigation_preview_changed",
      error_message: "stale preview",
    }, 409));
    renderPage();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(await screen.findByTestId("trigger-investigation-evt-1"));
    const submit = await screen.findByRole("button", { name: "开始调查" });
    await waitFor(() => expect(submit).toBeEnabled());
    await user.click(submit);
    expect(await screen.findByText(/请重新预览后再提交/)).toBeInTheDocument();
    expect(mockTriggerInvestigation).toHaveBeenCalledTimes(1);
    expect(mockGetTask).not.toHaveBeenCalled();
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
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: true,
        generateReport: true,
        evidenceVersion: 7,
        policyVersion: "scope-v1",
      }),
    );
  });

  it.each([
    { configured: false, online: true, simulated: false },
    { configured: true, online: false, simulated: false },
    { configured: true, online: true, simulated: undefined },
  ])("配置或通道不足仍可仅分析 %j", async channel => {
    mockCapability.mockResolvedValue(capability(channel));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await user.click(await screen.findByTestId("trigger-investigation-evt-1"));
    await waitFor(() => expect(screen.getByTestId("investigate-mode-analysis-only")).toBeEnabled());
    expect(screen.getByTestId("investigate-mode-full-loop")).toBeDisabled();
    expect(screen.getByRole("button", { name: "开始调查" })).toBeEnabled();
  });

  it("不依赖模型或平台名称判断是否可申请响应", async () => {
    mockCapability.mockResolvedValue(capability({
      configured: true, online: true, simulated: false, model_state: "configured",
      connector_id: "adapter-A", evidence_mode: "active",
    }));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await user.click(await screen.findByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByText("已在线")).toBeInTheDocument();
    expect(screen.getByTestId("investigate-mode-full-loop")).toBeEnabled();
  });

  it.each([
    ["existing_only", [], ["query_account_login", "query_file_access"], "仅已有证据"],
    ["partial", ["query_account_login"], ["query_file_access"], "部分可补证"],
  ] as const)("预览 %s 保留研判，缺项不能开放建议", async (mode, available, missing, title) => {
    mockCapability.mockResolvedValue(capability({
      configured: true, online: true, simulated: false, evidence_mode: mode,
      available_queries: [...available], missing_queries: [...missing],
    }));
    renderPage();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(await screen.findByTestId("trigger-investigation-evt-1"));
    const coverage = await screen.findByTestId("evidence-coverage");
    expect(coverage).toHaveTextContent(title);
    expect(coverage).toHaveTextContent("必查 账号登录、文件访问");
    expect(coverage).toHaveTextContent(/缺少 .*文件访问/);
    expect(screen.getByTestId("investigate-mode-analysis-only")).toBeEnabled();
    expect(screen.getByTestId("investigate-mode-full-loop")).toBeDisabled();
  });

  it("disables full-loop option when deployment is analysis_only", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "analysis_only",
      analysis_mode: "analysis_only",
      can_propose_response: false,
    }));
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

  it("blocks submission when the event capability cannot be confirmed", async () => {
    mockCapability.mockRejectedValue(new Error("capability unavailable"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    const fullLoop = screen.getByTestId("investigate-mode-full-loop");
    expect(fullLoop).toBeDisabled();
    await waitFor(() => {
      expect(screen.getByText(/无法确认此事件的调查能力/)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "开始调查" })).toBeDisabled();
      expect(mockTriggerInvestigation).not.toHaveBeenCalled();
    });
  });

  it("shows approval policy version in investigate modal", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      approval_policy_version: "issue109_v1",
      auto_response_enabled: true,
    }));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-modal")).toBeInTheDocument();
    expect(screen.getByTestId("investigation-policy-version")).toHaveTextContent(
      "issue109_v1",
    );
    expect(screen.getByTestId("investigation-policy-version")).toHaveTextContent(
      "自动响应已启用",
    );
  });

  it("disables trigger button when event already in-progress", async () => {
    const item = makeItem({ status: "triaging" });
    mockListEvents.mockResolvedValue({ headers, data: listResponse([item]) });
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();
    const btn = screen.getByTestId("trigger-investigation-evt-1") as HTMLButtonElement;
    expect(btn).toBeDisabled();
  });

  it("disables trigger button when event is waiting for approval", async () => {
    const item = makeItem({ status: "waiting_approval" });
    mockListEvents.mockResolvedValue({ headers, data: listResponse([item]) });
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

  it("tracks celery task_id/intent_id and polls the durable intent in celery mode", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      task_mode: "celery",
    }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-celery-1", task_mode: "celery", revision: 1,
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
    mockIntent
      .mockReturnValueOnce(firstGetTask)
      .mockResolvedValue(taskReply("task-celery-1", "SUCCESS", "iin-evt-1"));

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await user.click(screen.getByText("开始调查"));

    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("evt-1", {
        includeResponseExecution: false,
        generateReport: true,
        evidenceVersion: 7,
        policyVersion: "scope-v1",
      }),
    );
    expect(await screen.findByTestId("celery-task-evt-1")).toHaveTextContent(
      "Celery 排队中",
    );

    resolveFirstGetTask!(taskReply("task-celery-1", "STARTED", "iin-evt-1"));
    await waitFor(() => expect(mockIntent).toHaveBeenCalledWith("iin-evt-1"));
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 执行中"),
    );

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 已完成"),
    );
  });

  it("waits for delayed capability before registering the Celery task", async () => {
    let resolveCapability!: (value: ReturnType<typeof capability>) => void;
    mockCapability.mockReturnValue(new Promise((resolve) => { resolveCapability = resolve; }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-early-1", task_mode: "celery", revision: 1,
        intent_id: "iin-early-1",
      },
    });
    let resolveTask!: (value: unknown) => void;
    mockIntent.mockReturnValueOnce(new Promise((resolve) => { resolveTask = resolve; }));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(mockCapability).toHaveBeenCalledWith("evt-1");
    const ok = screen.getByRole("button", { name: "开始调查" });
    expect(ok).toBeDisabled();
    await user.click(ok);
    expect(mockTriggerInvestigation).not.toHaveBeenCalled();
    expect(screen.queryByTestId("celery-task-evt-1")).not.toBeInTheDocument();
    resolveCapability(capability({ task_mode: "celery" }));
    await waitFor(() => expect(ok).toBeEnabled());
    await user.click(ok);
    expect(await screen.findByTestId("celery-task-evt-1")).toHaveTextContent("Celery 排队中");
    await waitFor(() => expect(mockIntent).toHaveBeenCalledWith("iin-early-1"));
    resolveTask(taskReply("task-early-1", "STARTED", "iin-early-1"));
    await waitFor(() => expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 执行中"));
  });

  it("does not promote event row status when celery task reaches SUCCESS", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      task_mode: "celery",
    }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-no-fake-success", task_mode: "celery", revision: 1,
        intent_id: null,
      },
    });
    mockGetTask.mockResolvedValue({
      data: {
        task_id: "task-no-fake-success", revision:1, task_mode:"celery", intent_id:"legacy-1", intent_status:"terminal", event_status:"new",
        state: "SUCCESS",
        event_id: "evt-1",
      },
    });

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await user.click(screen.getByText("开始调查"));

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 已完成"),
    );
    expect(screen.getByText("新建")).toBeInTheDocument();
    expect(screen.queryByText("已关闭")).not.toBeInTheDocument();
  });

  it("shows FAILURE celery badge when task fails", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      task_mode: "celery",
    }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-fail-1", task_mode: "celery", revision: 1,
        intent_id: "iin-evt-1",
      },
    });
    mockIntent.mockResolvedValue(taskReply("task-fail-1", "FAILURE", "iin-evt-1"));

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await user.click(screen.getByText("开始调查"));

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 失败"),
    );
  });

  it("surfaces intent_id in celery task tooltip when present", async () => {
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      task_mode: "celery",
    }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-celery-1", task_mode: "celery", revision: 1,
        intent_id: "iin-evt-1",
      },
    });

    mockIntent.mockResolvedValue(taskReply("task-celery-1", "STARTED"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await user.click(screen.getByText("开始调查"));

    const tag = await screen.findByTestId("celery-task-evt-1");
    await user.hover(tag);
    expect(
      await screen.findByText("task_id: task-celery-1 · intent_id: iin-evt-1"),
    ).toBeInTheDocument();
  });

  it("does not poll celery tasks in background task_mode", async () => {
    sessionStorage.setItem("soc.investigation.tracks", JSON.stringify([
      { event_id: "evt-1", task_id: "task-before-restart", state: "PENDING" },
    ]));
    mockCapability.mockResolvedValue(capability({
      orchestration_mode: "graph",
      can_propose_response: true,
      task_mode: "background",
    }));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "triaging",
        task_id: "task-bg-1", task_mode: "background", revision: 1,
        intent_id: "iin-evt-1",
      },
    });

    mockIntent.mockResolvedValue(taskReply("task-bg-1", "STARTED","iin-evt-1","background"));
    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => expect(mockTriggerInvestigation).toHaveBeenCalled());
    expect(screen.queryByTestId("celery-task-evt-1")).not.toBeInTheDocument();
    expect(await screen.findByTestId("background-task-evt-1")).toHaveTextContent("后台任务");
    await vi.advanceTimersByTimeAsync(6_000);
    expect(mockGetTask).not.toHaveBeenCalled();
  });

  it("retries capability safely and follows the task mode in the accepted response", async () => {
    mockCapability.mockRejectedValueOnce(new Error("temporarily unavailable"));
    mockTriggerInvestigation.mockResolvedValue({
      data: {
        event_id: "evt-1",
        status: "new",
        task_id: "task-health-fail", revision: 1,
        intent_id: "iin-health-fail",
        task_mode: "celery",
      },
    });
    mockIntent.mockResolvedValue(taskReply("task-health-fail", "STARTED", "iin-health-fail"));

    renderPage();
    expect(await screen.findByText("Suspicious login")).toBeInTheDocument();

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByTestId("trigger-investigation-evt-1"));
    expect(await screen.findByTestId("investigate-mode-full-loop")).toBeDisabled();
    await user.click(await screen.findByRole("button", { name: /重.*试/ }));
    await user.click(screen.getByText("开始调查"));

    await waitFor(() => expect(mockTriggerInvestigation).toHaveBeenCalled());
    expect(await screen.findByTestId("celery-task-evt-1")).toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(3_000);
    await waitFor(() => expect(mockIntent).toHaveBeenCalledWith("iin-health-fail"));
    await waitFor(() =>
      expect(screen.getByTestId("celery-task-evt-1")).toHaveTextContent("Celery 执行中"),
    );
  });

  it("does not reuse another event's capability or submit denied requests", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    mockCapability.mockResolvedValueOnce(capability({event_id: "evt-other"}))
      .mockResolvedValueOnce(capability({can_analyze: false, disabled_reasons: ["role_denied"]}));
    renderPage();
    await user.click(await screen.findByTestId("trigger-investigation-evt-1"));
    await user.click(await screen.findByRole("button", { name: /重.*试/ }));
    expect(await screen.findByText("role_denied")).toBeInTheDocument();
    expect(screen.getByTestId("investigate-mode-full-loop")).toBeDisabled();
    expect(screen.getByRole("button", { name: "开始调查" })).toBeDisabled();
    expect(mockTriggerInvestigation).not.toHaveBeenCalled();
  });

  it("ignores a cancelled modal's late response", async () => {
    let late!: (value: ReturnType<typeof capability>) => void;
    mockCapability.mockReturnValueOnce(new Promise(resolve => { late = resolve; }))
      .mockResolvedValueOnce(capability({ can_propose_response: false, disabled_reasons: ["read_only"] }));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    const trigger = await screen.findByTestId("trigger-investigation-evt-1");
    await user.click(trigger);
    await user.click(screen.getByRole("button", { name: /取.*消/ }));
    await user.click(trigger);
    expect(await screen.findByText("read_only")).toBeInTheDocument();
    late(capability());
    await vi.advanceTimersByTimeAsync(30);
    expect(screen.getByTestId("investigate-mode-full-loop")).toBeDisabled();
    expect(screen.getByRole("button", { name: "开始调查" })).toBeEnabled();
  });
});
