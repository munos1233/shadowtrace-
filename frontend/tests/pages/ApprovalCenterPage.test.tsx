/** ApprovalCenterPage tests (ISSUE-073 / ISSUE-207). */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import ApprovalPage from "../../src/pages/ApprovalPage";
import { ApiError } from "../../src/services/apiClient";

const { mockIsActionTimedOut } = vi.hoisted(() => ({
  mockIsActionTimedOut: vi.fn(() => false),
}));

vi.mock("../../src/stores/approvalStore", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../src/stores/approvalStore")>();
  return {
    ...actual,
    useApprovalStore: vi.fn(),
    isActionTimedOut: mockIsActionTimedOut,
  };
});

import { useApprovalStore } from "../../src/stores/approvalStore";

const mockStore = {
  pendingApprovals: [] as unknown[],
  eventPendingApprovals: [] as unknown[],
  loading: false,
  error: null as string | null,
  eventLoading: false,
  eventError: null as string | null,
  total: 0,
  eventScope: null as string | null,
  approvalDeadlines: {} as Record<string, string>,
  loadPendingApprovals: vi.fn(async () => "ok"),
  setEventScope: vi.fn(),
  approve: vi.fn(),
  reject: vi.fn(),
};

function setStore(overrides: Partial<typeof mockStore>) {
  const store = { ...mockStore, ...overrides };
  const withRound = (row: unknown) => ({ approval_id: "round-1", ...(row as object) });
  (useApprovalStore as unknown as ReturnType<typeof vi.fn>).mockReturnValue({
    ...store,
    globalQueue: {
      items: store.pendingApprovals.map(withRound), total: store.total || store.pendingApprovals.length,
      page: 1, loading: store.loading, error: store.error,
    },
    eventQueue: {
      items: store.eventPendingApprovals.map(withRound), total: store.eventPendingApprovals.length,
      page: 1, loading: store.eventLoading, error: store.eventError,
    },
  });
}

function renderPage(initialPath = "/approvals") {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <ApprovalPage />
    </MemoryRouter>,
  );
}

describe("ApprovalPage", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  beforeEach(() => {
    vi.clearAllMocks();
    mockIsActionTimedOut.mockReturnValue(false);
    setStore({});
  });

  it("renders page title", () => {
    renderPage();
    expect(screen.getByText("审批中心")).toBeDefined();
  });

  it("shows empty state with guidance on how approvals are produced", () => {
    renderPage();
    expect(screen.getByText("暂无待审批动作")).toBeDefined();
    expect(screen.getByText("前往事件看板发起调查")).toBeDefined();
    expect(
      screen.getByText(/仅「分析」调查不会产生待审批动作/),
    ).toBeDefined();
  });

  it("renders the scoped event's actions for ?event_id= and shows the filter hint", async () => {
    setStore({
      eventScope: "evt-a",
      eventPendingApprovals: [
        {
          action_id: "act-a",
          event_id: "evt-a",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
      // A different event exists in the global queue — the deep link must not
      // render it (ISSUE-207 review: scoped state is isolated).
      pendingApprovals: [
        {
          action_id: "act-b",
          event_id: "evt-b",
          action_name: "isolate_host",
          tool_name: "isolate_host",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });

    renderPage("/approvals?event_id=evt-a");
    expect(screen.getByTestId("approval-event-filter-hint")).toHaveTextContent(
      "仅显示事件 evt-a 的待审批动作",
    );
    expect(screen.getByText("block_ip")).toBeDefined();
    expect(screen.queryByText("isolate_host")).not.toBeInTheDocument();
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(1);
  });

  it("deep link queries the target event directly (bypasses 200-event page limit)", async () => {
    renderPage("/approvals?event_id=evt-deep");

    // ISSUE-207 review fix: with ?event_id= the page must not rely on the global
    // first-200-events board, but fetch that event's waiting actions directly.
    await waitFor(() =>
      expect(mockStore.setEventScope).toHaveBeenCalledWith("evt-deep"),
    );
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(1);
  });

  it("deep-link empty state follows scoped loading, not the global poll", async () => {
    // Global poll idle but scoped request still in flight -> no empty state yet.
    setStore({ eventScope: "evt-a", eventLoading: true, loading: false, eventPendingApprovals: [] });
    renderPage("/approvals?event_id=evt-a");
    expect(screen.queryByText("该事件暂无待审批动作")).not.toBeInTheDocument();

    // Scoped idle while the global poll is still loading -> empty state shown.
    setStore({ eventScope: "evt-a", eventLoading: false, loading: true, eventPendingApprovals: [] });
    renderPage("/approvals?event_id=evt-a");
    expect(screen.getByText("该事件暂无待审批动作")).toBeDefined();
  });

  it("does not offer a decision without an approval round", () => {
    setStore({ pendingApprovals: [{
      action_id: "a", event_id: "evt", action_level: "l4", action_name: "review",
      status: "waiting_approval", approval_id: null, plan_revision: 1,
    }] });
    renderPage();
    expect(screen.getByText("缺少审批轮次，请刷新。")).toBeInTheDocument();
    expect(screen.queryByTestId("approval-card-approve-a")).toBeNull();
    expect(screen.queryByTestId("approval-card-reject-a")).toBeNull();
  });

  it("never claims approval or execution when a rejection loses its response", async () => {
    const user = userEvent.setup();
    setStore({ pendingApprovals: [{
      action_id: "a", event_id: "evt", action_level: "l4", action_name: "review",
      status: "waiting_approval", approval_id: "a-1", plan_revision: 1,
    }] });
    mockStore.reject.mockRejectedValueOnce(
      new ApiError({ error_code: "network_error", error_message: "network" }),
    );
    renderPage();
    await user.click(screen.getByTestId("approval-card-reject-a"));
    const dialog = await screen.findByRole("dialog", { name: "拒绝动作" });
    await user.type(within(dialog).getByPlaceholderText("请填写拒绝原因"), "reject");
    await user.click(within(dialog).getByRole("button", { name: /拒\s*绝/ }));
    expect((await screen.findAllByText(/审批结果尚未确认/)).length).toBeGreaterThan(0);
    expect(screen.queryByText(/批准已提交|后台仍在执行/)).toBeNull();
    expect(mockStore.reject).toHaveBeenCalledTimes(1);
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledWith({ silent: true, force: true });
  });

  it("reloads the queue when approve hits approval_decision_conflict", async () => {
    const user = userEvent.setup();
    setStore({
      pendingApprovals: [
        {
          action_id: "act-1",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockStore.approve.mockRejectedValueOnce(
      new ApiError({
        error_code: "approval_decision_conflict",
        error_message: "already decided",
      }),
    );

    renderPage();
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    expect(
      (await screen.findAllByText("审批状态或轮次已变化，已刷新最新状态。")).length,
    ).toBeGreaterThan(0);
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(2);
    expect(mockStore.loadPendingApprovals).toHaveBeenLastCalledWith({ silent: true, force: true });
  });

  it("deep-link 409 refreshes the scoped event, not the global queue", async () => {
    const user = userEvent.setup();
    setStore({
      eventScope: "evt-deep",
      eventPendingApprovals: [
        {
          action_id: "act-deep",
          approval_id: "cycle-2",
          event_id: "evt-deep",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockStore.approve.mockRejectedValueOnce(
      new ApiError({
        error_code: "approval_decision_conflict",
        error_message: "already decided",
      }),
    );

    renderPage("/approvals?event_id=evt-deep");
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    // Scoped refresh keeps the remaining actions of the target event instead of
    // swapping to the global first-200-events board (ISSUE-207 review).
    expect(
      (await screen.findAllByText("审批状态或轮次已变化，已刷新最新状态。")).length,
    ).toBeGreaterThan(0);
    expect(mockStore.approve).toHaveBeenCalledWith("act-deep", expect.objectContaining({ approval_id: "cycle-2" }));
    expect(mockStore.setEventScope).toHaveBeenLastCalledWith("evt-deep");
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(2);
    expect(mockStore.loadPendingApprovals).toHaveBeenLastCalledWith({ silent: true, force: true });
  });

  it("renders approval cards and revision progress", async () => {
    setStore({
      total: 42,
      pendingApprovals: [
        {
          action_id: "act-1",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          execution_owner: "xdr_managed",
          target: "10.0.0.1",
          target_type: "ip",
          status: "waiting_approval",
          plan_revision: 1,
          deadline: "2099-01-01T00:00:00Z",
          revision_decided: 1,
          revision_total: 3,
          updated_at: new Date().toISOString(),
        },
        {
          action_id: "act-2",
          event_id: "evt-test",
          action_name: "review",
          action_level: "l2",
          execution_phase: "immediate",
          plan_revision: 2,
          revision_decided: 2,
          revision_total: 5,
          updated_at: new Date().toISOString(),
        },
      ],
    });

    renderPage();
    expect(screen.getByText("block_ip")).toBeDefined();
    expect(screen.getByText("L4")).toBeDefined();
    expect(screen.getByText(/revision 1 · 本 revision 已决出 1\/3/)).toBeDefined();
    expect(screen.getByText(/revision 2 · 本 revision 已决出 2\/5/)).toBeDefined();
    expect(screen.getByText("共 42 个待审批动作")).toBeDefined();
    expect(mockIsActionTimedOut).toHaveBeenCalledWith(expect.anything(), "2099-01-01T00:00:00Z");
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByTitle("2"));
    expect(mockStore.loadPendingApprovals).toHaveBeenLastCalledWith({ page: 2 });
  });

  it("shows timed-out badge for old actions", async () => {
    mockIsActionTimedOut.mockReturnValue(true);
    setStore({
      pendingApprovals: [
        {
          action_id: "act-old",
          event_id: "evt-test",
          action_name: "isolate_host",
          tool_name: "isolate_host",
          action_level: "l4",
          execution_phase: "immediate",
          execution_owner: "direct_tool",
          target: "host-1",
          target_type: "host",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date(Date.now() - 40 * 60 * 1000).toISOString(),
        },
      ],
    });

    renderPage();
    expect(screen.getByText("已超时")).toBeDefined();
  });

  it("shows deferred action tag", async () => {
    setStore({
      pendingApprovals: [
        {
          action_id: "act-def",
          event_id: "evt-test",
          action_name: "update_disposition",
          tool_name: "update_disposition",
          action_level: "l2",
          execution_phase: "post_verify",
          execution_owner: "xdr_managed",
          target: null,
          target_type: null,
          status: "waiting_approval",
          plan_revision: 2,
          updated_at: new Date().toISOString(),
        },
      ],
    });

    renderPage();
    expect(screen.getByText("POST_VERIFY")).toBeDefined();
  });

  it("retries a failed queue without falsely displaying an empty state", async () => {
    setStore({ error: "Network Error" });
    renderPage();
    expect(screen.getByText("Network Error")).toBeDefined();
    expect(screen.queryByText("暂无待审批动作")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: /重\s*试/ }));
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(2);
  });

  it("retains a failed rejection reason for retry and binds the same approval cycle", async () => {
    const user = userEvent.setup();
    setStore({
      pendingApprovals: [{
        action_id: "a", event_id: "e", action_level: "l2", action_name: "review",
        approval_id: "a-2", status: "waiting_approval", plan_revision: 1, revision_decided: 0, revision_total: 1,
      }],
    });
    mockStore.reject.mockRejectedValueOnce(new Error("failed")).mockResolvedValueOnce({
      action_id: "a", status: "rejected", message: "rejected",
    });
    renderPage();
    await user.click(screen.getByTestId("approval-card-reject-a"));
    const dialog = await screen.findByRole("dialog", { name: "拒绝动作" });
    const comment = within(dialog).getByPlaceholderText("请填写拒绝原因");
    await user.type(comment, "needs review");
    const submit = within(dialog).getByRole("button", { name: /拒\s*绝/ });
    await user.click(submit);
    await screen.findByText("审批操作失败");
    expect(comment).toHaveValue("needs review");
    await user.click(submit);
    await waitFor(() => expect(mockStore.reject).toHaveBeenCalledTimes(2));
    expect(mockStore.reject).toHaveBeenLastCalledWith("a", expect.objectContaining({
      approval_id: "a-2", comment: "needs review",
    }));
  });

  it("shows 403 permission hint when approve is forbidden by backend", async () => {
    const user = userEvent.setup();
    setStore({
      pendingApprovals: [
        {
          action_id: "act-1",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockStore.approve.mockRejectedValueOnce(
      new ApiError({ error_code: "forbidden", error_message: "requires one of roles: approver" }),
    );

    renderPage();
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    expect(
      await screen.findByText("无审批权限（403）：需要 approver 角色，请联系管理员授权。"),
    ).toBeDefined();
  });

  it("surfaces resume_status feedback after approve in the approval center", async () => {
    const user = userEvent.setup();
    setStore({
      pendingApprovals: [
        {
          action_id: "act-resume",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockStore.approve.mockResolvedValueOnce({
      action_id: "act-resume",
      status: "approved",
      message: "approved",
      resume_status: "ok",
      degraded: false,
    });

    renderPage();
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    expect(
      await screen.findByText("动作 act-resume 已批准，调查流程已继续"),
    ).toBeDefined();
  });

  it("surfaces failed resume with backend message detail", async () => {
    const user = userEvent.setup();
    setStore({
      pendingApprovals: [
        {
          action_id: "act-fail",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockStore.approve.mockResolvedValueOnce({
      action_id: "act-fail",
      status: "approved",
      message: "graph resume timeout",
      resume_status: "failed",
      degraded: false,
    });

    renderPage();
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    expect(
      await screen.findByText(
        "动作 act-fail 已批准，但调查流程继续失败，请查看事件状态：graph resume timeout",
      ),
    ).toBeDefined();
  });

  it("disables approval card actions and shows role hint without approver", async () => {
    vi.stubEnv("VITE_AUTH_ROLES", "analyst");
    vi.stubEnv("VITE_DEV_AUTH_TOKEN", "e2e-token");
    setStore({
      pendingApprovals: [
        {
          action_id: "act-role",
          event_id: "evt-test",
          action_name: "block_ip",
          tool_name: "block_ip",
          action_level: "l4",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });

    renderPage();
    expect(screen.getByTestId("approval-role-hint")).toHaveTextContent("当前角色无审批权限");
    expect(screen.getByTestId("approval-card-disabled-act-role")).toHaveTextContent("无审批权限");
    expect(screen.queryByText("批准", { exact: true })).toBeNull();
  });

  it("closes the modal and refreshes when approve times out waiting on resume", async () => {
    const user = userEvent.setup();
    mockStore.approve.mockRejectedValueOnce(
      new ApiError({
        error_code: "timeout",
        error_message: "Request timed out",
      }),
    );
    setStore({
      pendingApprovals: [
        {
          action_id: "act-last",
          event_id: "evt-test",
          action_name: "isolate_host",
          tool_name: "isolate_host",
          action_level: "l3",
          execution_phase: "immediate",
          status: "waiting_approval",
          plan_revision: 1,
          updated_at: new Date().toISOString(),
        },
      ],
    });

    renderPage();
    await user.click(screen.getByText("批准", { exact: true }));
    const dialog = await screen.findByRole("dialog", { name: "批准动作" });
    await user.click(within(dialog).getByRole("button", { name: /批\s*准/ }));

    expect(
      await screen.findByText("审批结果尚未确认，请核对刷新后的状态，避免重复提交。"),
    ).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(mockStore.loadPendingApprovals).toHaveBeenCalledTimes(2);
    expect(mockStore.loadPendingApprovals).toHaveBeenLastCalledWith({ silent: true, force: true });
  });
});
