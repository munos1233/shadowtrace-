import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { notification } from "antd";
import apiClient from "../../src/services/apiClient";
import { APPROVAL_PAGE_SIZE, type PendingApproval } from "../../src/services/approvalApi";
import { approveAction, listActions, listEvents, rejectAction } from "../../src/services/eventApi";
import { socketClient } from "../../src/services/socketClient";
import { useApprovalStore } from "../../src/stores/approvalStore";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn() } }));
vi.mock("../../src/services/eventApi", () => ({
  listEvents: vi.fn(), listActions: vi.fn(), approveAction: vi.fn(), rejectAction: vi.fn(),
}));
vi.mock("../../src/services/socketClient", () => ({
  socketClient: { connect: vi.fn(), onEvent: vi.fn(() => vi.fn()) },
}));

const state = useApprovalStore.getState;
const get = vi.mocked(apiClient.get);

function action(id: string, eventId = "e"): PendingApproval {
  return {
    action_id: id, event_id: eventId, action_name: "review", tool_name: "review",
    action_level: "l3", action_category: "response", execution_phase: "immediate",
    status: "waiting_approval", parameters: {}, updated_at: null, approval_id: `${id}-1`,
    plan_revision: 1, revision_decided: 1, revision_total: 2, deadline: null,
  };
}

function response(items: PendingApproval[], page = 1, total = items.length) {
  return { data: { items, total, page, page_size: APPROVAL_PAGE_SIZE } };
}

function slowRead() {
  let resolve!: (data: ReturnType<typeof response>) => void;
  get.mockReturnValueOnce(new Promise((done) => { resolve = done; }));
  return resolve;
}

describe("server-paged approval queue", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    get.mockReset().mockResolvedValue(response([]));
    vi.spyOn(notification, "info").mockImplementation(() => undefined);
    useApprovalStore.setState(useApprovalStore.getInitialState(), true);
  });

  afterEach(() => {
    state().stopPolling();
    vi.useRealTimers();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    expect(listEvents).not.toHaveBeenCalled();
    expect(listActions).not.toHaveBeenCalled();
  });

  it("joins simultaneous layout/page loads and never enumerates queue pages or events", async () => {
    const rows = Array.from({ length: 20 }, (_, i) => action(String(i), `e-${i}`));
    get.mockResolvedValueOnce(response(rows, 1, 20_000));
    state().initGlobalListener();
    state().initGlobalListener();
    expect(await state().loadPendingApprovals()).toBe("ok");
    expect(socketClient.onEvent).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledWith("/approvals/pending", {
      params: { page: 1, page_size: 20 }, skipGlobalErrorToast: true,
    });
    expect(state().globalQueue).toMatchObject({ items: rows, total: 20_000 });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(get).toHaveBeenCalledTimes(2);
    expect(state().globalQueue.total).toBe(0);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(get).toHaveBeenCalledTimes(3);
  });

  it("coalesces the StrictMode setup/cleanup/setup cycle for a deep link", async () => {
    state().setEventScope("deep");
    const first = state().loadPendingApprovals();
    state().initGlobalListener();
    state().setEventScope(null);
    state().stopPolling();
    state().setEventScope("deep");
    const second = state().loadPendingApprovals();
    state().initGlobalListener();
    await Promise.all([first, second]);
    expect(get).toHaveBeenCalledTimes(1);
    expect(get.mock.calls[0][1]?.params.event_id).toBe("deep");
  });

  it("starts the approval listener without requiring a probe scope", async () => {
    state().initGlobalListener();
    await Promise.resolve();
    expect(socketClient.connect).toHaveBeenCalled();
  });

  it("polls only the scoped current page, without overlapping slow reads or taking the spinner", async () => {
    get.mockResolvedValueOnce(response([action("global")]));
    await state().loadPendingApprovals();
    state().setEventScope("deep");
    get.mockResolvedValueOnce(response([action("a", "deep")], 2, 21));
    await state().loadPendingApprovals({ page: 2 });
    const resolve = slowRead();
    state().startPolling();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(get).toHaveBeenCalledTimes(3);
    expect(get).toHaveBeenLastCalledWith("/approvals/pending", {
      params: { event_id: "deep", page: 2, page_size: 20 }, skipGlobalErrorToast: true,
    });
    expect(state().eventQueue.loading).toBe(false);
    resolve(response([]));
    await state().eventQueue.request;
    expect(state().eventQueue.items).toEqual([]);
    expect(state().globalQueue.items).toEqual([action("global")]);
  });

  it.each([null, "e"])("keeps the last good page on failure and retries the failed page (%s)", async (id) => {
    state().setEventScope(id);
    const key = id ? "eventQueue" : "globalQueue";
    get.mockResolvedValueOnce(response([action("a")], 1, 21))
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce(response([action("b")], 2, 21));
    await state().loadPendingApprovals();
    expect(await state().loadPendingApprovals({ page: 2 })).toBe("failed");
    expect(state()[key]).toMatchObject({ items: [action("a")], page: 1, loading: false });
    expect(state()[key].error).toContain("offline");
    expect(state()[id ? "globalQueue" : "eventQueue"].error).toBeNull();
    expect(await state().loadPendingApprovals()).toBe("ok");
    expect(get.mock.calls[2][1]?.params.page).toBe(2);
    expect(state()[key]).toMatchObject({ items: [action("b")], page: 2, error: null });
  });

  it("corrects a vanished last page with at most one extra read", async () => {
    get.mockResolvedValueOnce(response([], 10, 3)).mockResolvedValueOnce(response([action("a")]));
    await state().loadPendingApprovals({ page: 10 });
    expect(get.mock.calls.map(([, config]) => config?.params.page)).toEqual([10, 1]);
    expect(state().globalQueue.page).toBe(1);
  });

  it("isolates a scoped spinner and discards late replies after changing or clearing scope", async () => {
    const resolveGlobal = slowRead();
    const global = state().loadPendingApprovals();
    state().setEventScope("a");
    const resolve = slowRead();
    const first = state().loadPendingApprovals();
    resolveGlobal(response([]));
    await global;
    expect(state().eventQueue.loading).toBe(true);
    state().setEventScope("b");
    get.mockResolvedValueOnce(response([action("new", "b")]));
    await state().loadPendingApprovals();
    resolve(response([action("old", "a")]));
    await first;
    expect(state().eventQueue.items).toEqual([action("new", "b")]);
    const late = slowRead();
    const pending = state().loadPendingApprovals();
    await Promise.resolve();
    state().setEventScope(null);
    late(response([action("later", "b")]));
    await pending;
    expect(state().eventScope).toBeNull();
    expect(state().eventQueue.items).toEqual([]);
  });

  it("409 refresh supersedes an earlier poll even when page and scope match", async () => {
    const resolve = slowRead();
    const poll = state().loadPendingApprovals({ silent: true });
    await Promise.resolve();
    get.mockResolvedValueOnce(response([action("new")]));
    await state().loadPendingApprovals({ silent: true, force: true });
    resolve(response([action("old")]));
    await poll;
    expect(state().globalQueue.items).toEqual([action("new")]);
  });

  it("coalesces a socket burst and retains notification/deadline semantics", async () => {
    state().initGlobalListener();
    await state().globalQueue.request;
    const handler = vi.mocked(socketClient.onEvent).mock.calls[0][0];
    const deadline = "2099-01-01T00:00:00Z";
    for (let i = 0; i < 50; i++) {
      handler({ type: "approval_required", event_id: "e", payload: { action_id: `a${i}`, deadline } });
    }
    expect(notification.info).toHaveBeenCalled();
    expect(state().unreadCount).toBe(50);
    expect(state().approvalDeadlines.a1).toBe(deadline);
    await vi.advanceTimersByTimeAsync(500);
    expect(get).toHaveBeenCalledTimes(2);
    state().clearUnread();
    expect(state().unreadCount).toBe(0);
    handler({ type: "approval_updated", event_id: "e", payload: { action_id: "a1" } });
    expect(state().approvalDeadlines.a1).toBeUndefined();
    state().stopPolling();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(get).toHaveBeenCalledTimes(2);
  });

  const decision = { approval_id: "a-1", decision_id: "dec" };
  const receipt = { action_id: "a", decision_id: "dec", status: "approved", message: "approved" };

  it.each([
    undefined,
    { ...receipt, action_id: "b" },
    { ...receipt, decision_id: null },
    { ...receipt, decision_id: "old" },
    { ...receipt, status: "rejected" },
    { ...receipt, status: "executed" },
    { ...receipt, resume_status: "unexpected" },
    { ...receipt, degraded: "false" },
  ])("keeps pending rows for an unmatched receipt %#", async (data) => {
    get.mockResolvedValueOnce(response([action("a")]));
    await state().loadPendingApprovals();
    vi.mocked(approveAction).mockResolvedValueOnce({ status: 200, data } as never);
    await expect(state().approve("a", decision)).rejects.toThrow(/未确认/);
    expect(state().globalQueue).toMatchObject({ total: 1, items: [action("a")] });
  });

  it("does not consume an approval as a rejection or post a missing round", async () => {
    vi.mocked(rejectAction).mockResolvedValueOnce({ status: 200, data: receipt } as never);
    await expect(state().reject("a", { ...decision, approval_id: " ", comment: "no" })).rejects.toThrow();
    expect(rejectAction).not.toHaveBeenCalled();
    await expect(state().reject("a", { ...decision, comment: "no" })).rejects.toThrow(/未确认/);
  });

  it("keeps a newer round when a manual draft receipt arrives late", async () => {
    let resolve!: (value: never) => void;
    vi.mocked(approveAction).mockReturnValueOnce(new Promise((done) => { resolve = done; }));
    const pending = state().approve("a", decision);
    const next = { ...action("a"), approval_id: "a-2" };
    get.mockResolvedValueOnce(response([next]));
    await state().loadPendingApprovals();
    const data = { ...receipt, resume_status: null, degraded: null };
    resolve({ status: 200, data } as never);
    expect(await pending).toEqual(data);
    expect(state().globalQueue).toMatchObject({ total: 1, items: [next] });
  });

  it.each([null, "e"])("requires a fresh page for an unversioned socket echo in scope %s", async (scope) => {
    state().setEventScope(scope);
    const queue = scope ? "eventQueue" : "globalQueue";
    const next = { ...action("a"), approval_id: "a-2" };
    get.mockResolvedValueOnce(response([next])).mockResolvedValueOnce(response([next]));
    await state().loadPendingApprovals();
    state()._applySocketEvent({ type: "approval_updated", event_id: "e", payload: { action_id: "a" } });
    expect(state()[queue]).toMatchObject({ total: 1, items: [next], invalidated: true });
    await vi.advanceTimersByTimeAsync(500);
    expect(get).toHaveBeenCalledTimes(2);
    expect(state()[queue]).toMatchObject({ total: 1, items: [next], invalidated: false });
  });

  it.each(["approve", "reject", "socket"] as const)(
    "%s prevents late global and scoped polls from restoring a decision",
    async (mode) => {
      get.mockResolvedValue(response([action("a")]));
      await state().loadPendingApprovals();
      const resolveGlobal = slowRead();
      const global = state().loadPendingApprovals();
      state().setEventScope("e");
      await state().loadPendingApprovals();
      const resolveScoped = slowRead();
      const scoped = state().loadPendingApprovals();
      await Promise.resolve();
      if (mode === "socket") {
        state()._applySocketEvent({ type: "approval_updated", event_id: "e", payload: { action_id: "a" } });
      } else {
        const api = mode === "approve" ? approveAction : rejectAction;
        const status = mode === "approve" ? "approved" : "rejected";
        const data = { action_id: "a", decision_id: "dec", status, message: status, resume_status: "skipped", degraded: true };
        vi.mocked(api).mockResolvedValueOnce({ status: 200, data } as never);
        const body = { approval_id: "a-1", decision_id: "dec", comment: "reviewed" };
        expect(await state()[mode]("a", body)).toEqual(data);
        expect(api).toHaveBeenCalledWith("a", body);
      }
      expect(state().eventQueue.loading).toBe(false);
      await vi.advanceTimersByTimeAsync(500);
      expect(get).toHaveBeenCalledTimes(4);
      get.mockResolvedValue(response([]));
      resolveGlobal(response([action("a")]));
      resolveScoped(response([action("a")]));
      await Promise.all([global, scoped]);
      await state().eventQueue.request;
      expect(state().globalQueue.items).toEqual([]);
      expect(state().eventQueue.items).toEqual([]);
      expect(get).toHaveBeenCalledTimes(5);
      expect(get.mock.calls[4][1]?.params.event_id).toBe("e");
    },
  );
});
