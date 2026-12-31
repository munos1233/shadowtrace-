/** Approval center: one server-side page per refresh, isolated deep-link state. */

import { create } from "zustand";
import { notification } from "antd";
import type { Action, ActionOperationResponse } from "../types/action";
import {
  APPROVAL_PAGE_SIZE,
  listPendingApprovals,
  type PendingApproval,
} from "../services/approvalApi";
import { approveAction, rejectAction } from "../services/eventApi";
import { socketClient } from "../services/socketClient";
import type { SocketEvent } from "../types/socket";
import { ApprovalReceiptError, hasApprovalId, matchesDecision, type ApprovalMode } from "../utils/approvalDecision";

export interface ApprovalDecisionBody {
  approval_id?: string;
  comment?: string;
  decision_id: string;
}

type QueueRefreshResult = "ok" | "failed";
type LoadOptions = { page?: number; silent?: boolean; force?: boolean };

interface Queue {
  items: PendingApproval[];
  total: number;
  page: number;
  /** Keep the failed page as the retry target without relabeling old rows. */
  requestedPage: number;
  loading: boolean;
  error: string | null;
  request: Promise<QueueRefreshResult> | null;
  invalidated: boolean;
}

function emptyQueue(): Queue {
  return {
    items: [], total: 0, page: 1, requestedPage: 1,
    loading: false, error: null, request: null, invalidated: false,
  };
}

interface ApprovalState {
  globalQueue: Queue;
  eventQueue: Queue;
  eventScope: string | null;
  unreadCount: number;
  approvalDeadlines: Record<string, string>;
  _pollTimer: ReturnType<typeof setInterval> | null;
  _refreshTimer: ReturnType<typeof setTimeout> | null;
  _globalSocketUnsub: (() => void) | null;

  setEventScope: (eventId: string | null) => void;
  loadPendingApprovals: (options?: LoadOptions) => Promise<QueueRefreshResult>;
  approve: (actionId: string, body: ApprovalDecisionBody) => Promise<ActionOperationResponse>;
  reject: (actionId: string, body: ApprovalDecisionBody) => Promise<ActionOperationResponse>;
  initGlobalListener: () => void;
  startPolling: () => void;
  stopPolling: () => void;
  clearUnread: () => void;
  _applySocketEvent: (event: SocketEvent) => void;
}

function invalidateDecision(queue: Queue, id: string, active: boolean, approvalId?: string): Queue {
  // Socket 通知没有轮次，只让当前页失效并重读。隐藏页不再轮询，需清除旧缓存。
  const items = queue.items.filter((row) =>
    row.action_id !== id || (approvalId ? row.approval_id !== approvalId : active));
  return {
    ...queue,
    items,
    total: Math.max(0, queue.total - (queue.items.length - items.length)),
    loading: false,
    invalidated: true,
  };
}

export const useApprovalStore = create<ApprovalState>((set, get) => {
  // Collapse a burst (including the socket echo of a local decision) into one
  // re-read. A slow poll must settle before starting another background read.
  function scheduleRefresh() {
    if (get()._refreshTimer !== null) return;
    const timer = setTimeout(async () => {
      const state = get();
      const queue = state.eventScope ? state.eventQueue : state.globalQueue;
      if (queue.request) await queue.request;
      if (get()._refreshTimer !== timer) return;
      set({ _refreshTimer: null });
      void get().loadPendingApprovals({ silent: true });
    }, 250);
    set({ _refreshTimer: timer });
  }

  function decided(id: string, eventId?: string, approvalId?: string) {
    const { eventScope, approvalDeadlines, eventQueue, globalQueue } = get();
    const affectsScope = !eventId || eventId === eventScope;
    const deadlines = { ...approvalDeadlines };
    const globalNext = invalidateDecision(globalQueue, id, !eventScope, approvalId);
    const eventNext = affectsScope ? invalidateDecision(eventQueue, id, !!eventScope, approvalId) : eventQueue;
    const stillPending = (row: PendingApproval) => row.action_id === id;
    if (![globalNext, eventNext].some((queue) => queue.items.some(stillPending))) delete deadlines[id];
    set({
      approvalDeadlines: deadlines,
      globalQueue: globalNext,
      eventQueue: eventNext,
    });
    if (!eventScope || affectsScope) scheduleRefresh();
  }

  async function decide(mode: ApprovalMode, actionId: string, body: ApprovalDecisionBody) {
    const { approval_id, decision_id } = body;
    if (!hasApprovalId(approval_id) || !hasApprovalId(decision_id)) {
      throw new Error("审批轮次或决定标识无效，请刷新。");
    }
    const send = mode === "approve" ? approveAction : rejectAction;
    const response = await send(actionId, body);
    if (response?.status !== 200 || !matchesDecision(actionId, mode, response.data)
      || response.data.decision_id !== decision_id) {
      throw new ApprovalReceiptError();
    }
    decided(actionId, undefined, approval_id);
    return response.data;
  }

  return {
    globalQueue: emptyQueue(),
    eventQueue: emptyQueue(),
    eventScope: null,
    unreadCount: 0,
    approvalDeadlines: {},
    _pollTimer: null,
    _refreshTimer: null,
    _globalSocketUnsub: null,

    setEventScope(eventId) {
      if (eventId === get().eventScope) return;
      set({ eventScope: eventId, eventQueue: emptyQueue() });
    },

    loadPendingApprovals({ page, silent = false, force = false } = {}) {
      const eventId = get().eventScope;
      const key = eventId ? "eventQueue" : "globalQueue";
      const queue = get()[key];
      const target = page ?? queue.requestedPage;
      if (!force && !queue.invalidated && queue.request && target === queue.requestedPage) {
        return queue.request;
      }
      // A newly issued read already covers all notifications received so far.
      const timer = get()._refreshTimer;
      if (timer !== null) clearTimeout(timer);

      // Identity distinguishes even A → B → A scope switches. A decision also
      // invalidates a snapshot while the original request is still in flight.
      const current = () => get()[key].request === request && !get()[key].invalidated;
      async function readPage(): Promise<QueueRefreshResult> {
        try {
          if (!current()) return "failed";
          let data = await listPendingApprovals(target, eventId);
          if (!current()) return "failed";
          const last = Math.max(1, Math.ceil(data.total / APPROVAL_PAGE_SIZE));
          // A decision can remove the final row of the last page. Correct once,
          // never walk backwards through the queue.
          if (target > last && data.total > 0) {
            data = await listPendingApprovals(last, eventId);
            if (!current()) return "failed";
          }
          const actualPage = data.total ? data.page : 1;
          const next: Queue = {
            ...emptyQueue(), items: data.items, total: data.total,
            page: actualPage, requestedPage: actualPage,
          };
          set({ [key]: next });
          return "ok";
        } catch (err) {
          if (!current()) return "failed";
          const error = `审批队列加载失败：${String(err)}`;
          set({ [key]: { ...get()[key], request: null, loading: false, error } });
          return "failed";
        } finally {
          if (get()[key].request === request) {
            set({ [key]: { ...get()[key], request: null, loading: false } });
          }
        }
      }
      // Register before dispatch: StrictMode may clear/reopen the deep link in
      // this same turn. Only the surviving request should reach the network.
      const request = Promise.resolve().then(readPage);
      const next: Queue = {
        ...queue, requestedPage: target, request, invalidated: false,
        loading: !silent || queue.loading, error: silent ? queue.error : null,
      };
      set({ [key]: next, _refreshTimer: null });
      return request;
    },

    approve: (actionId, body) => decide("approve", actionId, body),
    reject: (actionId, body) => decide("reject", actionId, body),

    initGlobalListener() {
      socketClient.connect();
      if (!get()._globalSocketUnsub) {
        set({ _globalSocketUnsub: socketClient.onEvent((event) => get()._applySocketEvent(event)) });
      }
      if (get()._pollTimer === null) {
        void get().loadPendingApprovals();
        get().startPolling();
      }
    },

    startPolling() {
      if (get()._pollTimer !== null) return;
      const timer = setInterval(() => {
        if (get()._refreshTimer === null) void get().loadPendingApprovals({ silent: true });
      }, 10_000);
      set({ _pollTimer: timer });
    },

    stopPolling() {
      const { _pollTimer, _refreshTimer, _globalSocketUnsub } = get();
      if (_pollTimer !== null) clearInterval(_pollTimer);
      if (_refreshTimer !== null) clearTimeout(_refreshTimer);
      _globalSocketUnsub?.();
      set({ _pollTimer: null, _refreshTimer: null, _globalSocketUnsub: null });
    },

    _applySocketEvent(event) {
      if (event.type !== "approval_required" && event.type !== "approval_updated") return;
      const id = event.payload?.action_id;
      if (!id) return;
      if (event.type === "approval_updated") {
        decided(id, event.event_id);
        return;
      }
      const { deadline, summary } = event.payload;
      set((s) => ({
        unreadCount: s.unreadCount + 1,
        approvalDeadlines: deadline ? { ...s.approvalDeadlines, [id]: deadline } : s.approvalDeadlines,
      }));
      notification.info({
        message: "新的审批请求",
        description: summary ? `${id}: ${summary}` : `动作 ${id} 需要审批`,
        placement: "topRight",
      });
      if (!get().eventScope || get().eventScope === event.event_id) scheduleRefresh();
    },

    clearUnread() {
      set({ unreadCount: 0 });
    },
  };
});

/** Dev/mock approver label shown in the approval modal (read-only). */
export function currentApproverDisplay(): string {
  // Mock stage: prefer explicit env; future: read from auth context / token subject.
  return (
    import.meta.env.VITE_AUTH_SUBJECT ??
    import.meta.env.VITE_APPROVER_DISPLAY ??
    "当前登录用户（服务端核验）"
  );
}

export function newDecisionId(): string {
  return crypto.randomUUID();
}

/** Fallback timeout when socket deadline is unavailable (30 minutes). */
export const APPROVAL_TIMEOUT_FALLBACK_MS = 30 * 60 * 1000;

export function isActionTimedOut(
  action: Action,
  deadline: string | undefined,
): boolean {
  if (deadline) {
    return Date.now() > new Date(deadline).getTime();
  }
  if (!action.updated_at) return false;
  return Date.now() - new Date(action.updated_at).getTime() > APPROVAL_TIMEOUT_FALLBACK_MS;
}

export function formatDispositionPreview(
  ref: Record<string, unknown> | null | undefined,
): string {
  if (!ref || Object.keys(ref).length === 0) return "—";
  const parts: string[] = [];
  for (const key of [
    "source_product",
    "connector_id",
    "source_kind",
    "source_object_type",
    "source_object_id",
    "source_record_id",
    "object_type",
    "object_id",
    "field",
  ]) {
    const val = ref[key];
    if ((typeof val === "string" && val !== "") || typeof val === "number") {
      parts.push(`${key}=${String(val)}`);
    }
  }
  if (parts.length > 0) return parts.join("; ");
  return "未提供可展示的来源标识";
}
