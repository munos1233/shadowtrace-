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

function removeDecision(queue: Queue, id: string): Queue {
  const found = queue.items.some((action) => action.action_id === id);
  return {
    ...queue,
    items: queue.items.filter((action) => action.action_id !== id),
    total: found ? Math.max(0, queue.total - 1) : queue.total,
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

  function decided(id: string, eventId?: string) {
    const { eventScope, approvalDeadlines, eventQueue, globalQueue } = get();
    const affectsScope = !eventId || eventId === eventScope;
    const deadlines = { ...approvalDeadlines };
    delete deadlines[id];
    set({
      approvalDeadlines: deadlines,
      globalQueue: removeDecision(globalQueue, id),
      eventQueue: affectsScope ? removeDecision(eventQueue, id) : eventQueue,
    });
    if (!eventScope || affectsScope) scheduleRefresh();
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

    async approve(actionId, body) {
      const { data } = await approveAction(actionId, body);
      decided(actionId);
      return data;
    },

    async reject(actionId, body) {
      const { data } = await rejectAction(actionId, body);
      decided(actionId);
      return data;
    },

    initGlobalListener() {
      socketClient.connect();
      // The read-only lab keeps live events but loads approvals only on demand.
      if (import.meta.env.DEV && import.meta.env.VITE_PROBE_SCOPED === "true" &&
          import.meta.env.VITE_PROBE_READ_ONLY === "true") return;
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
    "审批员 (dev)"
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
    "source_record_id",
    "object_type",
    "object_id",
    "field",
    "value",
  ]) {
    const val = ref[key];
    if (val !== undefined && val !== null && val !== "") {
      parts.push(`${key}=${String(val)}`);
    }
  }
  if (parts.length > 0) return parts.join("; ");
  const raw = JSON.stringify(ref);
  return raw.length > 160 ? `${raw.slice(0, 160)}…` : raw;
}
