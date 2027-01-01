import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { listEvents } from "../services/eventApi";
import {
  listAlertGroups, type AlertGroupPage, type BoardParams, type GroupCategory,
} from "../services/alertGroupApi";
import { socketClient } from "../services/socketClient";
import type { EventListParams, EventListResponse } from "../types/event";
import type { SocketEvent } from "../types/socket";
import { markBoardRefreshed } from "../components/RealtimeStatus";

export type BoardView = GroupCategory | "all" | "events";
export type SortField = "created_at" | "severity" | "risk_score";
export type BoardFilter = Pick<EventListParams, "status" | "severity" | "event_type" | "sort_order"> & {
  page: number;
  page_size: number;
  sort_by?: SortField;
};
type Page = {
  scope: string;
  filters: BoardFilter;
} & (
  { view: "events"; data: EventListResponse } |
  { view: GroupCategory; data: AlertGroupPage; query: BoardParams }
);

const AFFECTS_PAGE = new Set<SocketEvent["type"]>([
  "event_created", "state_change", "writeback_updated", "risk_updated", "final_verdict_updated",
  "event_type_rewritten", "classification_updated", "action_executed", "action_verified",
  "disposition_submitted",
]);

function scopeFrom(headers: Record<string, unknown> | undefined) {
  const stamp = headers?.["x-soc-scope"];
  if (typeof stamp !== "string" || !/^v1\.[a-f0-9]{64}$/.test(stamp)) {
    throw new Error("无法验证事件授权范围");
  }
  return stamp;
}

async function readPage(
  view: Exclude<BoardView, "all">, filters: BoardFilter, days: number, signal: AbortSignal,
): Promise<Page> {
  if (view === "events") {
    const { data, headers } = await listEvents(filters, signal);
    return { view, filters, data, scope: scopeFrom(headers) };
  }
  const { page, page_size, status, severity, event_type } = filters;
  const query = {
    page, page_size, status, severity, event_type,
    start_time: days ? new Date(Date.now() - days * 86_400_000).toISOString() : undefined,
  };
  const { data, headers } = await listAlertGroups(view, query, signal);
  if (data.category !== view) throw new Error("事件分组与请求不一致");
  return { view, filters, data, query, scope: scopeFrom(headers) };
}

/** 推送只表示列表可能变化。授权、筛选、排序、页数及事件级写回均由同一次列表请求确定。 */
export function useEventBoard(view: BoardView, filters: BoardFilter, days: number) {
  const [, setSearchParams] = useSearchParams();
  const [snapshot, setSnapshot] = useState<Page>();
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const controls = useRef<{ load: (replace: boolean) => void; clear: () => void }>();
  const refresh = useCallback(() => controls.current?.load(true), []);
  const reconcile = useCallback(() => controls.current?.load(false), []);
  const invalidate = useCallback(() => controls.current?.clear(), []);
  const activeView = view === "all" ? null : view;
  const scope = activeView ? snapshot?.scope : undefined;
  const disconnected = useRef(false);

  useLayoutEffect(() => {
    if (!activeView) {
      setSnapshot(undefined);
      setFailed(false);
      setLoading(false);
      return;
    }
    let active = true;
    let pending = false;
    let request: AbortController | undefined;
    let timer: number | undefined;

    function clear(unavailable = true) {
      window.clearTimeout(timer);
      timer = undefined;
      pending = false;
      request?.abort();
      request = undefined;
      setSnapshot(undefined);
      setFailed(unavailable);
      setLoading(false);
    }

    async function load(replace = false) {
      if (!active || document.hidden || !activeView) return;
      if (request && !replace) {
        pending = true;
        return;
      }
      // 查询变更和手动刷新可取消旧请求。连续通知只留一次追赶，不打断慢请求。
      request?.abort();
      pending = false;
      window.clearTimeout(timer);
      timer = undefined;
      request = new AbortController();
      const { signal } = request;
      // 仅首屏、切页或手动刷新阻塞操作，持续推送不能反复遮住当前结果。
      if (replace) setLoading(true);
      try {
        const next = await readPage(activeView, filters, days, signal);
        if (signal.aborted) return;
        if (next.data.page !== filters.page || next.data.page_size !== filters.page_size ||
            !Number.isSafeInteger(next.data.total) || next.data.total < 0 ||
            next.data.items.length > filters.page_size) {
          throw new Error("列表与请求页不一致");
        }
        const last = Math.max(1, Math.ceil(next.data.total / filters.page_size));
        if (filters.page > last) {
          setSnapshot(undefined);
          setSearchParams(previous => {
            const params = new URLSearchParams(previous);
            params.set("page", String(last));
            return params;
          }, { replace: true });
          return;
        }
        setSnapshot(next);
        setFailed(false);
        markBoardRefreshed();
      } catch {
        if (!signal.aborted) clear();
      } finally {
        if (!signal.aborted) {
          request = undefined;
          setLoading(false);
          if (pending) schedule();
        }
      }
    }

    function schedule() {
      if (active && !document.hidden && timer === undefined) {
        timer = window.setTimeout(() => {
          timer = undefined;
          void load();
        }, activeView === "events" ? 400 : 2_000);
      }
    }

    controls.current = { load, clear };
    const unsubscribe = socketClient.onEvent(event => {
      if (AFFECTS_PAGE.has(event.type)) schedule();
    });
    // 未收到有效订阅时即使传输层已连接也要轮询。正常订阅定期重新核实授权并覆盖漏推。
    let ticks = 0;
    const poll = window.setInterval(() => {
      ticks++;
      if (!request && (ticks % 3 === 0 || !socketClient.isConnected ||
          (socketClient.state && socketClient.state.mode !== "realtime"))) {
        void load();
      }
    }, 10_000);
    const visibility = () => {
      if (document.hidden) clear(false);
      else void load(true);
    };
    document.addEventListener("visibilitychange", visibility);
    void load(true);
    return () => {
      active = false;
      controls.current = undefined;
      request?.abort();
      unsubscribe();
      window.clearTimeout(timer);
      window.clearInterval(poll);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [activeView, filters, days, setSearchParams]);

  // 进入页面时可能复用旧账号的详情订阅。重新确认身份后再订阅全局房间。
  useLayoutEffect(() => {
    if (!activeView || disconnected.current) return;
    disconnected.current = true;
    socketClient.disconnect?.();
  }, [activeView]);
  useLayoutEffect(() => {
    if (!scope || !activeView) return;
    socketClient.ensureGlobalRoom();
    return () => { socketClient.disconnect?.(); };
  }, [scope, activeView]);

  // 查询参数切换时立即隐藏旧页。授权变更由上层按 scope 整体清除草案与任务状态。
  const page = activeView && snapshot?.filters === filters && snapshot.view === activeView
    ? snapshot
    : undefined;
  return { page, scope, loading, failed, refresh, reconcile, invalidate };
}
