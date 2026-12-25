/** EventListPage — event board with filters, pagination, realtime & trigger (ISSUE-068).

  Features:
  1. List loading with status / severity / event_type filters + pagination.
     Filter & page params are synced to URL query (refresh-preserving).
  2. Socket subscription (global): event_created inserts a new row at top,
     state_change updates the row's local status in place,
     writeback_updated does not rewrite event-level overall writeback status.
  3. "触发研判" button calls triggerInvestigation; on 409 shows a hint toast.
  4. Falls back to polling when socket is unavailable (ISSUE-067 mechanism).
*/

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Alert,
  Card,
  Checkbox,
  Col,
  Form,
  List,
  Modal,
  Pagination,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  Button as AntButton,
  App,
} from "antd";
import { ReloadOutlined, FilterOutlined } from "@ant-design/icons";
import { markBoardRefreshed } from "../components/RealtimeStatus";
import type {
  EventListItem,
  EventListParams,
  EventStatus,
  EventType,
  Severity,
} from "../types/event";
import {
  listEvents,
  triggerInvestigation,
  getInvestigationCapability,
  type InvestigationCapability,
} from "../services/eventApi";
import { useCeleryInvestigationTasks } from "../hooks/useCeleryInvestigationTasks";
import type { RegisterCeleryTrackInput } from "../hooks/useCeleryInvestigationTasks";
import {
  isTerminalTaskState,
  labelTaskState,
} from "../utils/investigationTaskTracking";
import { socketClient } from "../services/socketClient";
import { ApiError } from "../services/apiClient";
import EventTable from "../components/event/EventTable";
import AlertGroupList from "../components/event/AlertGroupList";
import ProbeTimelinePanel from "../components/storyline/ProbeTimelinePanel";
import {
  getRawSourcesTotal,
  listRawSources,
  type GroupCategory,
  type RawSourceRecord,
} from "../services/alertGroupApi";
import {
  SEVERITY_FILTER_OPTIONS,
  STATUS_FILTER_OPTIONS,
  EVENT_TYPE_OPTIONS,
} from "../components/event/constants";

const DEFAULT_PAGE_SIZE = 20;
type BoardView = GroupCategory | "all" | "events";

/** Parse a numeric query param. */
function parseNum(v: string | null, fallback: number): number {
  const n = Number(v);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

/** Read filter+page params from URL search params. */
interface ResolvedParams {
  page: number;
  page_size: number;
  status?: EventStatus;
  severity?: Severity;
  event_type?: EventType;
}

function paramsFromURL(sp: URLSearchParams): ResolvedParams {
  const status = sp.get("status");
  const severity = sp.get("severity");
  const event_type = sp.get("event_type");
  return {
    page: Math.min(parseNum(sp.get("page"), 1), 10_000_000),
    page_size: Math.min(parseNum(sp.get("page_size"), DEFAULT_PAGE_SIZE), 100),
    status: status ? (status as EventStatus) : undefined,
    severity: severity ? (severity as Severity) : undefined,
    event_type: event_type ? (event_type as EventType) : undefined,
  };
}

export default function EventListPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { message } = App.useApp();

  const filters = useMemo(() => paramsFromURL(searchParams), [searchParams]);
  const scoped = import.meta.env.VITE_PROBE_SCOPED === "true";
  const requested = searchParams.get("view");
  const view: BoardView = requested === "all" || requested === "alerts" || requested === "telemetry" || requested === "events"
    ? requested
    : scoped ? "alerts" : "all";
  const daysParam = searchParams.get("days");
  const days = daysParam && ["0", "7", "30"].includes(daysParam) ? Number(daysParam) : 1;
  const [groupRefresh, setGroupRefresh] = useState(0);

  const [items, setItems] = useState<EventListItem[]>([]);
  const [openSourceId, setOpenSourceId] = useState<string | null>(null);
  const [rawItems, setRawItems] = useState<RawSourceRecord[]>([]);
  const [rawCursorStack, setRawCursorStack] = useState<(string | undefined)[]>([]);
  const [rawCursor, setRawCursor] = useState<string | undefined>(undefined);
  const [rawNextCursor, setRawNextCursor] = useState<string | null>(null);
  const [rawHasMore, setRawHasMore] = useState(false);
  const [rawSnapshotAt, setRawSnapshotAt] = useState<string | undefined>(undefined);
  const [rawTotal, setRawTotal] = useState<number | null>(null);
  const [rawTotalLoading, setRawTotalLoading] = useState(false);
  const [rawError, setRawError] = useState<string | null>(null);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [lastSuccessAt, setLastSuccessAt] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [triggeringIds, setTriggeringIds] = useState<Set<string>>(new Set());
  const [capability, setCapability] = useState<InvestigationCapability | null>(null);
  const [capabilityFailed, setCapabilityFailed] = useState(false);
  const [capabilityLoading, setCapabilityLoading] = useState(false);
  const [investigateModalOpen, setInvestigateModalOpen] = useState(false);
  const [pendingInvestigateEventId, setPendingInvestigateEventId] = useState<string | null>(
    null,
  );
  const [includeResponseExecution, setIncludeResponseExecution] = useState(false);
  // Default ON so investigate can leave REPORTING and reach CLOSED (API default).
  const [generateReport, setGenerateReport] = useState(true);

  const celeryPollingEnabled = true;
  const { tracksByEventId, registerTrack } = useCeleryInvestigationTasks(
    celeryPollingEnabled,
  );
  const notifiedTerminalTasksRef = useRef<Set<string>>(new Set());
  const notifiedPollInterruptedRef = useRef<Set<string>>(new Set());

  // Keep latest items in a ref so the socket handler (registered once) can
  // mutate without stale-closure issues.
  const itemsRef = useRef<EventListItem[]>(items);
  itemsRef.current = items;
  const filtersRef = useRef(filters);
  filtersRef.current = filters;
  const requestRef = useRef(0);
  const rawAbortRef = useRef<AbortController | null>(null);
  const rawTotalAbortRef = useRef<AbortController | null>(null);
  const rawCursorRef = useRef(rawCursor);
  rawCursorRef.current = rawCursor;
  const rawSnapshotRef = useRef(rawSnapshotAt);
  rawSnapshotRef.current = rawSnapshotAt;

  // ---- Data loading ----------------------------------------------------
  const loadEvents = useCallback(
    async (params: EventListParams) => {
      const request = ++requestRef.current;
      setLoading(true);
      setEventsError(null);
      try {
        const res = await listEvents(params);
        if (request !== requestRef.current) return;
        setItems(res.data.items);
        setTotal(res.data.total);
        setLastSuccessAt(new Date().toLocaleString("zh-CN", { hour12: false }));
        markBoardRefreshed();
      } catch (err) {
        if (request === requestRef.current) {
          setItems([]);
          setTotal(0);
          setEventsError(err instanceof Error && err.message ? err.message : "安全事件加载失败");
        }
      } finally {
        if (request === requestRef.current) setLoading(false);
      }
    },
    [],
  );

  const loadRaw = useCallback(
    async (
      params: ResolvedParams,
      options?: { cursor?: string; snapshotAt?: string; preserveTotal?: boolean },
    ) => {
      const request = ++requestRef.current;
      rawAbortRef.current?.abort();
      const controller = new AbortController();
      rawAbortRef.current = controller;
      if (!options?.preserveTotal) {
        rawTotalAbortRef.current?.abort();
        setRawTotal(null);
      }
      setLoading(true);
      setRawError(null);
      try {
        const res = await listRawSources(
          {
            page: options?.cursor ? 1 : params.page,
            page_size: params.page_size,
            status: params.status,
            severity: params.severity,
            event_type: params.event_type,
            ...(options?.cursor ? { cursor: options.cursor } : {}),
            ...(options?.snapshotAt ? { snapshot_at: options.snapshotAt } : {}),
            include_total: false,
          },
          controller.signal,
        );
        if (request !== requestRef.current || controller.signal.aborted) return;
        const data = res.data;
        setRawItems(data.items);
        setRawNextCursor(data.next_cursor ?? null);
        setRawHasMore(Boolean(data.has_more));
        const snap = data.snapshot_at ?? options?.snapshotAt;
        setRawSnapshotAt(snap ?? undefined);
        setLastSuccessAt(new Date().toLocaleString("zh-CN", { hour12: false }));
        markBoardRefreshed();
        if (typeof data.total === "number") {
          setRawTotal(data.total);
          setTotal(data.total);
          setRawTotalLoading(false);
        } else if (!options?.preserveTotal) {
          setTotal(0);
          setRawTotalLoading(true);
          rawTotalAbortRef.current?.abort();
          const totalController = new AbortController();
          rawTotalAbortRef.current = totalController;
          void getRawSourcesTotal(
            {
              status: params.status,
              severity: params.severity,
              event_type: params.event_type,
              ...(snap ? { snapshot_at: snap } : {}),
            },
            totalController.signal,
          )
            .then((totalRes) => {
              if (totalController.signal.aborted) return;
              if (typeof totalRes.data?.total === "number") {
                setRawTotal(totalRes.data.total);
                setTotal(totalRes.data.total);
              }
            })
            .catch(() => {
              if (!totalController.signal.aborted) {
                setRawTotal(null);
              }
            })
            .finally(() => {
              if (!totalController.signal.aborted) {
                setRawTotalLoading(false);
              }
            });
        }
      } catch (err) {
        if (request === requestRef.current && !controller.signal.aborted) {
          setRawItems([]);
          setRawNextCursor(null);
          setRawHasMore(false);
          setRawSnapshotAt(undefined);
          setRawTotal(null);
          setRawTotalLoading(false);
          setTotal(0);
          setRawError(err instanceof Error && err.message ? err.message : "原始来源查询失败");
        }
      } finally {
        if (request === requestRef.current && !controller.signal.aborted) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    setOpenSourceId(null);
    if (view === "all") {
      setRawCursorStack([]);
      setRawCursor(undefined);
      setRawSnapshotAt(undefined);
      void loadRaw(filters);
    } else if (view === "events") {
      void loadEvents(filters);
    } else {
      requestRef.current++;
      rawAbortRef.current?.abort();
      rawTotalAbortRef.current?.abort();
      setItems([]);
      setRawItems([]);
      setRawTotal(null);
      setRawNextCursor(null);
      setRawHasMore(false);
      setTotal(0);
    }
    return () => {
      rawAbortRef.current?.abort();
      rawTotalAbortRef.current?.abort();
    };
  }, [filters, loadEvents, loadRaw, scoped, view]);

  const refreshBoard = useCallback(() => {
    if (view === "all") {
      const cursor = rawCursorRef.current;
      const snapshotAt = rawSnapshotRef.current;
      if (cursor) {
        void loadRaw(filtersRef.current, {
          cursor,
          snapshotAt,
          preserveTotal: true,
        });
        return;
      }
      setRawCursorStack([]);
      setRawCursor(undefined);
      setRawSnapshotAt(undefined);
      void loadRaw(filtersRef.current);
    } else if (view === "events") void loadEvents(filtersRef.current);
    else setGroupRefresh((n) => n + 1);
  }, [loadRaw, view, loadEvents]);

  // ---- Socket subscription (global) ------------------------------------
  useEffect(() => {
    // Re-join global if a prior detail-page subscribe left it (ISSUE-085).
    socketClient.ensureGlobalRoom();
    let refreshTimer: number | undefined;
    const unsub = socketClient.onEvent((evt) => {
      // A socket envelope cannot establish device visibility or group membership.
      // Coalesce bursts into a single scoped server refresh.
      if (view !== "events") {
        if ((evt.type === "event_created" || evt.type === "state_change") && refreshTimer === undefined) {
          refreshTimer = window.setTimeout(() => {
            refreshTimer = undefined;
            refreshBoard();
          }, 2000);
        }
        return;
      }
      const current = itemsRef.current;
      if (evt.type === "event_created") {
        // Insert a new row at top — only if not already present.
        const newId = evt.payload.event_id;
        if (current.some((it) => it.event_id === newId)) return;
        const newItem: EventListItem = {
          event_id: newId,
          event_type: (evt.payload.event_type as EventType) ?? "A1_PROCESS",
          title: "（新建事件）",
          status: "new",
          severity: (evt.payload.severity as Severity) ?? "low",
          risk_score: 0,
          final_verdict: "none",
          writeback_required: false,
          writeback_readiness: "not_required",
          writeback_overall_status: null,
          pending_writeback_count: 0,
          created_at: evt.payload.created_at ?? new Date().toISOString(),
          updated_at: null,
          occurred_at: null,
        };
        setItems((prev) => [newItem, ...prev]);
        setTotal((t) => t + 1);
        message.info(`新事件已到达：${newId}`, 3);
      } else if (evt.type === "state_change") {
        const toStatus = evt.payload.to_status as EventStatus;
        const externalUnsynced =
          typeof evt.payload.external_unsynced === "boolean"
            ? evt.payload.external_unsynced
            : undefined;
        setItems((prev) =>
          prev.map((it) =>
            it.event_id === evt.event_id
              ? {
                  ...it,
                  status: toStatus,
                  updated_at: new Date().toISOString(),
                  ...(externalUnsynced !== undefined
                    ? { external_unsynced: externalUnsynced }
                    : {}),
                }
              : it,
          ),
        );
      }
    });

    // Scoped deployments may suppress global broadcasts even while connected.
    const poll = window.setInterval(() => {
      if (scoped || !socketClient.isConnected) refreshBoard();
    }, scoped ? 30_000 : 10_000);

    return () => {
      unsub();
      window.clearTimeout(refreshTimer);
      window.clearInterval(poll);
    };
  }, [view, scoped, refreshBoard, message]);

  // ---- Filter & pagination handlers -----------------------------------
  const updateParams = useCallback(
    (patch: Partial<EventListParams> & { view?: BoardView; days?: number }) => {
      const next = new URLSearchParams(searchParams);
      // Reset page on filter change unless page explicitly provided.
      if (!("page" in patch)) next.set("page", "1");
      for (const [k, v] of Object.entries(patch)) {
        if (v === undefined || v === null || v === "") {
          next.delete(k);
        } else {
          next.set(k, String(v));
        }
      }
      setSearchParams(next, { replace: false });
    },
    [searchParams, setSearchParams],
  );

  const handlePageChange = useCallback(
    (page: number, pageSize: number) => {
      updateParams({ page, page_size: pageSize });
    },
    [updateParams],
  );

  const handleResetFilters = useCallback(() => {
    const next = new URLSearchParams();
    next.set("view", view);
    next.set("page", "1");
    next.set("page_size", String(DEFAULT_PAGE_SIZE));
    setSearchParams(next, { replace: false });
  }, [setSearchParams, view]);

  // ---- Trigger investigation -----------------------------------------
  useEffect(() => {
    if (view !== "telemetry" || !searchParams.get("status")) return;
    const next = new URLSearchParams(searchParams);
    next.delete("status");
    setSearchParams(next, { replace: true });
  }, [view, searchParams, setSearchParams]);

  // Surface terminal celery task states once (do not infer event success from task).
  useEffect(() => {
    if (!celeryPollingEnabled) return;
    for (const track of tracksByEventId.values()) {
      if (!isTerminalTaskState(track.state)) continue;
      const key = `${track.task_id}:${track.state}`;
      if (notifiedTerminalTasksRef.current.has(key)) continue;
      notifiedTerminalTasksRef.current.add(key);
      if (track.state === "SUCCESS") {
        message.info(
          `调查任务 ${track.task_id} 已完成（${labelTaskState(track.state)}），请关注事件状态更新。`,
          4,
        );
      } else if (track.state === "FAILURE") {
        message.warning(
          `调查任务 ${track.task_id} 失败，请查看事件详情或后端日志。`,
          5,
        );
      } else if (track.state === "UNKNOWN") {
        message.warning(
          `调查任务 ${track.task_id} 状态未知，请通过事件 ${track.event_id} 状态确认进度。`,
          5,
        );
      }
    }
  }, [celeryPollingEnabled, tracksByEventId, message]);

  useEffect(() => {
    if (!celeryPollingEnabled) return;
    for (const track of tracksByEventId.values()) {
      if (!track.poll_interrupted) continue;
      if (notifiedPollInterruptedRef.current.has(track.task_id)) continue;
      notifiedPollInterruptedRef.current.add(track.task_id);
      message.warning(
        `调查任务 ${track.task_id} 轮询暂时失败，将继续重试；请同时查看事件 ${track.event_id} 状态。`,
        5,
      );
    }
  }, [celeryPollingEnabled, tracksByEventId, message]);

  const runInvestigation = useCallback(
    async (eventId: string, withResponse: boolean, withReport: boolean) => {
      setTriggeringIds((prev) => new Set(prev).add(eventId));
      try {
        const res = await triggerInvestigation(eventId, {
          includeResponseExecution: withResponse,
          generateReport: withReport,
          evidenceVersion: capability?.evidence_version,
          policyVersion: capability?.policy_version,
        });
        const data = res.data;
        const newStatus = (data?.status as EventStatus) ?? "triaging";
        setGroupRefresh((n) => n + 1);
        setItems((prev) =>
          prev.map((it) =>
            it.event_id === eventId ? { ...it, status: newStatus } : it,
          ),
        );
        if (data.task_id) {
          const trackInput: RegisterCeleryTrackInput = {
            event_id: data.event_id,
            task_id: data.task_id,
            intent_id: data.intent_id ?? null,
            state: "PENDING",
          };
          registerTrack(trackInput);
          const showCeleryAcceptedToast = true;
          if (showCeleryAcceptedToast) {
            message.success(
              withResponse
                ? `事件 ${eventId} 已受理完整调查（task: ${data.task_id}）`
                : `事件 ${eventId} 已受理仅分析调查（task: ${data.task_id}）`,
            );
          } else {
            message.success(
              withResponse
                ? `事件 ${eventId} 已触发完整调查（含处置方案）`
                : `事件 ${eventId} 已触发仅分析调查`,
            );
          }
        } else {
          message.success(
            withResponse
              ? `事件 ${eventId} 已触发完整调查（含处置方案）`
              : `事件 ${eventId} 已触发仅分析调查`,
          );
        }
      } catch (err: unknown) {
        if (
          err instanceof ApiError &&
          (err.error_code === "investigation_in_progress" ||
            err.error_code === "conflict")
        ) {
          message.warning(`事件 ${eventId} 已在研判流程中，请勿重复触发。`);
        } else if (err instanceof ApiError && err.error_code === "full_loop_unavailable") {
          message.error("当前部署为 analysis_only 模式，无法发起完整调查。");
        } else {
          // Fallback: any other failure (503 task_unavailable, validation,
          // 5xx, unexpected) must be visible — a silent failure looks like the
          // button did nothing (ISSUE-187).
          message.error(
            err instanceof ApiError
              ? err.message || err.error_code || "调查触发失败"
              : "调查触发失败",
          );
        }
      } finally {
        setTriggeringIds((prev) => {
          const next = new Set(prev);
          next.delete(eventId);
          return next;
        });
      }
    },
    [message, capability, registerTrack],
  );

  const handleTrigger = useCallback(
    (eventId: string) => {
      setPendingInvestigateEventId(eventId);
      setIncludeResponseExecution(false);
      setGenerateReport(true);
      setCapability(null);
      setCapabilityFailed(false);
      setCapabilityLoading(true);
      setInvestigateModalOpen(true);
      void getInvestigationCapability(eventId)
        .then((res) => {
          setCapability(res.data);
          setCapabilityFailed(false);
        })
        .catch(() => {
          setCapability(null);
          setCapabilityFailed(true);
        })
        .finally(() => setCapabilityLoading(false));
    },
    [],
  );

  const handleConfirmInvestigate = useCallback(async () => {
    const eventId = pendingInvestigateEventId;
    if (!eventId || !capability?.can_analyze) return;
    setInvestigateModalOpen(false);
    setPendingInvestigateEventId(null);
    await runInvestigation(eventId, includeResponseExecution, generateReport);
  }, [pendingInvestigateEventId, includeResponseExecution, generateReport, runInvestigation, capability]);

  const handleRowClick = useCallback(
    (eventId: string) => {
      navigate(`/events/${encodeURIComponent(eventId)}`);
    },
    [navigate],
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <Typography.Title level={3} style={{ margin: 0 }}>
          事件看板
        </Typography.Title>
        <Space>
          <AntButton
            icon={<ReloadOutlined />}
            onClick={refreshBoard}
            loading={view === "all" && loading}
          >
            刷新
          </AntButton>
        </Space>
      </div>

      <Card size="small" variant="outlined">
        <Radio.Group
          aria-label="事件视图"
          value={view}
          onChange={(e) => updateParams({ view: e.target.value })}
          buttonStyle="solid"
          style={{ display: "flex", flexWrap: "wrap", marginBottom: 12 }}
        >
          <Radio.Button value="alerts">安全告警</Radio.Button>
          <Radio.Button value="telemetry">普通遥测</Radio.Button>
          <Radio.Button value="all">全部原始事件</Radio.Button>
          <Radio.Button value="events">安全事件</Radio.Button>
        </Radio.Group>
        {view !== "all" && (
          <Typography.Paragraph type="secondary" style={{ marginBottom: 12 }}>
            高危、紧急、IOC、行为链或明确告警进入安全告警。FORK/EXIT、低危文件进程网络、审计记录、系统基线和采集缺口进入普通遥测，没有案件状态。
          </Typography.Paragraph>
        )}
        {view === "telemetry" && (
          <Typography.Paragraph type="secondary">
            普通遥测没有案件状态，已清除状态筛选。时间范围仍按当前选择生效。
          </Typography.Paragraph>
        )}
        <Form layout="inline" size="small">
          <Row gutter={[12, 12]} style={{ width: "100%" }}>
            {view !== "all" && (
              <Col>
                <Form.Item label="时间" style={{ marginBottom: 0 }}>
                  <Select
                    style={{ minWidth: 120 }}
                    value={days}
                    onChange={(v) => updateParams({ days: v })}
                    options={[
                      { value: 1, label: "近 24 小时" },
                      { value: 7, label: "近 7 天" },
                      { value: 30, label: "近 30 天" },
                      { value: 0, label: "全部时间" },
                    ]}
                  />
                </Form.Item>
              </Col>
            )}
            {view !== "telemetry" && <Col>
              <Form.Item label="状态" style={{ marginBottom: 0 }}>
                <Select
                  allowClear
                  placeholder="全部状态"
                  style={{ minWidth: 140 }}
                  value={filters.status ?? undefined}
                  onChange={(v) => updateParams({ status: v ?? undefined })}
                  options={STATUS_FILTER_OPTIONS}
                  data-testid="filter-status"
                />
              </Form.Item>
            </Col>}
            <Col>
              <Form.Item label="严重度" style={{ marginBottom: 0 }}>
                <Select
                  allowClear
                  placeholder="全部严重度"
                  style={{ minWidth: 120 }}
                  value={filters.severity ?? undefined}
                  onChange={(v) => updateParams({ severity: v ?? undefined })}
                  options={SEVERITY_FILTER_OPTIONS}
                  data-testid="filter-severity"
                />
              </Form.Item>
            </Col>
            <Col>
              <Form.Item label="事件类型" style={{ marginBottom: 0 }}>
                <Select
                  allowClear
                  placeholder="全部类型"
                  style={{ minWidth: 140 }}
                  value={filters.event_type ?? undefined}
                  onChange={(v) => updateParams({ event_type: v ?? undefined })}
                  options={EVENT_TYPE_OPTIONS}
                  data-testid="filter-event-type"
                />
              </Form.Item>
            </Col>
            <Col>
              <Form.Item style={{ marginBottom: 0 }}>
                <AntButton
                  icon={<FilterOutlined />}
                  onClick={handleResetFilters}
                  data-testid="filter-reset"
                >
                  重置
                </AntButton>
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Card>

      {view === "all" ? (
        <Card variant="outlined">
          <Typography.Paragraph type="secondary">
            按来源检索。没有安全事件的记录是遥测，不显示为待处置。
            {rawTotal != null
              ? ` 共 ${rawTotal.toLocaleString("zh-CN")} 条`
              : rawTotalLoading
                ? " 正在统计精确总数…"
                : ""}
            {lastSuccessAt ? ` · 最近成功刷新 ${lastSuccessAt}` : ""}
          </Typography.Paragraph>
          {rawError ? (
            <Alert
              type="error"
              showIcon
              data-testid="raw-sources-error"
              message="原始来源加载失败"
              description={`${rawError} · 最近成功刷新：${lastSuccessAt ?? "尚未成功刷新"}`}
              action={
                <AntButton size="small" onClick={refreshBoard}>
                  重试
                </AntButton>
              }
            />
          ) : (
            <List
              dataSource={rawItems}
              loading={loading}
              locale={{ emptyText: "当前筛选范围内没有来源记录" }}
              renderItem={(row) => (
                <List.Item>
                  <List.Item.Meta
                    title={row.security_event_id ? (
                      <Typography.Link onClick={() => handleRowClick(row.security_event_id!)}>
                        {row.event_name}
                      </Typography.Link>
                    ) : row.event_name}
                    description={`${row.device_id} · ${row.event_name} · ${row.source_object_id} · ${new Date(row.seen_at).toLocaleString("zh-CN", { hour12: false })} · ${row.occurrence_count} 次`}
                  />
                  <Space wrap>
                    {row.security_event_id ? <Tag>已关联安全事件</Tag> : <Tag>遥测，无案件状态</Tag>}
                    {row.source_record_id && (
                      <AntButton size="small" onClick={() => setOpenSourceId(row.source_record_id)}>
                        查看来源时间线
                      </AntButton>
                    )}
                  </Space>
                </List.Item>
              )}
            />
          )}
          {openSourceId && rawItems.some(row => row.source_record_id === openSourceId) && (
            <Modal open footer={null} width="min(1150px, 95vw)" onCancel={() => setOpenSourceId(null)}
              title="来源记录">
              <ProbeTimelinePanel key={openSourceId} sourceRecordId={openSourceId} />
            </Modal>
          )}
          {!rawError && (rawCursorStack.length > 0 || rawHasMore) ? (
            <Space wrap style={{ marginTop: 12 }}>
              <AntButton
                disabled={rawCursorStack.length === 0 || loading}
                onClick={() => {
                  const prevStack = rawCursorStack.slice(0, -1);
                  const prevCursor = rawCursorStack[rawCursorStack.length - 1];
                  setRawCursorStack(prevStack);
                  setRawCursor(prevCursor);
                  void loadRaw(filters, {
                    cursor: prevCursor,
                    snapshotAt: rawSnapshotAt,
                    preserveTotal: true,
                  });
                }}
              >
                上一页
              </AntButton>
              <Typography.Text type="secondary">第 {rawCursorStack.length + 1} 页</Typography.Text>
              <AntButton
                disabled={!rawHasMore || !rawNextCursor || loading}
                onClick={() => {
                  if (!rawNextCursor) return;
                  setRawCursorStack((prev) => [...prev, rawCursor]);
                  setRawCursor(rawNextCursor);
                  void loadRaw(filters, {
                    cursor: rawNextCursor,
                    snapshotAt: rawSnapshotAt,
                    preserveTotal: true,
                  });
                }}
              >
                下一页
              </AntButton>
            </Space>
          ) : !rawError ? (
            <Pagination
              current={filters.page}
              pageSize={filters.page_size}
              total={total}
              onChange={handlePageChange}
              showSizeChanger={false}
              hideOnSinglePage
            />
          ) : null}
        </Card>
      ) : view === "events" ? (
        <Card variant="outlined" styles={{ body: { padding: eventsError ? 16 : 0 } }}>
          {eventsError ? (
            <Alert
              type="error"
              showIcon
              data-testid="events-list-error"
              message="安全事件加载失败"
              description={`${eventsError} · 最近成功刷新：${lastSuccessAt ?? "尚未成功刷新"}`}
              action={
                <AntButton size="small" onClick={refreshBoard}>
                  重试
                </AntButton>
              }
            />
          ) : (
            <EventTable
              items={items}
              loading={loading}
              total={total}
              page={filters.page}
              pageSize={filters.page_size}
              onPageChange={handlePageChange}
              onTriggerInvestigation={handleTrigger}
              triggeringIds={triggeringIds}
              celeryTracksByEventId={tracksByEventId}
              onRowClick={handleRowClick}
            />
          )}
        </Card>
      ) : (
        <AlertGroupList
          key={searchParams.toString()}
          category={view}
          params={filters}
          days={days}
          refresh={groupRefresh}
          onPageChange={handlePageChange}
          onInvestigate={handleTrigger}
          triggeringIds={triggeringIds}
          onDetail={handleRowClick}
        />
      )}

      <Modal
        title="选择调查模式"
        open={investigateModalOpen}
        onCancel={() => {
          setInvestigateModalOpen(false);
          setPendingInvestigateEventId(null);
        }}
        onOk={() => void handleConfirmInvestigate()}
        okText="开始调查"
        cancelText="取消"
        okButtonProps={{ disabled: capabilityLoading || capabilityFailed || !capability?.can_analyze }}
        data-testid="investigate-mode-modal"
      >
        <Typography.Paragraph type="secondary">
          默认「仅分析」会生成报告并在分析完成后尝试 CLOSED（可取消勾选「同时生成分析报告」，关闭后调查停在
          REPORTING），也不会产生待审批动作；「分析并生成处置方案」
          会继续进入 ResponseAgent 与审批流程（L2+ 或策略要求审批的处置动作会进入待审批）。
        </Typography.Paragraph>
        <Radio.Group
          value={includeResponseExecution ? "full" : "analysis_only"}
          onChange={(e) => setIncludeResponseExecution(e.target.value === "full")}
        >
          <Space direction="vertical">
            <Radio value="analysis_only" data-testid="investigate-mode-analysis-only">
              仅分析（默认）
            </Radio>
            <Radio
              value="full"
              disabled={!capability?.can_propose_response}
              data-testid="investigate-mode-full-loop"
            >
              分析并生成处置方案
              {!capability?.can_propose_response
                ? capabilityFailed
                  ? "（当前事件调查能力读取失败）"
                  : capability?.analysis_mode === "analysis_only"
                    ? "（当前 ORCHESTRATION_MODE=analysis_only 不可用）"
                    : `（${capability?.disabled_reasons?.[0] ?? "完整调查暂不可用"}）`
                : ""}
            </Radio>
          </Space>
        </Radio.Group>
        <Checkbox
          checked={generateReport}
          onChange={(e) => setGenerateReport(e.target.checked)}
          style={{ marginTop: 12 }}
          data-testid="investigate-generate-report"
        >
          同时生成分析报告
          <Typography.Text type="secondary" style={{ fontSize: 12, marginLeft: 8 }}>
            （默认开启；关闭则调查停在 REPORTING，不会 CLOSED）
          </Typography.Text>
        </Checkbox>
        {capabilityLoading && <Typography.Paragraph type="secondary">正在核对当前事件的调查权限…</Typography.Paragraph>}
        {capabilityFailed && <Typography.Paragraph type="danger">无法读取该事件的调查能力，不能提交。</Typography.Paragraph>}
        {capability && !capability.can_analyze && (
          <Typography.Paragraph type="danger">{capability.disabled_reasons[0] ?? "当前不能发起调查"}</Typography.Paragraph>
        )}
        {capability?.policy_version ? (
          <Typography.Paragraph
            type="secondary"
            style={{ marginTop: 12, marginBottom: 0 }}
            data-testid="investigation-policy-version"
          >
            审批策略版本：{capability.policy_version}
            {capability.model_state === "mock" ? " · 模型为模拟" : ""}
            {includeResponseExecution ? " · 将请求处置方案" : " · 仅分析，不提交审批"}
          </Typography.Paragraph>
        ) : null}
      </Modal>
    </div>
  );
}
