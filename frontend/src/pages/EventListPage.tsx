/** 事件看板。推送只唤醒当前筛选页，研判草案和任务跟踪限定在已核验的授权范围。 */

import { usableChannel } from "../utils/adapterChannel";
import AdapterStatus from "../components/event/AdapterStatus";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Alert,
  Card,
  Checkbox,
  Col,
  Form,
  Modal,
  Radio,
  Row,
  Select,
  Space,
  Typography,
  Button as AntButton,
  message as messages,
} from "antd";
import { ReloadOutlined, FilterOutlined } from "@ant-design/icons";
import type {
  EventListParams,
  EventStatus,
  EventType,
  Severity,
} from "../types/event";
import {
  getInvestigationCapability,
  triggerInvestigation,
  type InvestigationCapability,
} from "../services/eventApi";
import { useInvestigationTasks } from "../hooks/useCeleryInvestigationTasks";
import {
  acceptedTask, validCapability, completeCoverage, queryNames,
  isTerminalTaskState,
  labelTaskState,
} from "../utils/investigationTaskTracking";
import { useEventBoard, type BoardFilter, type BoardView } from "../hooks/useEventBoard";
import { ApiError } from "../services/apiClient";
import EventTable from "../components/event/EventTable";
import AlertGroupList from "../components/event/AlertGroupList";
import {
  SEVERITY_FILTER_OPTIONS,
  STATUS_FILTER_OPTIONS,
  EVENT_TYPE_OPTIONS,
} from "../components/event/constants";

const DEFAULT_PAGE_SIZE = 20;

/** Parse a numeric query param. */
function parseNum(v: string | null, fallback: number): number {
  const n = Number(v);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

function paramsFromURL(sp: URLSearchParams): BoardFilter {
  const status = sp.get("status");
  const severity = sp.get("severity");
  const event_type = sp.get("event_type");
  const sort = sp.get("sort_by");
  return {
    page: Math.min(parseNum(sp.get("page"), 1), 10_000_000),
    page_size: Math.min(parseNum(sp.get("page_size"), DEFAULT_PAGE_SIZE), 100),
    status: status ? (status as EventStatus) : undefined,
    severity: severity ? (severity as Severity) : undefined,
    event_type: event_type ? (event_type as EventType) : undefined,
    ...(sort === "created_at" || sort === "severity" || sort === "risk_score"
      ? { sort_by: sort, sort_order: sp.get("sort_order") === "asc" ? "asc" : "desc" }
      : {}),
  };
}

export default function EventListPage() {
  const [searchParams] = useSearchParams();
  const filters = useMemo(() => paramsFromURL(searchParams), [searchParams]);
  const requested = searchParams.get("view");
  const view: BoardView = requested === "all" || requested === "alerts" || requested === "telemetry"
    ? requested
    : "all";
  const daysParam = searchParams.get("days");
  const days = daysParam && ["0", "7", "30"].includes(daysParam) ? Number(daysParam) : 1;
  const board = useEventBoard(view, filters, days);
  return <Board key={board.scope ?? "pending"} board={board} view={view} filters={filters} days={days} />;
}

function Board({ board, view, filters, days }: {
  board: ReturnType<typeof useEventBoard>; view: BoardView; filters: BoardFilter; days: number;
}) {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  // 提示可能含事件及任务编号，随授权范围一起卸载。
  const [message, notices] = messages.useMessage();
  const { page, loading, failed } = board;
  const raw = page?.view === "all" ? page.data : undefined;
  const active = useRef(false);
  const [triggeringIds, setTriggeringIds] = useState<Set<string>>(new Set());
  const [pendingInvestigateEventId, setPendingInvestigateEventId] = useState<string | null>(null);
  const [capability, setCapability] = useState<InvestigationCapability | null>(null);
  const [capabilityError, setCapabilityError] = useState("");
  const capabilityRequest = useRef(0);
  const canAnalyze = capability?.can_analyze === true && !capability.active_task;
  const fullLoopAvailable = canAnalyze && usableChannel(capability) && capability.can_propose_response === true && completeCoverage(capability) &&
    capability.analysis_mode === "full_loop" && capability.orchestration_mode !== "analysis_only";
  const [includeResponseExecution, setIncludeResponseExecution] = useState(false);
  const [generateReport, setGenerateReport] = useState(true);

  const notifiedTerminalTasksRef = useRef<Set<string>>(new Set());
  const notifiedPollInterruptedRef = useRef<Set<string>>(new Set());

  useLayoutEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  const { tracksByEventId, registerTrack, clearTrack, refreshSoon } =
    useInvestigationTasks(!!board.scope, board.reconcile);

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
  // 能力仅属于本次选择的事件。取消、切换和重试都会作废先前的请求。
  const handleTrigger = useCallback(async (eventId: string) => {
    const request = ++capabilityRequest.current;
    setPendingInvestigateEventId(eventId);
    setIncludeResponseExecution(false);
    setGenerateReport(true);
    setCapability(null);
    setCapabilityError("");
    try {
      const { data } = await getInvestigationCapability(eventId);
      if (!active.current || request !== capabilityRequest.current) return;
      if (!validCapability(data, eventId)) throw new Error("invalid investigation capability");
      if (data.active_task) registerTrack(data.active_task);
      else clearTrack(eventId);
      setCapability(data);
    } catch (error) {
      if (!active.current || request !== capabilityRequest.current) return;
      if (error instanceof ApiError && [401, 403, 404].includes(error.status ?? 0)) {
        clearTrack(eventId);
        refreshSoon();
      }
      setCapabilityError(
        error instanceof ApiError && (error.status === 403 || error.status === 404)
          ? "事件不存在或无权调查"
          : "无法确认此事件的调查能力",
      );
    }
  }, [clearTrack, registerTrack, refreshSoon]);

  const closeModal = useCallback(() => {
    ++capabilityRequest.current;
    setPendingInvestigateEventId(null);
    setCapability(null);
  }, []);

  useLayoutEffect(() => { closeModal(); }, [filters, closeModal]);

  // Surface terminal celery task states once (do not infer event success from task).
  useEffect(() => {
    for (const track of tracksByEventId.values()) {
      if (!isTerminalTaskState(track.state)) continue;
      const key = `${track.task_id}:${track.state}`;
      if (notifiedTerminalTasksRef.current.has(key)) continue;
      notifiedTerminalTasksRef.current.add(key);
      if (track.state === "SUCCESS" && track.event_status !== "failed") {
        message.info(
          `调查任务 ${track.task_id} 已完成（${labelTaskState(track.state)}），请关注事件状态更新。`,
          4,
        );
      } else if (track.state === "FAILURE" || track.event_status === "failed") {
        message.warning(
          `调查任务 ${track.task_id} 失败，请查看事件详情或后端日志。`,
          5,
        );
      } else if (track.state === "SKIPPED") {
        message.warning(`事件 ${track.event_id} 的调查任务已跳过，请刷新后核对。`);
      } else if (track.state === "UNKNOWN") {
        message.warning(
          `调查任务 ${track.task_id} 状态未知，请通过事件 ${track.event_id} 状态确认进度。`,
          5,
        );
      }
    }
  }, [tracksByEventId, message]);

  useEffect(() => {
    for (const track of tracksByEventId.values()) {
      if (!track.poll_interrupted) continue;
      if (notifiedPollInterruptedRef.current.has(track.task_id)) continue;
      notifiedPollInterruptedRef.current.add(track.task_id);
      message.warning(
        `调查任务 ${track.task_id} 轮询暂时失败，将继续重试；请同时查看事件 ${track.event_id} 状态。`,
        5,
      );
    }
  }, [tracksByEventId, message]);

  const runInvestigation = useCallback(
    async (allowed: InvestigationCapability, withResponse: boolean, withReport: boolean) => {
      const eventId = allowed.event_id;
      setTriggeringIds((prev) => new Set(prev).add(eventId));
      try {
        const res = await triggerInvestigation(eventId, {
          includeResponseExecution: withResponse,
          generateReport: withReport,
          evidenceVersion: allowed.evidence_version,
          policyVersion: allowed.policy_version,
        });
        if (!active.current) return;
        const track = acceptedTask(res.data, eventId);
        refreshSoon();
        if (!track) {
          message.error("调查回执与事件、任务模式或轮次不匹配，请刷新后核对");
          return;
        }
        registerTrack(track);
        const mode = withResponse ? "完整调查（含处置方案）" : "仅分析调查";
        const channel = track.task_mode === "celery" ? "Celery" : "后台任务";
        message.success(`事件 ${eventId} 已受理${mode}（${channel}）`);
      } catch (err: unknown) {
        if (!active.current) return;
        refreshSoon();
        if (
          err instanceof ApiError &&
          (err.error_code === "investigation_in_progress" ||
            err.error_code === "conflict")
        ) {
          message.warning(`事件 ${eventId} 已在研判流程中，请勿重复触发。`);
        } else if (err instanceof ApiError && err.error_code === "investigation_preview_changed") {
          message.warning("调查证据或策略已变更，请重新预览后再提交。");
        } else if (err instanceof ApiError && err.error_code === "full_loop_unavailable") {
          message.error("当前事件或部署仅支持 analysis_only 模式，无法发起完整调查。");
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
        if (active.current) setTriggeringIds((prev) => {
          const next = new Set(prev);
          next.delete(eventId);
          return next;
        });
      }
    },
    [message, registerTrack, refreshSoon],
  );

  const handleConfirmInvestigate = async () => {
    if (!capability || capability.event_id !== pendingInvestigateEventId || !canAnalyze ||
        (includeResponseExecution && !fullLoopAvailable)) return;
    closeModal();
    await runInvestigation(capability, includeResponseExecution, generateReport);
  };

  const handleRowClick = useCallback(
    (eventId: string) => {
      navigate(`/events/${encodeURIComponent(eventId)}`);
    },
    [navigate],
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
      {notices}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <Typography.Title level={3} style={{ margin: 0 }}>
          事件看板
        </Typography.Title>
        <Space>
          <AntButton
            icon={<ReloadOutlined />}
            onClick={board.refresh}
            loading={loading}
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
        </Radio.Group>
        {view !== "all" && (
          <Typography.Paragraph type="secondary" style={{ marginBottom: 12 }}>
            高危、紧急、IOC、行为链或明确告警进入安全告警。FORK/EXIT、低危文件进程网络、审计记录、系统基线和采集缺口进入普通遥测，没有案件状态。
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
            <Col>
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
            </Col>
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

      {failed && <Alert type="error" showIcon
        message="无法核实当前授权或事件列表，已清空旧数据，请刷新重试。" />}
      {view === "all" ? (
        <Card variant="outlined" styles={{ body: { padding: 0 } }}>
          <EventTable
            items={raw?.items ?? []}
            loading={loading}
            total={raw?.total ?? 0}
            page={filters.page}
            pageSize={filters.page_size}
            onPageChange={handlePageChange}
            sortBy={filters.sort_by}
            sortOrder={filters.sort_order}
            onSort={(sort_by, sort_order) => updateParams({ sort_by, sort_order })}
            onTriggerInvestigation={handleTrigger}
            triggeringIds={triggeringIds}
            tracksByEventId={tracksByEventId}
            onRowClick={handleRowClick}
          />
        </Card>
      ) : (
        <AlertGroupList
          key={searchParams.toString()}
          category={view}
          result={page?.view === view ? page : undefined}
          loading={loading}
          onScopeChange={board.invalidate}
          onPageChange={handlePageChange}
          onInvestigate={handleTrigger}
          tracksByEventId={tracksByEventId}
          triggeringIds={triggeringIds}
          onDetail={handleRowClick}
        />
      )}

      <Modal
        title="选择调查模式"
        open={pendingInvestigateEventId !== null}
        onCancel={closeModal}
        okButtonProps={{ disabled: !canAnalyze || (includeResponseExecution && !fullLoopAvailable) }}
        onOk={() => void handleConfirmInvestigate()}
        okText="开始调查"
        cancelText="取消"
        data-testid="investigate-mode-modal"
      >
        {capabilityError ? (
          <div role="alert">
            {capabilityError}
            <AntButton type="link" onClick={() => pendingInvestigateEventId && void handleTrigger(pendingInvestigateEventId)}>
              重试
            </AntButton>
          </div>
        ) : !capability ? (
          <Typography.Paragraph role="status">正在核对此事件的调查能力…</Typography.Paragraph>
        ) : capability.active_task ? (
          <Typography.Paragraph role="status">此事件已受理调查，正在跟踪任务进度。</Typography.Paragraph>
        ) : !canAnalyze ? (
          <Typography.Paragraph type="warning" role="alert">此事件暂不可调查。</Typography.Paragraph>
        ) : (
          <Typography.Paragraph type="secondary">
            仅分析会收集证据并评估风险。生成处置方案还会进入响应与审批流程，执行权限由后端再次核对。
          </Typography.Paragraph>
        )}
        {capability && <div style={{ marginBottom: 10 }}>
          <Space wrap>
            <AdapterStatus channel={capability} />
            <Typography.Text>执行方式 · {capability.task_mode === "celery" ? "Celery" : "后台任务"}</Typography.Text>
          </Space>
        </div>}
        {capability && (
          <Typography.Paragraph data-testid="evidence-coverage">
            <strong>{capability.evidence_mode === "active" ? "可主动补证"
              : capability.evidence_mode === "simulated" ? "模拟补证"
              : capability.evidence_mode === "partial" ? "部分可补证"
              : capability.evidence_mode === "existing_only" ? "仅已有证据" : "补证能力未确认"}</strong>
            {capability.available_queries && <> · 可查 {queryNames(capability.available_queries)}</>}
            {!!capability.required_queries?.length && <><br />必查 {queryNames(capability.required_queries)}</>}
            {!!capability.missing_queries?.length && (
              <Typography.Text type="warning"> · 缺少 {queryNames(capability.missing_queries)}</Typography.Text>
            )}
          </Typography.Paragraph>
        )}
        {capability && capability.disabled_reasons.length > 0 && (
          <Typography.Paragraph type="secondary">{capability.disabled_reasons.join("、")}</Typography.Paragraph>
        )}
        <Radio.Group
          value={includeResponseExecution ? "full" : "analysis_only"}
          onChange={(e) => setIncludeResponseExecution(e.target.value === "full")}
        >
          <Space direction="vertical">
            <Radio value="analysis_only" disabled={!canAnalyze} data-testid="investigate-mode-analysis-only">
              仅分析（默认）
            </Radio>
            <Radio
              value="full"
              disabled={!fullLoopAvailable}
              data-testid="investigate-mode-full-loop"
            >
              分析并生成处置方案
              {capability && !fullLoopAvailable &&
                (capability.orchestration_mode === "analysis_only"
                  ? "（当前 ORCHESTRATION_MODE=analysis_only 不可用）"
                  : "（当前事件不支持）")}
            </Radio>
          </Space>
        </Radio.Group>
        <Checkbox
          disabled={!canAnalyze}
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
        {capability?.approval_policy_version ? (
          <Typography.Paragraph
            type="secondary"
            style={{ marginTop: 12, marginBottom: 0 }}
            data-testid="investigation-policy-version"
          >
            审批策略版本：{capability.approval_policy_version}
            {fullLoopAvailable && capability.auto_response_enabled ? " · 自动响应已启用" : ""}
          </Typography.Paragraph>
        ) : null}
      </Modal>
    </div>
  );
}
