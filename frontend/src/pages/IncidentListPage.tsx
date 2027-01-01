import AuditSourcePanel from "../components/fleet/AuditSourcePanel";
import { formatWhen } from "../utils/formatWhen";
import PrivilegeEvidence from "../components/PrivilegeEvidence";
import IncidentWorkPanel, { EventReferences, WorkStatus, WorkHistory } from "../components/IncidentWorkPanel";
import MappingContext from "../components/event/MappingContext";
import ProbeTimelinePanel from "../components/storyline/ProbeTimelinePanel";
import { useEffect, useRef, useState } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { markBoardRefreshed } from "../components/RealtimeStatus";
import { Alert, Button, Card, Checkbox, Form, Input, Modal, Select, Space, Table, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import {
  riskReasons, riskText, statusText, confirmIncidentModelReview,
  getIncident,
  getIncidentModelReview,
  listIncidents,
  listPendingIncidents,
  getPendingSources,
  type PendingSources,
  type QueueFilters,
  type AlertTask,
  splitAlertTask,
  listIncidentRevisions,
  type IncidentRevision,
  type CrossDomainCase,
  type IncidentModelReview,
  type IncidentSummary,
  type PendingCorrelation,
  type FileActivityCase,
  type FileActivityEvidenceRecord,
  listFileActivityCases,
  getFileActivityCase,
  getFileActivityEvidence,
} from "../services/incidentApi";

const strengthLabel: Record<string, string> = {
  cooccurrence: "同毫秒共现 · 顺序待核",
  object_linked: "文件对象链 · 独立核对写者",
  connect_confirmed: "已见首次非回环连接",
  connect_unverified: "外联未证实",
};

const reasonLabel: Record<string, string> = {
  missing_file_identity: "路径写入，缺少文件身份",
  object_only: "已有文件身份，写者待核",
  object_unknown: "文件对象版本或属性依据不足，待补证",
  audit_open_candidate: "Audit 可写打开，写者待核",
  fd_candidate: "只有 FD 写者候选",
  live_lookup: "只有 live_lookup",
  exec_attempt_only: "执行尝试或失败，未证实成功",
  identity_conflict: "执行身份冲突",
  missing_generation: "缺少可信进程代次",
};

const admissionLabel: Record<string, string> = {
  order_unconfirmed: "缺少可靠的事件顺序，不能进入模型",
  telemetry_only: "普通遥测、进程生命周期或采集缺口不能进入模型",
  weak_attribution: "单条高危记录的归因或证据不足，不能进入模型",
  pending_correlation: "待核关联不能进入模型",
  connect_unverified: "外联未证实的不完整案件不能进入模型",
  shadow_candidate: "尚未形成强案件的检测候选不能进入模型",
  shared_context: "仅共享上下文的时间线不能进入模型",
  single_event: "单条安全事件不能进入模型",
  not_strong_case: "只有强证据案件可以进入模型",
};

const conclusionLabel: Record<string, string> = {
  insufficient: "证据不足",
  suspicious: "存在疑点",
  likely_benign: "倾向正常",
};

const URL_FILTER_KEYS = [
  "device",
  "account",
  "rule",
  "asset",
  "investigator",
  "risk",
  "state",
  "since",
  "until",
] as const;

function parseFiltersFromSearch(search: URLSearchParams): QueueFilters {
  const next: QueueFilters = { priority: true };
  for (const key of URL_FILTER_KEYS) {
    const val = search.get(key)?.trim();
    if (val) (next as Record<string, unknown>)[key] = val;
  }
  if (search.get("overdue") === "1" || search.get("overdue") === "true") {
    next.overdue = true;
  }
  return next;
}

function toDatetimeLocalValue(iso?: string): string | undefined {
  if (!iso) return undefined;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return undefined;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`;
}

export default function IncidentListPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [pending, setPending] = useState<PendingCorrelation[]>([]);
  const [crossDomain, setCrossDomain] = useState<CrossDomainCase[]>([]);
  const [failed, setFailed] = useState(false);
  const [order, setOrder] = useState<string[]>([]);
  const [search, setSearch] = useSearchParams();
  const eventId = search.get("event_id") ?? undefined;
  const [filters, setFilters] = useState<QueueFilters>(() => parseFiltersFromSearch(search));
  const initialFormValues = {
    ...filters,
    since: toDatetimeLocalValue(filters.since),
    until: toDatetimeLocalValue(filters.until),
  };
  const backState = {
    backTo: `${location.pathname}${location.search}`,
    backLabel: "返回待调查案件",
  };
  const [page, setPage] = useState(1);
  const [pendingPage, setPendingPage] = useState(1);
  const [attempt, setAttempt] = useState(0);
  const [total, setTotal] = useState(0);
  const [pendingTotal, setPendingTotal] = useState(0);
  const [crossTotal, setCrossTotal] = useState(0);
  const [alerts, setAlerts] = useState<AlertTask[]>([]);
  const [alertTotal, setAlertTotal] = useState(0);
  const [fileActivity, setFileActivity] = useState<FileActivityCase[]>([]);
  const [fileActivityTotal, setFileActivityTotal] = useState(0);
  const [fileActivityLoading, setFileActivityLoading] = useState(false);
  const [fileActivityOpen, setFileActivityOpen] = useState(false);
  const [fileActivityPage, setFileActivityPage] = useState(1);
  const [fileActivityStatus, setFileActivityStatus] = useState<"idle" | "loading" | "ready" | "empty" | "failed" | "forbidden" | "stale">("idle");
  const [fileDirectory, setFileDirectory] = useState("");
  const [fileRisk, setFileRisk] = useState<string>();
  const [fileWriter, setFileWriter] = useState<string>();
  const [fileState, setFileState] = useState<string>("active");
  const [fileSnapshot, setFileSnapshot] = useState<string>();
  const [fileDirectoryGroups, setFileDirectoryGroups] = useState<NonNullable<Awaited<ReturnType<typeof listFileActivityCases>>["data"]["directory_groups"]>>([]);
  const [fileDetail, setFileDetail] = useState<FileActivityCase | null>(null);
  const [fileEvidenceKind, setFileEvidenceKind] = useState<"observations" | "sources" | "objects" | "writers">("sources");
  const [fileEvidencePage, setFileEvidencePage] = useState(1);
  const [fileEvidenceTotal, setFileEvidenceTotal] = useState(0);
  const [fileEvidence, setFileEvidence] = useState<FileActivityEvidenceRecord[]>([]);
  const [fileEvidenceError, setFileEvidenceError] = useState<string>();
  const [openSourceId, setOpenSourceId] = useState<string | null>(null);
  const fileGeneration = useRef(0);
  const fileAbort = useRef<AbortController | null>(null);
  const detailGeneration = useRef(0);
  const detailAbort = useRef<AbortController | null>(null);
  const [active, setActive] = useState<AlertTask>();
  const [edited, setEdited] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportWarning, setExportWarning] = useState(false);
  const [changed, setChanged] = useState(false);
  const [loading, setLoading] = useState(true);
  const snapshot = useRef<string>();
  const generation = useRef(0);
  const refresh = () => {
    snapshot.current = undefined;
    setActive(undefined);
    setPage(1);
    setAttempt(value => value + 1);
  };
  const openAlert = async (event: AlertTask) => {
    const current = ++generation.current;
    try {
      // 展开前重新授权。如果告警已形成案件，回到当前队列，不能沿用旧告警分派。
      const { data } = await listIncidents(undefined, 1, 20, {
        priority: true,
        event_id: event.event_id,
        include_pending: false,
      });
      if (current !== generation.current) return;
      const latest = data.alerts?.find(row => row.incident_id === event.incident_id);
      if (latest) setActive(latest);
      else refresh();
    } catch {
      if (current === generation.current) refresh();
    }
  };
  const exportPage = async () => {
    if (edited || exporting || loading || !queue.length) return;
    setExporting(true);
    const current = generation.current;
    try {
      const { data } = await listIncidents(undefined, page, 20, {
        ...filters,
        event_id: eventId,
        queue_snapshot: snapshot.current,
        export_page: true,
        include_pending: false,
      });
      if (current !== generation.current) return;
      // 快照只冻结顺序。同编号的内容、办理进度或授权也可能在导出前改变。
      const rows = data.export_rows;
      if (!rows || rows.length !== queue.length || JSON.stringify(data.queue_order) !== JSON.stringify(order)
        || queue.some((item, i) => {
          const row = rows[i];
          const work = item.work;
          return !row || !work || row.incident_id !== item.incident_id
            || row.publication_version !== item.publication_version || row.revision !== work.revision
            || row.state !== work.state || row.owner !== work.owner || row.due_at !== work.due_at
            || row.priority_level !== work.priority_level || row.priority_score !== work.priority_score
            || ("device_id" in item && row.device_id !== item.device_id)
            || ("event_id" in item && (row.event_id !== item.event_id || row.detection_severity !== item.detection_severity
              || row.assessment_score !== item.assessment_score))
            || ("account_id" in item && row.sequence_risk_score !== item.risk_score);
        })) {
        setExportWarning(true);
        refresh();
        return;
      }
      setExportWarning(false);
      setChanged(Boolean(data.queue_changed));
      const url = URL.createObjectURL(new Blob([JSON.stringify(data.export_rows, null, 2)],
        { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `investigations-${page}.json`;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL?.(url), 1000);
    } catch {
      if (current === generation.current) {
        setExportWarning(true);
        refresh();
      }
    } finally {
      setExporting(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    // 换页或撤权后失败时，不沿用上一次响应中的设备线索和计数。
    setFailed(false);
    setLoading(true);
    setAlerts([]);
    setAlertTotal(0);
    setActive(undefined);
    setOrder([]);
    setChanged(false);
    if (page === 1) snapshot.current = undefined;
    setIncidents([]);
    setCrossDomain([]);
    setTotal(0);
    setCrossTotal(0);
    const params = {
      ...filters,
      ...(eventId ? { event_id: eventId } : {}),
      ...(snapshot.current ? { queue_snapshot: snapshot.current } : {}),
      include_pending: false,
    };
    listIncidents(undefined, page, 20, params)
      .then((response) => {
        if (!controller.signal.aborted) {
          setFailed(false);
          setLoading(false);
          markBoardRefreshed();
          snapshot.current = response.data.queue_snapshot ?? undefined;
          setChanged(Boolean(response.data.queue_changed));
          setAlerts(response.data.alerts ?? []);
          setAlertTotal(response.data.alert_total ?? 0);
          setOrder(response.data.queue_order ?? []);
          setIncidents(response.data.incidents);
          setCrossDomain(response.data.cross_domain ?? []);
          setTotal(response.data.incident_total ?? response.data.incidents.length);
          const crossRows = response.data.cross_domain ?? [];
          const reportedCross = response.data.cross_domain_total;
          setCrossTotal(
            reportedCross ??
              (crossRows.length === 20 ? page * 20 + 1 : (page - 1) * 20 + crossRows.length),
          );
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => { controller.abort(); generation.current++; };
  }, [page, attempt, filters, eventId]);

  useEffect(() => {
    const restricted = Boolean(
      filters.account || filters.rule || filters.asset || filters.investigator
      || filters.state || filters.risk || filters.overdue || filters.since
      || filters.until || eventId,
    );
    if (restricted) {
      setPending([]);
      setPendingTotal(0);
      return;
    }
    const controller = new AbortController();
    setPending([]);
    setPendingTotal(0);
    listPendingIncidents(
      {
        ...(filters.device ? { device: filters.device } : {}),
        page: pendingPage,
        page_size: 20,
      },
      controller.signal,
    )
      .then((response) => {
        if (!controller.signal.aborted && Array.isArray(response.data?.items)) {
          setPending(response.data.items);
          setPendingTotal(response.data.total ?? response.data.items.length);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setPending([]);
          setPendingTotal(0);
        }
      });
    return () => { controller.abort(); };
  }, [pendingPage, attempt, filters.device, filters.account, filters.rule, filters.asset,
    filters.investigator, filters.state, filters.risk, filters.overdue, filters.since,
    filters.until, eventId]);

  const loadFileActivity = async (page = fileActivityPage, snapshot = fileSnapshot) => {
    const current = ++fileGeneration.current;
    fileAbort.current?.abort();
    const controller = new AbortController();
    fileAbort.current = controller;
    setFileActivityOpen(true);
    setFileActivityLoading(true);
    setFileActivityStatus("loading");
    setFileActivity([]);
    try {
      const { data } = await listFileActivityCases({
        device: filters.device,
        directory: fileDirectory || undefined,
        risk: fileRisk,
        writer: fileWriter,
        state: fileState || undefined,
        since: filters.since,
        until: filters.until,
        snapshot: page > 1 ? snapshot : undefined,
        page,
        page_size: 20,
      });
      if (current !== fileGeneration.current || controller.signal.aborted) return;
      const items = data.items ?? [];
      setFileActivity(items);
      setFileActivityTotal(data.total ?? items.length);
      setFileDirectoryGroups(data.directory_groups ?? []);
      setFileSnapshot(data.snapshot);
      setFileActivityPage(page);
      setFileActivityStatus(items.length || (data.total ?? 0) > 0 ? "ready" : "empty");
    } catch (error) {
      if (current !== fileGeneration.current || controller.signal.aborted) return;
      setFileActivity([]);
      setFileActivityTotal(0);
      setFileDirectoryGroups([]);
      const status = (error as { response?: { status?: number } })?.response?.status;
      setFileActivityStatus(status === 403 || status === 404 ? "forbidden" : status === 409 ? "stale" : "failed");
    } finally {
      if (current === fileGeneration.current) setFileActivityLoading(false);
    }
  };

  useEffect(() => {
    if (!fileActivityOpen) return;
    closeFileDetail();
    setFileSnapshot(undefined);
    void loadFileActivity(1, undefined);
    // 主筛选或文件筛选变化时，已展开的文件表必须重取，并取消未返回的详情。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters.device, filters.since, filters.until, fileDirectory, fileRisk, fileWriter, fileState]);

  type Row = IncidentSummary | CrossDomainCase | AlertTask;
  const queue: Row[] = [...incidents, ...crossDomain, ...alerts];
  const positions = new Map(order.map((id, index) => [id, index]));
  queue.sort((a, b) => (positions.get(a.incident_id) ?? 0) - (positions.get(b.incident_id) ?? 0));
  const columns: ColumnsType<Row> = [
    { title: "优先级", render: (_, row) => {
      const level = row.work?.priority_level ?? row.work?.risk_level;
      const score = row.work?.priority_score ?? row.work?.risk_score;
      return level ? <Tag color={level === "critical" ? "red" : level === "high" ? "orange" : "blue"}>
        {riskText[level]}{score != null && ` · 优先值 ${score}`}</Tag> : "未分级";
    } },
    { title: "案件与规则", render: (_, row) => "event_id" in row
      ? <><Tag>{(row.stage_count ?? 1) > 1 ? `主任务 · ${row.stage_count} 个阶段` : "单事件"}</Tag>
        <Typography.Link onClick={() => void openAlert(row)}>{row.title}</Typography.Link>
        {row.readonly_review ? <>
          <div>检测等级 {riskText[row.detection_severity ?? ""] ?? "未知"} · {row.assessment_score == null ? "人工评分 待评" : `人工评分 ${row.assessment_score} 分`}</div>
          <div>AI 只读研判：<span>{row.readonly_review.status_label ?? row.readonly_review.status}</span>
            {row.readonly_review.expected != null && ` · 代表来源 ${row.readonly_review.arrived ?? 0}/${row.readonly_review.expected}`}</div>
        </> : (
          <div>检测等级 {riskText[row.detection_severity ?? ""] ?? "未知"} · 研判 {row.assessment_score == null ? "未评估" : `${row.assessment_score} 分`}</div>
        )}
        {(row.stages ?? []).length > 1 && <details>
          <summary>展开阶段</summary>
          {row.stages!.map(stage => <div key={stage.event_id}>
            {stage.severity} · {stage.rule_id || stage.title} · {stage.event_id}
          </div>)}
        </details>}</>
      : <>
      <Typography.Link onClick={() => navigate(
        `/${"account_id" in row ? "cross-domain-incidents" : "incidents"}/${encodeURIComponent(row.incident_id)}`
      )}>{row.title}</Typography.Link>
      <div>{("account_id" in row ? row.sequence_ids : row.relation_codes)?.join(" · ")}</div>
    </> },
    { title: "设备与主体", render: (_, row) => "account_id" in row ? <>
      <strong>{row.account_id}</strong> · {row.identity_scope?.device_ids?.join("、") ||
        row.identity_scope?.device_fingerprints?.map(key => key.slice(0, 12)).join("、") || "设备待核"}
      <div>会话 {row.identity_scope?.session_instance ?? "未标注"} · 版本 {row.publication_version}</div>
    </> : row.device_id },
    { title: "证据与缺口", render: (_, row) => "event_id" in row
      ? "告警待调查，尚无可见的关联案件" : "account_id" in row ? <>
      {row.identity_scope?.strength === "trusted_partition" ? "签发审计" : "历史审计"}
      {row.baseline_state?.review_only && " · 人工核实"}
      {row.risk_reasons?.includes("content_link_unconfirmed") && " · 内容同一性待核"}
      {row.baseline_state?.status === "cold_start" && " · 冷启动"}
    </> : <>
      {row.order_status === "coincident" ? strengthLabel.cooccurrence : strengthLabel[row.evidence_strength] ?? row.evidence_strength}
      {row.missing_steps.length > 0 && <div>缺少 {row.missing_steps.join("、")}</div>}
    </> },
    { title: "调查进度", render: (_, row) => <WorkStatus task={row.work} /> },
    { title: "最近证据", dataIndex: "last_seen", render: (value?: string) => formatWhen(value) },
  ];
  const fileActivityColumns: ColumnsType<FileActivityCase> = [
    { title: "最近活动", dataIndex: "last_seen", render: value => formatWhen(value) },
    { title: "设备与启动实例", render: (_, row) => <>
      <div>{row.device_id}</div><Typography.Text type="secondary">{row.boot_id ?? "启动实例未知"}</Typography.Text>
    </> },
    { title: "目录", dataIndex: "directory", render: value => <Typography.Text style={{ wordBreak: "break-all" }}>{value}</Typography.Text> },
    { title: "对象活动", render: (_, row) => `${row.object_count} 个对象 · ${row.observation_count} 条观察` },
    { title: "写者归因", render: (_, row) => {
      const label = row.writer?.strength === "confirmed" ? "已确认" : row.writer?.strength === "conflict" ? "冲突" :
        row.writer?.strength === "candidate" ? "候选" : row.writer?.strength === "pid_only" ? "仅 PID" : "未知";
      return <><Tag color={row.writer?.strength === "confirmed" ? "green" : "orange"}>{label}</Tag>
        {row.writer?.candidate_count ? `${row.writer.candidate_count} 个候选` : ""}</>;
    } },
    { title: "勒索研判", render: (_, row) => {
      const assessment = row.assessment ?? {};
      const contexts = assessment.false_positive_contexts?.join("、");
      return <><Tag color={assessment.detected_level === "critical" ? "red" : assessment.detected_level === "high" ? "orange" : "blue"}>
        {riskText[assessment.detected_level ?? ""] ?? "文件活动"}
      </Tag><div>{contexts ? `上下文：${contexts}` : `置信度：${assessment.confidence ?? "待核"}`}</div></>;
    } },
    { title: "状态", render: (_, row) => row.state === "active" ? "当前" : `已撤回 · ${row.withdrawal_reason ?? "证据更正"}` },
    { title: "证据", render: (_, row) => <Space>
      <Button size="small" onClick={() => openFileDetail(row.activity_id)}>查看证据</Button>
      {row.security_event_ids?.[0] && <Button size="small" onClick={() => {
        setSearch({ event_id: row.security_event_ids![0] });
        setPage(1);
      }}>查看对应告警</Button>}
    </Space> },
  ];
  const closeFileDetail = () => {
    detailGeneration.current += 1;
    detailAbort.current?.abort();
    setFileDetail(null);
    setFileEvidence([]);
    setFileEvidenceTotal(0);
    setFileEvidencePage(1);
    setFileEvidenceError(undefined);
    setOpenSourceId(null);
  };
  const openFileDetail = (activityId: string) => {
    const current = ++detailGeneration.current;
    detailAbort.current?.abort();
    const controller = new AbortController();
    detailAbort.current = controller;
    setFileDetail(null);
    setFileEvidence([]);
    setFileEvidenceTotal(0);
    setFileEvidencePage(1);
    setFileEvidenceKind("sources");
    setFileEvidenceError(undefined);
    setOpenSourceId(null);
    getFileActivityCase(activityId, controller.signal).then(({ data }) => {
      if (current !== detailGeneration.current || controller.signal.aborted) return;
      if (data.activity_id !== activityId) return;
      setFileDetail(data);
    }).catch((error: { status?: number; name?: string }) => {
      if (current !== detailGeneration.current || controller.signal.aborted || error?.name === "CanceledError") return;
      setFileEvidenceError(error?.status === 403 || error?.status === 404 ? "当前账号无权查看该案件证据" : "文件活动证据暂时不可用");
    });
  };
  const loadFileEvidence = (
    detail: FileActivityCase,
    kind: "observations" | "sources" | "objects" | "writers",
    page: number,
  ) => {
    const current = detailGeneration.current;
    const activityId = detail.activity_id;
    const version = detail.publication_version;
    const deviceId = detail.device_id;
    detailAbort.current?.abort();
    const controller = new AbortController();
    detailAbort.current = controller;
    setFileEvidenceError(undefined);
    getFileActivityEvidence(activityId, kind, version, page, controller.signal).then(({ data }) => {
      if (current !== detailGeneration.current || controller.signal.aborted) return;
      if (data.activity_id !== activityId || data.publication_version !== version) return;
      if (data.device_id && data.device_id !== deviceId) return;
      const records = (data.records ?? data.items.map(item => (
        typeof item === "string" ? { id: item, source_object_id: item } : item as FileActivityEvidenceRecord
      )));
      setFileEvidenceKind(kind);
      setFileEvidencePage(data.page ?? page);
      setFileEvidenceTotal(data.total ?? records.length);
      setFileEvidence(currentItems => page > 1 ? [...currentItems, ...records] : records);
      if (data.incomplete) setFileEvidenceError("该版本成员无法完整恢复，请重新读取案件");
    }).catch((error: { status?: number; name?: string }) => {
      if (current !== detailGeneration.current || controller.signal.aborted || error?.name === "CanceledError") return;
      setFileEvidenceError(error?.status === 409 ? "文件活动证据版本已变化，请重新读取" : error?.status === 403 || error?.status === 404 ? "当前账号无权查看该案件证据" : "续查来源失败");
    });
  };
  const options = (values: Record<string, string>) => Object.entries(values).map(([value, label]) => ({ value, label }));
  return (
    <Card title="调查工作台">
      <AuditSourcePanel />
      <Typography.Paragraph type="secondary">
        共 {total + crossTotal + alertTotal} 项 · 端侧 {total} · 跨域 {crossTotal}
        {crossTotal === 0 ? " · 当前无法判断成功外传" : ""} · 单事件 {alertTotal}
        {fileActivityOpen ? ` · 文件线索 ${fileActivityTotal}` : ""}
        {pendingTotal ? ` · 待核关联 ${pendingTotal}` : ""}。按升级、超时和优先值排序，已办结案件排在最后。
      </Typography.Paragraph>
      {eventId && <Tag closable onClose={() => { setSearch({}); setPage(1); }}>关联事件 {eventId}</Tag>}
      <Form layout="inline" style={{ gap: 8, marginBottom: 16 }}
        initialValues={initialFormValues}
        onValuesChange={() => { generation.current++; setEdited(true); }}
        onFinish={values => {
          const next = Object.fromEntries(Object.entries(values)
            .map(([key, value]) => [key, typeof value === "string" ? value.trim() : value])
            .filter(([, value]) => Boolean(value))) as QueueFilters;
          for (const key of ["since", "until"] as const) {
            if (next[key]) next[key] = new Date(next[key]).toISOString();
          }
          const params: Record<string, string> = {};
          if (eventId) params.event_id = eventId;
          for (const key of URL_FILTER_KEYS) {
            const val = next[key];
            if (typeof val === "string" && val) params[key] = val;
          }
          if (next.overdue) params.overdue = "1";
          setSearch(params, { replace: true });
          setEdited(false); setFilters({ ...next, priority: true }); setPage(1); setPendingPage(1);
        }}
        onReset={() => { setEdited(false); setSearch({}, { replace: true }); setFilters({ priority: true }); setPage(1); setPendingPage(1); }}>
        {Object.entries({ device: "设备", account: "业务账号", rule: "规则或关系码",
          asset: "资产分类、别名或路径", investigator: "调查人" }).map(([name, label]) =>
          <Form.Item key={name} name={name}><Input style={{ width: 150 }} allowClear
            placeholder={label} aria-label={label} maxLength={name === "asset" ? 512 : name === "investigator" ? 256 : 128} /></Form.Item>)}
        <Form.Item name="risk"><Select allowClear style={{ width: 112 }} placeholder="优先级" options={options(riskText)} /></Form.Item>
        <Form.Item name="state"><Select allowClear style={{ width: 136 }} placeholder="调查进度" options={options(statusText)} /></Form.Item>
        <Form.Item name="since" label="从"><Input type="datetime-local" /></Form.Item>
        <Form.Item name="until" label="至"><Input type="datetime-local" /></Form.Item>
        <Form.Item name="overdue" valuePropName="checked"><Checkbox>只看超时</Checkbox></Form.Item>
        <Space wrap><Button htmlType="submit" type="primary">筛选</Button><Button htmlType="reset">重置</Button>
          <Button onClick={refresh}>刷新</Button>
          <Button loading={exporting} disabled={edited || loading || !queue.length} onClick={() => void exportPage()}>导出本页</Button>
          {edited && <Typography.Text type="secondary">筛选条件有改动，请先应用筛选。</Typography.Text>}
        </Space>
      </Form>
      {exportWarning && <Alert type="warning" showIcon closable onClose={() => setExportWarning(false)}
        message="导出已取消，列表内容或授权可能已变化。请核对刷新后的结果再导出。" />}
      {failed && <Alert type="error" showIcon message="案件列表加载失败"
        description="队列可能已过期或授权范围已变化，请重新读取首页。"
        action={<Button onClick={refresh}>重新加载</Button>} />}
      {changed && <Alert type="info" showIcon message="有新增、升级或进度变化，当前保留原翻页顺序"
        action={<Button onClick={refresh}>查看最新排序</Button>} />}
      {active && <Modal open title={active.title} footer={null} onCancel={() => setActive(undefined)}>
          <EventReferences
            ids={[...new Set([active.event_id, ...(active.stages ?? []).map(stage => stage.event_id)])]}
            backTo={backState.backTo}
            backLabel={backState.backLabel}
          />
          {active.readonly_review && <Alert type="info" showIcon
            message={`AI 只读研判：${active.readonly_review.status_label ?? active.readonly_review.status}`}
            description={`尝试 ${active.readonly_review.attempt_count} 次 · 代表来源 ${active.readonly_review.arrived ?? 0}/${active.readonly_review.expected ?? 0} · 不产生处置`} />}
          {(active.stages ?? []).length > 1 && <>
            <Typography.Paragraph>同一办理义务包含 {active.stages!.length} 个阶段，可分别打开原告警。</Typography.Paragraph>
            {active.stages!.map(stage => <div key={stage.event_id}>
              <Typography.Link onClick={() => navigate(`/events/${encodeURIComponent(stage.event_id)}`, { state: backState })}>
                {stage.severity} · {stage.rule_id || stage.title}
              </Typography.Link>
            </div>)}
            <Button onClick={() => {
              const reason = "阶段证据需要分开办理";
              void splitAlertTask(active.incident_id, reason).then(() => { setActive(undefined); refresh(); });
            }}>拆分主任务</Button>
          </>}
          <IncidentWorkPanel key={active.incident_id} id={active.incident_id}
            version={active.publication_version} task={active.work} reload={refresh} />
      </Modal>}
      <Table<Row> rowKey="incident_id" columns={columns} dataSource={queue}
        scroll={{ x: 1040 }}
        pagination={{ current: page, pageSize: 20, showSizeChanger: false,
          total: total + crossTotal + alertTotal, onChange: setPage }}
        locale={{ emptyText: loading ? "正在读取调查队列" : failed ? "案件列表加载失败" : "当前没有待调查案件" }} />
      <Button loading={fileActivityLoading} onClick={() => { setFileSnapshot(undefined); void loadFileActivity(1, undefined); }}>
        查看文件活动案件
      </Button>
      {fileEvidenceError && !fileDetail && <Alert type="warning" showIcon message={fileEvidenceError} />}
      {fileActivityOpen && <Card
        size="small" title={`文件活动案件 · ${fileActivityTotal}`} style={{ marginTop: 16 }}>
        <Typography.Paragraph type="secondary">
          文件表只使用设备、时间、目录、风险、写者和撤回状态。规则、账号、调查人不作用于本表。
          当前范围：{filters.device || "授权内全部设备"} · {fileDirectory || "全部目录"} · {fileRisk || "全部风险"} · {fileWriter || "全部写者"} · {fileState || "全部状态"}
        </Typography.Paragraph>
        <Space wrap style={{ marginBottom: 12 }}>
          <Input aria-label="文件目录" placeholder="目录" value={fileDirectory} onChange={event => setFileDirectory(event.target.value)} style={{ width: 220 }} />
          <Select allowClear aria-label="文件风险" placeholder="风险" style={{ width: 120 }} value={fileRisk} onChange={setFileRisk}
            options={[{ value: "critical", label: "紧急" }, { value: "high", label: "高" }, { value: "medium", label: "中" }, { value: "low", label: "低" }]} />
          <Select allowClear aria-label="写者归因" placeholder="写者" style={{ width: 120 }} value={fileWriter} onChange={setFileWriter}
            options={[{ value: "unknown", label: "未知" }, { value: "pid_only", label: "仅 PID" }, { value: "candidate", label: "候选" }, { value: "confirmed", label: "已确认" }, { value: "conflict", label: "冲突" }]} />
          <Select aria-label="文件状态" style={{ width: 120 }} value={fileState} onChange={setFileState}
            options={[{ value: "active", label: "当前" }, { value: "withdrawn", label: "已撤回" }]} />
        </Space>
        {fileActivityStatus === "loading" && <Alert type="info" showIcon message="正在读取文件活动案件" />}
        {fileActivityStatus === "failed" && <Alert type="warning" showIcon message="文件活动案件暂时不可用" description="主调查队列不受影响，请稍后重试。" action={<Button size="small" onClick={() => void loadFileActivity(fileActivityPage, fileSnapshot)}>重试</Button>} />}
        {fileActivityStatus === "forbidden" && <Alert type="warning" showIcon message="当前账号无权查看该范围的文件活动" />}
        {fileActivityStatus === "stale" && <Alert type="warning" showIcon message="文件活动证据版本已变化，请重新读取" />}
        {fileActivityStatus === "empty" && <Alert type="info" showIcon message="当前筛选范围没有文件活动案件" />}
        {fileActivityStatus === "ready" && <>
          {(fileDirectoryGroups.length ? fileDirectoryGroups.filter(group => group.case_count > 1) : []).map(group => (
            <Typography.Paragraph key={`${group.device_id}|${group.directory}`} type="secondary">
              {group.device_id} · {group.directory} · 重复 {group.case_count} 窗 ·
              首次 {formatWhen(group.first_seen)} · 最近 {formatWhen(group.last_seen)} ·
              趋势 {group.trend}{group.anomaly ? " · 有异常变化" : ""} ·
              明细仍可在下表展开，不豁免该目录。
            </Typography.Paragraph>
          ))}
          {!fileDirectoryGroups.length && Object.values(fileActivity.reduce<Record<string, FileActivityCase[]>>((groups, row) => {
            const key = `${row.device_id}|${row.directory}`;
            (groups[key] ??= []).push(row);
            return groups;
          }, {})).filter(rows => rows.length > 1 && rows.every(row =>
            (row.assessment?.detected_level ?? "low") === "low")).map(rows => (
            <Typography.Paragraph key={`${rows[0].device_id}|${rows[0].directory}`} type="secondary">
              {rows[0].device_id} · {rows[0].directory} · 重复低风险 {rows.length} 窗 ·
              首次 {formatWhen(rows.map(row => row.first_seen).sort()[0])} ·
              最近 {formatWhen(rows.map(row => row.last_seen).sort()[rows.length - 1])} ·
              明细仍可在下表展开，不豁免该目录。
            </Typography.Paragraph>
          ))}
          <Table<FileActivityCase> rowKey="activity_id" columns={fileActivityColumns}
          dataSource={fileActivity} pagination={{ current: fileActivityPage, pageSize: 20, total: fileActivityTotal, showSizeChanger: false,
            onChange: page => void loadFileActivity(page, fileSnapshot) }}
          scroll={{ x: 1200 }} />
        </>}
      </Card>}
      {fileDetail && <Modal open title={fileDetail.directory} width="min(640px, calc(100vw - 24px))" styles={{ body: { overflowWrap: "anywhere" } }} footer={null} onCancel={closeFileDetail}>
        <div>设备 {fileDetail.device_id} · 版本 {fileDetail.publication_version}</div>
        <div>检测等级 {fileDetail.assessment?.detected_level ?? "未分级"} · 写者 {fileDetail.writer?.strength ?? "未知"}</div>
        <div>
          观察完整 {fileDetail.observation_count} · 预览 {fileDetail.observation_ids.length}
          {" · "}对象完整 {fileDetail.object_count} · 预览 {fileDetail.object_ids.length}
          {" · "}来源完整 {fileDetail.source_object_count ?? fileDetail.truncation?.sources?.total ?? fileDetail.source_object_ids.length}
          {" · "}预览 {fileDetail.source_object_ids.length}
          {fileDetail.evidence_truncated ? " · 摘要已截断，完整成员见续查" : ""}
        </div>
        {(fileDetail.assessment?.detected_level === "critical" || fileDetail.assessment?.detected_level === "high") &&
          <Alert type="info" showIcon message="高风险文件窗口请回到主调查队列办理同一告警，不另建一份义务。" />}
        {(fileDetail.security_event_ids ?? []).map(eventId => (
          <div key={eventId}>
            <Button type="link" onClick={() => navigate(`/events/${encodeURIComponent(eventId)}`)}>打开告警 {eventId}</Button>
            <Button type="link" onClick={() => { setSearch({ event_id: eventId }); setPage(1); closeFileDetail(); }}>在调查队列中定位</Button>
          </div>
        ))}
        <Space wrap>
          <Button onClick={() => loadFileEvidence(fileDetail, "sources", 1)}>续查来源</Button>
          <Button onClick={() => loadFileEvidence(fileDetail, "observations", 1)}>续查观察</Button>
          <Button onClick={() => loadFileEvidence(fileDetail, "objects", 1)}>续查对象</Button>
          <Button onClick={() => loadFileEvidence(fileDetail, "writers", 1)}>续查写者</Button>
        </Space>
        {fileEvidenceError && <Alert type="warning" showIcon message={fileEvidenceError} />}
        {fileEvidence.length > 0 && <div>
          已加载 {fileEvidence.length} / 完整 {fileEvidenceTotal} · 第 {fileEvidencePage} 页
        </div>}
        {fileEvidence.map(item => {
          const key = String(item.id ?? item.source_object_id ?? item.observation_id ?? item.object_id);
          const sourceId = item.source_record_id;
          return <div key={`${fileEvidenceKind}-${key}`}>
            {key}
            {sourceId && <Button type="link" size="small" onClick={() => setOpenSourceId(sourceId)}>打开原始详情</Button>}
          </div>;
        })}
        {fileEvidence.length < fileEvidenceTotal &&
          <Button onClick={() => loadFileEvidence(fileDetail, fileEvidenceKind, fileEvidencePage + 1)}>下一页</Button>}
        {openSourceId && <Modal open footer={null} width="min(1150px, 95vw)" onCancel={() => setOpenSourceId(null)} title="来源记录">
          <ProbeTimelinePanel key={openSourceId} sourceRecordId={openSourceId} />
        </Modal>}
      </Modal>}
      {pending.length > 0 && (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 16 }}
          message={`待核关联 · ${pendingTotal} 个批次，尚未成立案件`}
          description={pending.map((note) => (
            <PendingActivity key={note.note_id} note={note} />
          ))}
        />
      )}
      {pendingTotal > 0 && (
        <Space wrap style={{ marginTop: 8 }}>
          <Typography.Text type="secondary">尚未成立案件 · 独立分页</Typography.Text>
          <Button disabled={pendingPage <= 1} onClick={() => setPendingPage(value => value - 1)}>上一页待核</Button>
          <Button disabled={pendingPage * 20 >= pendingTotal} onClick={() => setPendingPage(value => value + 1)}>下一页待核</Button>
        </Space>
      )}
    </Card>
  );
}

// 只有主动查看才取历史，归档结果与当前模型确认状态独立。
export function IncidentHistory({ incidentId }: { incidentId: string }) {
  const [page, setPage] = useState<{ before: number | null; history: IncidentRevision[] } | null>(null);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const sequence = useRef(0);
  useEffect(() => () => { sequence.current++; }, []);
  const accessLost = () => {
    sequence.current++;
    setPage(null);
    setLoading(false);
    setFailed(true);
  };
  const collapse = () => {
    sequence.current++;
    setPage(null);
    setLoading(false);
    setFailed(false);
  };
  const load = (before?: number) => {
    const token = ++sequence.current;
    setFailed(false);
    setLoading(true);
    listIncidentRevisions(incidentId, before)
      .then(({ data }) => {
        if (token === sequence.current) setPage(data);
      })
      .catch(() => {
        if (token === sequence.current) {
          setPage(null);
          setFailed(true);
        }
      })
      .finally(() => {
        if (token === sequence.current) setLoading(false);
      });
  };

  return (
    <div style={{ marginTop: 16 }}>
      <Button loading={loading} onClick={() => page ? collapse() : load()}>
        {page ? "收起历史版本" : "查看历史版本"}
      </Button>
      {failed && <Alert type="warning" message="历史版本暂不可用" />}
      {page && (
        <Card size="small" title="历史版本 · 仅供追溯，不能用于处置">
          {!page.history.length && <Typography.Text>没有可见的历史版本</Typography.Text>}
          {page.history.map((item) => (
            <div key={item.revision} style={{ marginBlock: 12 }}>
              版本 {item.revision} · {item.reason === "withdrawn" ? "已撤回" : "已替代"}
              {" · "}{new Date(item.retired_at).toLocaleString()} · 观察 {item.observation_ids.length} 条
              {item.work_state && ` · 人工调查 ${statusText[item.work_state]}`}
              {item.work_state && <WorkHistory key={`${incidentId}-${item.revision}`} id={incidentId} version={item.revision} archived onAccessLost={accessLost} />}
              {item.review_conclusion && ` · 历史研判 ${conclusionLabel[item.review_conclusion] ?? item.review_conclusion}`}
              {item.risk_score != null && <details>
                <summary>查看原判依据 · {riskText[item.risk_level ?? ""] ?? "未分级"} {item.risk_score} 分</summary>
                <div>{item.risk_reasons?.map(key => riskReasons[key] ?? key).join("、")}</div>
                {item.risk_reasons?.includes("privilege_granted") && !item.baseline_state?.privilege_check &&
                  <div>旧版评分仅记录授予，未核实读取时效力或实际使用。</div>}
                {item.last_review && <div>末次操作人 {item.last_review.actor} · {item.last_review.reason}</div>}
                {item.baseline_state?.scored_observation_ids?.length && <div>
                  原评分引用 {item.baseline_state.scored_observation_ids.join(" → ")}
                  {" · "}历史读取样本 {item.baseline_state.read_samples ?? 0}
                </div>}
                {!!item.unavailable_candidate_ids?.length && <Alert type="warning"
                  message={`旧版缺少 ${item.unavailable_candidate_ids.length} 条候选依据，无法还原`} />}
                {Object.entries(item.candidate_evidence ?? {}).map(([id, evidence]) => (
                  <div key={id} style={{ marginBlock: 8, overflowWrap: "anywhere" }}>
                    <strong>{evidence.rule_id} v{evidence.rule_version}</strong>
                    {" · "}执行策略 {evidence.execution_policy?.version ?? "未记录"} · {id}
                    <div>有序引用 {evidence.ordered_steps.map(r =>
                      `${r.observation_id}@${r.source_revision ?? "?"}`).join(" → ")}</div>
                    {evidence.ordered_steps.map(step => step.privilege_check &&
                      <PrivilegeEvidence key={step.observation_id} check={step.privilege_check} />)}
                    {!!evidence.trigger_refs.length && <div>最早触发 {evidence.trigger_refs.map(r =>
                      `${r.observation_id}@${r.source_revision}`).join(" → ")}</div>}
                  </div>
                ))}
              </details>}
            </div>
          ))}
          {page.before !== null && (
            <Button loading={loading} onClick={() => load(page.before ?? undefined)}>更早版本</Button>
          )}
        </Card>
      )}
    </div>
  );
}

function ModelReview({ incidentId, version, refresh }: {
  incidentId: string;
  version?: string;
  refresh: () => void;
}) {
  const [state, setState] = useState<IncidentModelReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [failed, setFailed] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    setFailed("");
    getIncidentModelReview(incidentId)
      .then((response) => {
        if (!controller.signal.aborted) setState(response.data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed("研判准入暂不可用");
      });
    return () => controller.abort();
  }, [incidentId]);

  if (failed) {
    return <Alert type="warning" showIcon message={failed} action={<Button onClick={refresh}>刷新案件</Button>} />;
  }
  if (!state) return null;
  if (state.reason === "evidence_changed" || (state.eligible && (
    !version || state.case_version !== version ||
    (state.review && (state.review.case_version !== version || state.review.evidence_fingerprint !== state.fingerprint))
  ))) {
    return <Alert type="warning" showIcon message="证据版本已变化，请刷新后再确认"
      action={<Button onClick={refresh}>刷新案件</Button>} />;
  }
  if (!state.eligible) {
    return (
      <Alert
        type="warning"
        showIcon
        message="不能调用模型"
        description={admissionLabel[state.reason ?? ""] ?? state.reason}
      />
    );
  }
  return (
    <>
      {state.network === "connect_unverified" && (
        <Alert type="info" showIcon message="外联未证实。模型输入使用 connect_unverified，不会写成数据外传。" />
      )}
      {state.review && (
        <Typography.Paragraph>
          模型 {state.review.model_name} · {conclusionLabel[state.review.conclusion] ?? state.review.conclusion}
          · 引用步骤 {state.review.references.join("、")}
        </Typography.Paragraph>
      )}
      {state.can_confirm && state.fingerprint && state.case_version && (
        <Button type="primary" onClick={() => setConfirming(true)}>研判</Button>
      )}
      <Modal
        title="确认调用模型"
        open={confirming}
        okText="确认研判"
        cancelText="取消"
        onCancel={() => setConfirming(false)}
        onOk={() => {
          setConfirming(false);
          if (!state.fingerprint || !state.case_version) return;
          confirmIncidentModelReview(incidentId, state.fingerprint, state.case_version)
            .then(() => refresh())
            .catch(() => setFailed("研判未保存。请刷新后确认证据和权限是否变化。"));
        }}
      >
        只发送步骤序号、动作类别、相对时间、主体强度、缺失步骤和外联枚举。不发送路径、设备、地址或原始日志，也不生成处置。
      </Modal>
    </>
  );
}

export function IncidentTimeline({ incidentId }: { incidentId: string }) {
  const [detail, setDetail] = useState<Awaited<ReturnType<typeof getIncident>>["data"] | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    setDetail(null);
    getIncident(incidentId)
      .then((response) => {
        if (!controller.signal.aborted) setDetail(response.data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => controller.abort();
  }, [incidentId, attempt]);
  if (failed) {
    return <>
      <Alert type="error" showIcon message="当前案件不可用，请核对证据状态与访问权限"
        action={<Button size="small" onClick={() => setAttempt((value) => value + 1)}>重试</Button>} />
      <IncidentHistory key={incidentId} incidentId={incidentId} />
    </>;
  }
  if (!detail || detail.incident_id !== incidentId) return <Alert type="info" message="正在读取案件" />;
  return (
    <Card title={detail.title}>
      <Typography.Paragraph>
        {detail.publication_version ? `版本 ${detail.publication_version} · ` : ""}
        {detail.device_id} · {strengthLabel[detail.evidence_strength] ?? detail.evidence_strength}
        {detail.missing_steps.length ? ` · 缺失 ${detail.missing_steps.join("，")}` : ""}
      </Typography.Paragraph>
      <IncidentWorkPanel id={incidentId} version={detail.publication_version} task={detail.work}
        reload={() => setAttempt(v => v + 1)} />
      <Table
        rowKey={(row) => `${row.relation}-${row.source_id ?? row.detail}`}
        pagination={false}
        dataSource={detail.timeline}
        columns={[
          { title: "时间", dataIndex: "observed_at", render: (value: string | null) => value ? new Date(value).toLocaleString() : "—" },
          { title: "动作", dataIndex: "action", render: (value: string | null) => value ?? "—" },
          { title: "对象", dataIndex: "object_path" },
          { title: "主体强度", dataIndex: "subject_strength", render: (value: string | null) => value ?? "—" },
          { title: "关系", dataIndex: "relation" },
          { title: "说明", dataIndex: "detail", render: (value, row) => <>
            {value ?? "—"}
            {row.relation_code === "execution" && <>
              <div>{row.identity_status === "independent" ? "进程身份已独立核验" : "仅关联进程代次，处置需独立核验"}</div>
              <div>{row.object_status === "same_version" ? "已核对文件对象版本" : "路径关联，文件版本待核"}</div>
            </>}
            {row.attributed_at && <div>归属补证 {new Date(row.attributed_at).toLocaleString()} · {row.attribution_id}</div>}
          </> },
        ]}
      />
      <Typography.Paragraph style={{ marginTop: 16 }}>
        原始来源：{detail.source_object_ids.join("，") || "无"}
      </Typography.Paragraph>
      <Typography.Paragraph>
        检测候选：{detail.candidate_ids.join("，") || "无"}
      </Typography.Paragraph>
      <EventReferences ids={detail.security_event_ids} />
      <Typography.Paragraph>
        {detail.security_event_ids.length ? null : "安全事件引用为空"}
      </Typography.Paragraph>
      <MappingContext items={detail.context_alerts} limited={detail.context_limited} />
      <ModelReview key={detail.case_version ?? incidentId} incidentId={incidentId}
        version={detail.case_version} refresh={() => setAttempt((value) => value + 1)} />
      <IncidentHistory key={incidentId} incidentId={incidentId} />
    </Card>
  );
}

export function PendingActivity({ note }: { note: PendingCorrelation }) {
  const [page, setPage] = useState(0);
  const [sources, setSources] = useState<PendingSources | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    setSources(null);
    setFailed(false);
    if (page) {
      getPendingSources(note.note_id, page)
        .then(({ data }) => { if (active) setSources(data); })
        .catch(() => { if (active) setFailed(true); });
    }
    return () => { active = false; };
  }, [note.note_id, page]);
  if (!note.reason_counts) return <div>
    {note.device_id} · {note.file_path} · {reasonLabel[note.reason] ?? note.reason} · 来源 {note.observation_ids.join("，")}
  </div>;
  return <article style={{ marginBlock: 12, overflowWrap: "anywhere" }}>
    <strong>{note.device_id} · {note.activity === "exec" ? "执行线索" : "目录写入"} · {note.file_path}</strong>
    <div>{note.first_seen && new Date(note.first_seen).toLocaleString()} 至 {note.last_seen && new Date(note.last_seen).toLocaleString()}
      {" · "}启动 {note.boot_id || "未知"}</div>
    <div>观察 {note.observation_count} 条 · 识别对象 {note.distinct_objects} 个 · {admissionLabel[note.admission_reason]}</div>
    {Object.entries(note.reason_counts).map(([reason, count]) =>
      <span key={reason}>{reasonLabel[reason] ?? reason} {count}{" "}</span>)}
    <Button size="small" onClick={() => setPage(page ? 0 : 1)}>{page ? "收起来源" : "查看全部来源"}</Button>
    {page > 0 && (failed ? <div>来源已撤回、无权限或暂不可用</div> : !sources ? <div>正在核对来源…</div> :
      <div>
        {sources.items.map(item => <div key={item.observation_id}>
          {new Date(item.observed_at).toLocaleString()} · {item.file_path} · {reasonLabel[item.reason] ?? item.reason}
          {" · "}来源 {item.source_object_id} · 观察 {item.observation_id}
        </div>)}
        <Button disabled={page <= 1} onClick={() => setPage(page - 1)}>上一页</Button>
        {page} / {Math.ceil(sources.total / 32)}
        <Button disabled={page * 32 >= sources.total} onClick={() => setPage(page + 1)}>下一页</Button>
      </div>)}
  </article>;
}
