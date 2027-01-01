import IncidentModelReviewPanel from "../components/IncidentModelReviewPanel";
import IncidentWorkPanel, { EventReferences, WorkHistory, WorkStatus } from "../components/IncidentWorkPanel";
import MappingContext from "../components/event/MappingContext";
import { formatWhen } from "../utils/formatWhen";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Alert, Button, Card, Checkbox, Form, Input, Select, Space, Table, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import {
  riskText, riskReasons, statusText, admissionLabel, conclusionLabel,
  getIncident,
  listIncidents,
  getPendingSources,
  type PendingSources,
  type QueueFilters,
  listIncidentRevisions,
  type IncidentRevision,
  type CrossDomainCase,
  type IncidentSummary,
  type PendingCorrelation,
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
  audit_open_candidate: "Audit 可写打开，写者待核",
  fd_candidate: "只有 FD 写者候选",
  live_lookup: "只有 live_lookup",
  exec_attempt_only: "执行尝试或失败，未证实成功",
  identity_conflict: "执行身份冲突",
  missing_generation: "缺少可信进程代次",
};

export default function IncidentListPage() {
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [pending, setPending] = useState<PendingCorrelation[]>([]);
  const [crossDomain, setCrossDomain] = useState<CrossDomainCase[]>([]);
  const [failed, setFailed] = useState(false);
  const [order, setOrder] = useState<string[]>([]);
  const [search, setSearch] = useSearchParams();
  const eventId = search.get("event_id") ?? undefined;
  const [filters, setFilters] = useState<QueueFilters>({ priority: true });
  const [page, setPage] = useState(1);
  const [attempt, setAttempt] = useState(0);
  const [total, setTotal] = useState(0);
  const [pendingTotal, setPendingTotal] = useState(0);
  const [crossTotal, setCrossTotal] = useState(0);
  const snapshot = useRef<string | undefined>(undefined);
  const [changed, setChanged] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    // 换页或撤权后失败时，不沿用上一次响应中的设备线索和计数。
    setFailed(false);
    setIncidents([]);
    setPending([]);
    setCrossDomain([]);
    setTotal(0);
    setPendingTotal(0);
    setCrossTotal(0);
    if (page === 1) snapshot.current = undefined;
    const params = {
      ...filters,
      ...(eventId ? { event_id: eventId } : {}),
      ...(snapshot.current ? { queue_snapshot: snapshot.current } : {}),
    };
    listIncidents(undefined, page, 20, params)
      .then((response) => {
        if (!controller.signal.aborted) {
          setFailed(false);
          snapshot.current = response.data.queue_snapshot ?? undefined;
          setChanged(Boolean(response.data.queue_changed));
          setOrder(response.data.queue_order ?? []);
          setIncidents(response.data.incidents);
          setPending(response.data.pending);
          setCrossDomain(response.data.cross_domain ?? []);
          setTotal(response.data.incident_total ?? response.data.incidents.length);
          setPendingTotal(response.data.pending_total ?? response.data.pending.length);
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
    return () => controller.abort();
  }, [page, attempt, filters, eventId]);

  type Row = IncidentSummary | CrossDomainCase;
  const queue: Row[] = [...incidents, ...crossDomain];
  const positions = new Map(order.map((id, index) => [id, index]));
  queue.sort((a, b) => (positions.get(a.incident_id) ?? 0) - (positions.get(b.incident_id) ?? 0));
  const columns: ColumnsType<Row> = [
    { title: "优先级", render: (_, row) => {
      const level = row.work?.risk_level ?? ("risk_level" in row ? row.risk_level : undefined);
      const score = row.work?.risk_score ?? ("risk_score" in row ? row.risk_score : undefined);
      return level ? <Tag color={level === "critical" ? "red" : level === "high" ? "orange" : "blue"}>
        {riskText[level]} · {score}</Tag> : "待评估";
    } },
    { title: "案件与规则", render: (_, row) => <>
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
    { title: "证据与缺口", render: (_, row) => "account_id" in row ? <>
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
  const options = (values: Record<string, string>) => Object.entries(values).map(([value, label]) => ({ value, label }));
  return (
    <Card title="调查工作台">
      <Typography.Paragraph type="secondary">
        共 {total + crossTotal} 案 · 端侧 {total} · 跨域 {crossTotal}。按升级、超时和风险排序，已办结案件排在最后。
      </Typography.Paragraph>
      {eventId && <Tag closable onClose={() => { setSearch({}); setPage(1); }}>关联事件 {eventId}</Tag>}
      <Form layout="inline" style={{ gap: 8, marginBottom: 16 }}
        onFinish={values => {
          const next = Object.fromEntries(Object.entries(values).filter(([, value]) => Boolean(value))) as QueueFilters;
          for (const key of ["since", "until"] as const) {
            if (next[key]) next[key] = new Date(next[key]).toISOString();
          }
          setFilters({ ...next, priority: true }); setPage(1);
        }}
        onReset={() => { setSearch({}); setFilters({ priority: true }); setPage(1); }}>
        {Object.entries({ device: "设备", account: "业务账号", rule: "规则或关系码",
          asset: "资产分类或路径", investigator: "调查人" }).map(([name, label]) =>
          <Form.Item key={name} name={name}><Input style={{ width: 150 }} allowClear
            placeholder={label} aria-label={label} maxLength={name === "asset" ? 512 : name === "investigator" ? 256 : 128} /></Form.Item>)}
        <Form.Item name="risk"><Select allowClear style={{ width: 112 }} placeholder="优先级" options={options(riskText)} /></Form.Item>
        <Form.Item name="state"><Select allowClear style={{ width: 136 }} placeholder="调查进度" options={options(statusText)} /></Form.Item>
        <Form.Item name="since" label="从"><Input type="datetime-local" /></Form.Item>
        <Form.Item name="until" label="至"><Input type="datetime-local" /></Form.Item>
        <Form.Item name="overdue" valuePropName="checked"><Checkbox>只看超时</Checkbox></Form.Item>
        <Space><Button htmlType="submit" type="primary">筛选</Button><Button htmlType="reset">重置</Button>
          <Button onClick={() => setAttempt(v => v + 1)}>刷新</Button></Space>
      </Form>
      {failed && <Alert type="error" showIcon message="案件列表加载失败"
        action={<Button onClick={() => setAttempt((value) => value + 1)}>重新加载</Button>} />}
      {changed && <Alert type="warning" showIcon message="调查队列内容已变化，当前页仍按打开时的顺序显示" />}
      <Table<Row> rowKey="incident_id" columns={columns} dataSource={queue}
        scroll={{ x: 1040 }}
        pagination={{ current: page, pageSize: 20, showSizeChanger: false,
          total: Math.max(total + crossTotal, pendingTotal), onChange: setPage }}
        locale={{ emptyText: "当前没有待调查案件" }} />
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
    </Card>
  );
}

const revisionCauses: Record<string, string> = {
  no_current_match: "当前证据不再满足规则",
  risk_policy: "评分策略变更",
  rules: "关联规则变更",
  evidence: "证据引用变更",
  selection: "计分证据变更",
  risk: "风险分或评分依据变更",
  evidence_contract: "证据契约变更",
};

function archivedLabels(labels: Record<string, string>, codes?: string[]) {
  return codes?.map(code => Object.prototype.hasOwnProperty.call(labels, code) ? labels[code] : code)
    .join("、") || "未记录";
}

function RevisionRisk({ item }: { item: IncidentRevision }) {
  // 历史等级和分值各自按归档展示，不用当前策略倒推旧结论。
  const summary = [
    item.risk_level && archivedLabels(riskText, [item.risk_level]),
    item.risk_score != null && `${item.risk_score} 分`,
  ].filter(Boolean).join(" · ");
  return <>
    <div>原风险 {summary || "未记录"}
      {item.policy_version != null && ` · 评分策略 v${item.policy_version}`}
    </div>
    <div>原评分依据 {archivedLabels(riskReasons, item.risk_reasons)}</div>
    <div>变更原因 {archivedLabels(revisionCauses, item.revision_causes)}</div>
  </>;
}

// 切换案号时立即丢弃上个案件的归档、分页游标和进行中的请求。
export function IncidentHistory({ incidentId }: { incidentId: string }) {
  return <RevisionPanel key={incidentId} incidentId={incidentId} />;
}

function RevisionPanel({ incidentId }: { incidentId: string }) {
  const [page, setPage] = useState<{ before: number | null; history: IncidentRevision[] } | null>(null);
  const [query, setQuery] = useState<{ before?: number } | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!query) return;
    const controller = new AbortController();
    listIncidentRevisions(incidentId, query.before, controller.signal)
      .then(({ data }) => {
        if (!controller.signal.aborted) setPage(data);
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        setQuery(null);
        setFailed(true);
      });
    return () => controller.abort();
  }, [incidentId, query]);
  const show = (next: typeof query) => {
    setPage(null);
    setFailed(false);
    setQuery(next);
  };
  const accessLost = () => {
    setPage(null);
    setQuery(null);
    setFailed(true);
  };

  return (
    <div style={{ marginTop: 16 }}>
      <Button aria-expanded={Boolean(query)} onClick={() => show(query ? null : {})}>
        {query ? "收起历史版本" : "查看历史版本"}
      </Button>
      {query && !page && <Typography.Text role="status"> 正在读取历史版本</Typography.Text>}
      {failed && <Alert type="warning" message="历史版本暂不可用" />}
      {page && (
        <Card size="small" title="历史版本 · 仅供追溯，不能用于处置">
          {!page.history.length && <Typography.Text>没有可见的历史版本</Typography.Text>}
          {page.history.map((item) => (
            <Typography.Paragraph key={item.revision}>
              版本 {item.revision} · {item.reason === "withdrawn" ? "已撤回" : "已替代"}
              {" · "}{formatWhen(item.retired_at)}
              {item.observation_ids && ` · 观察 ${item.observation_ids.length} 条`}
              {item.work_state && ` · 人工调查 ${statusText[item.work_state]}`}
              {item.review_conclusion && ` · ${item.review_simulated ? "历史模拟研判" : "历史研判"} ${conclusionLabel[item.review_conclusion] ?? "待人工判断"}`}
              <RevisionRisk item={item} />
              {item.work_state && <WorkHistory id={incidentId} version={item.revision}
                archived onAccessLost={accessLost} />}
            </Typography.Paragraph>
          ))}
          {page.before != null && (
            <Button onClick={() => show({ before: page.before ?? undefined })}>更早版本</Button>
          )}
        </Card>
      )}
    </div>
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
  const reviewUnavailable = useCallback(() => {
    setDetail(null);
    setFailed(true);
  }, []);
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
      <IncidentModelReviewPanel key={`${incidentId}-${detail.case_version}`} incidentId={incidentId}
        version={detail.case_version} publication={detail.publication_version}
        unavailable={reviewUnavailable}
        refresh={() => setAttempt((value) => value + 1)} />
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
