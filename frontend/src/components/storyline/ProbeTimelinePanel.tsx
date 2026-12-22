import { useEffect, useState } from "react";
import { Alert, Button, Card, Empty, Skeleton, Space, Tag, Tree, Typography, theme } from "antd";
import type { TreeDataNode } from "antd";
import { apiClient } from "../../services/apiClient";
import RansomwareEvidence, { type ActivityEvidence } from "./RansomwareEvidence";
import "./ProbeTimelinePanel.css";

export interface TimelineEntry {
  source_event_id: string;
  ransomware?: ActivityEvidence | null;
  source_revision?: number;
  occurred_at: string;
  event_name: string;
  event_type?: string;
  source_layer?: string | null;
  source_domain?: string | null;
  relationship: string;
  matched_dimensions: string[];
  subject_observation: string | null;
  writer_audit_state?: string | null;
  writer_audit_serial?: number | null;
  writer_audit_operation?: string | null;
  writer_open_age_ms?: number | null;
  writer_evidence_id?: string | null;
  boot_id: string | null;
  pid: number | null;
  process_start_ticks: string | null;
  process_identity_trusted?: boolean;
  ppid?: number | null;
  parent_start_ticks?: string | null;
  process_observer_id: string | null;
  process_exec_generation: string | null;
  process_identity_timing: string | null;
  context: Record<string, string>;
  installation_certificate: {
    certificate_status: string;
    certificate_sha256?: string;
  } | null;
  executable_integrity: { fs_verity: string } | null;
  independent_process?: boolean | null;
  signature_evidence?: {
    sampleKey?: string;
    scope: string;
    binding?: string;
    certificate_status?: string;
    certificate_sha256?: string;
    fs_verity?: string;
  }[];
}

export interface Timeline {
  entries: TimelineEntry[];
  limited: boolean;
  limit_reasons?: string[];
  window_seconds: number;
}

const relations = {
  anchor: "当前事件",
  same_execution: "同一执行代次",
  same_process: "同一进程实例",
  parent_child: "父子进程",
  shared_context: "仅共享上下文",
};
const observations = {
  kernel_event: "内核直接观测",
  fd_candidate: "FD 写者候选",
  audit_open_candidate: "Audit 打开者候选",
  proc_snapshot: "procfs 快照",
  unattributed: "未归因",
};
const writerStates = {
  open_candidate: "已观测可写打开，实际写入者待核",
  fd_corroborated: "可写打开与 FD 采样一致，实际写入者待核",
  multiple_candidates: "多个进程竞争，无法指认写者",
  generation_conflict: "进程代次冲突",
  unbound: "文件路径、打开记录或进程代次无法唯一绑定",
  incomplete: "审计时段不完整",
  pending: "等待 Audit 补证",
  no_match: "窗口内无匹配的可写打开",
  insufficient_object: "聚合事件或文件版本不完整",
  budget: "补证队列已满",
  invalid: "审计证据校验失败",
};
const dimensionNames = {
  process_exec: "执行代次", process_instance: "进程实例", parent_process: "父子关系",
  comm: "进程名", exe_path: "可执行路径", bundle_name: "包名", file_path: "文件路径",
  remote_ip: "远端 IP", peer_ip: "对端 IP",
};
const limitNames = {
  process_candidate_limit: "进程身份候选过多",
  context_candidate_limit: "共享上下文候选过多",
  result_limit: "关联记录超过展示上限",
};
const eventNames = {
  PROC_EXEC: "执行程序", PROC_FORK: "创建进程", PROC_EXIT: "进程退出",
  FILE_WRITE: "写入文件", FILE_CREATE: "创建文件", FILE_DELETE: "删除文件",
  FILE_RENAME: "重命名文件", NET_CONNECT: "网络连接", COLLECTOR_GAP: "采集缺口",
};
const layerNames = {
  KERNEL_NETLINK: "内核通知", KERNEL_AUDIT: "内核审计", KERNEL_PROCFS: "进程快照",
  KERNEL_INOTIFY: "文件监控", HISYSEVENT: "系统事件", CES: "公共事件",
};
const certificateStates = {
  digest_confirmed: "安装记录摘要已核对",
  fingerprint_only: "仅有指纹",
  record_mismatch: "记录不一致",
  unavailable: "未取得证书",
};
const verityStates = {
  enabled: "已启用", not_enabled: "未启用", unsupported: "不支持", unavailable: "无法读取",
};

function label(labels: Record<string, string>, key: string, fallback = key) {
  return Object.prototype.hasOwnProperty.call(labels, key) ? labels[key] : fallback;
}

function instanceKey(entry: TimelineEntry) {
  if (!entry.process_identity_trusted || !entry.boot_id || !entry.pid || !entry.process_start_ticks
    || entry.process_identity_timing === "live_lookup"
    || !["kernel_event", "proc_snapshot"].includes(entry.subject_observation ?? "")) return null;
  return `${entry.boot_id}:${entry.pid}:${entry.process_start_ticks}`;
}

function isParent(parent: TimelineEntry, child: TimelineEntry) {
  return parent.pid !== child.pid && parent.pid === child.ppid
    && parent.process_start_ticks === child.parent_start_ticks;
}

function ProcessTree({ anchor, entries }: { anchor: TimelineEntry; entries: TimelineEntry[] }) {
  const key = instanceKey(anchor);
  if (!key) {
    return <Typography.Text type="secondary">
      {!anchor.boot_id
        ? "缺少有效的启动标识，无法跨事件关联。"
        : "当前事件缺少可信的进程身份，无法构建进程树。"}
    </Typography.Text>;
  }

  // 仅显示与锚点直接核对的父子关系。同一 PID 的不同启动时刻不能合并，
  // 多次执行也不能把进程名当作跨代次不变的身份。
  const children = new Map<string, TimelineEntry>();
  let parent: TimelineEntry | undefined;
  let observations = 1;
  for (const entry of entries) {
    const id = instanceKey(entry);
    if (!id || entry.boot_id !== anchor.boot_id) continue;
    if ((entry.relationship === "same_execution" || entry.relationship === "same_process") && id === key) {
      observations++;
    }
    if (entry.relationship !== "parent_child" || !entry.matched_dimensions.includes("parent_process")) continue;
    const above = isParent(entry, anchor);
    const below = isParent(anchor, entry);
    if (above === below) continue;
    if (above) parent = entry;
    else children.set(id, entry);
  }
  function node(entry: TimelineEntry, role: string, branches: TreeDataNode[] = []): TreeDataNode {
    return {
      key: instanceKey(entry)!,
      title: <Space wrap size={[6, 0]}>
        <Tag color={entry === anchor ? "blue" : undefined}>{role}</Tag>
        <strong>{entry.context.comm || entry.context.exe_path || `PID ${entry.pid}`}</strong>
        <Typography.Text type="secondary">
          {entry.context.comm || entry.context.exe_path ? `PID ${entry.pid} · ` : ""}
          启动刻度 {entry.process_start_ticks}
        </Typography.Text>
        {entry === anchor && <span>{observations} 条观测</span>}
      </Space>,
      children: branches,
    };
  }
  const current = node(anchor, "当前进程", [...children.values()].map(child => node(child, "子进程")));
  return (
    <>
      <Tree
        selectable={false}
        showLine={{ showLeafIcon: false }}
        defaultExpandAll
        treeData={[parent ? node(parent, "父进程", [current]) : current]}
      />
      <Typography.Text type="secondary">
        {parent || children.size
          ? "按同次启动中的 PID 和启动刻度核对父子关系，不代表事件间存在因果关系。"
          : "没有可与当前进程核对的父子进程观测。"}
      </Typography.Text>
    </>
  );
}

function SourceEvidence({ entry }: { entry: TimelineEntry }) {
  return (
      <Space direction="vertical" size={2}>
        {entry.source_layer && <span>
          {label(layerNames, entry.source_layer, "探针上报")}{" "}
          <Typography.Text type="secondary">
            {[entry.source_layer, entry.source_domain].filter(Boolean).join(" / ")}
          </Typography.Text>
        </span>}
        <Tag color={["fd_candidate", "audit_open_candidate"].includes(entry.subject_observation ?? "") ? "orange" : undefined}>
          {label(observations, entry.subject_observation ?? "", "主体来源未上报")}
        </Tag>
        {entry.writer_audit_state && (
          <Space direction="vertical" size={1}>
            <span>{label(writerStates, entry.writer_audit_state, "文件审计状态未知")}</span>
            {entry.writer_audit_serial != null && (
              <span>Audit #{entry.writer_audit_serial} · {entry.writer_audit_operation} · 距关闭观测 {entry.writer_open_age_ms} ms</span>
            )}
            {entry.writer_evidence_id && <Typography.Text type="secondary">补证 ID {entry.writer_evidence_id}</Typography.Text>}
          </Space>
        )}
        {entry.process_identity_timing === "live_lookup" && <span>进程身份来自后续查询</span>}
        {entry.independent_process != null && (
          <Tag color={entry.independent_process ? "green" : "orange"}>
            {entry.independent_process ? "进程身份已独立核对" : "进程身份未独立核实，仅供研判"}
          </Tag>
        )}
        {entry.signature_evidence?.map((sample, index) => (
          <Space key={sample.sampleKey ?? index} direction="vertical" size={2}>
            {sample.scope === "executable_path" ? (
              <>
                <span>补充路径观测 · fs-verity {label(verityStates, sample.fs_verity ?? "unavailable")}</span>
                <Typography.Text type="secondary">仅反映采样时的路径状态，未验证已映射文件</Typography.Text>
              </>
            ) : (
              <>
                <span>补充安装证书 · {label(certificateStates, sample.certificate_status ?? "unavailable")}</span>
                <Typography.Text type="secondary">
                  {sample.binding === "install_record" ? "安装身份已核对" : "安装身份未绑定"} · 运行时完整性未验证
                </Typography.Text>
                {sample.certificate_sha256 && (
                  <Typography.Text code copyable>{sample.certificate_sha256}</Typography.Text>
                )}
              </>
            )}
          </Space>
        ))}
        {entry.installation_certificate && (
          <Space direction="vertical" size={2}>
            <span>BMS 安装证书 · {label(certificateStates, entry.installation_certificate.certificate_status)}</span>
            <Typography.Text type="secondary">运行时完整性未验证</Typography.Text>
            {entry.installation_certificate.certificate_sha256 && (
              <Typography.Text code copyable>{entry.installation_certificate.certificate_sha256}</Typography.Text>
            )}
          </Space>
        )}
        {entry.executable_integrity && (
          <span>可执行路径 fs-verity · {label(verityStates, entry.executable_integrity.fs_verity)}</span>
        )}
        <Typography.Text type="secondary">来源 ID：{entry.source_event_id}</Typography.Text>
      </Space>
  );
}

function Observation({ entry, anchor }: { entry: TimelineEntry; anchor?: TimelineEntry }) {
  const { token } = theme.useToken();
  const time = new Date(entry.occurred_at);
  const delta = anchor ? time.getTime() - Date.parse(anchor.occurred_at) : null;
  const weak = entry.relationship === "shared_context";
  const current = entry === anchor;
  const color = current ? token.colorPrimary : weak ? token.colorTextTertiary : token.colorInfo;
  return (
    <tr style={{ borderColor: token.colorSplit, background: current ? token.colorPrimaryBg : undefined }}>
      <td>
        <div className="probe-observation-time" style={{ borderColor: color }}>
          <time dateTime={entry.occurred_at}>
            {time.toLocaleDateString("zh-CN")}{" "}
            <strong>{time.toLocaleTimeString("zh-CN", { hour12: false })}.{String(time.getMilliseconds()).padStart(3, "0")}</strong>
          </time>
          {!current && delta !== null && (
            <Typography.Text type="secondary">
              {delta === 0 ? "与当前事件同时" : `${delta < 0 ? "早" : "晚"} ${Math.abs(delta) / 1000} 秒`}
            </Typography.Text>
          )}
          <Tag color={current ? "blue" : weak ? undefined : "geekblue"}>
            {label(relations, entry.relationship)}
          </Tag>
          {entry.source_revision != null && <Tag>来源修订 {entry.source_revision}</Tag>}
        </div>
      </td>
      <td>
        <Space direction="vertical" size={2}>
          <div>
            <Typography.Text strong>{label(eventNames, entry.event_name, "探针事件")}</Typography.Text>{" "}
            <Typography.Text code>{entry.event_name || entry.event_type}</Typography.Text>
          </div>
          {entry.matched_dimensions.length > 0 && (
            <Typography.Text type={weak ? "secondary" : undefined}>
              {weak ? "仅共享" : "匹配维度"}：{entry.matched_dimensions.map(name => label(dimensionNames, name)).join("、")}
            </Typography.Text>
          )}
          {entry.pid != null && <span>PID {entry.pid} · 启动刻度 {entry.process_start_ticks ?? "未上报"}</span>}
          {entry.ppid != null && entry.parent_start_ticks && instanceKey(entry) && (
            <span>父 PID {entry.ppid} · 父启动刻度 {entry.parent_start_ticks}</span>
          )}
          {entry.process_exec_generation != null && (
            <span>观察实例 {entry.process_observer_id ?? "未上报"} · 执行代次 {entry.process_exec_generation}</span>
          )}
          {Object.entries(entry.context).map(([key, value]) => (
            <span key={key}><Typography.Text type="secondary">{label(dimensionNames, key)}：</Typography.Text>{value}</span>
          ))}
        </Space>
      </td>
      <td><SourceEvidence entry={entry} /></td>
    </tr>
  );
}

function TimelineView({ timeline }: { timeline: Timeline }) {
  const { entries, limited, limit_reasons, window_seconds } = timeline;
  const anchor = entries.find(entry => entry.relationship === "anchor");
  const weak = entries.filter(entry => entry.relationship === "shared_context").length;
  const [showContext, setShowContext] = useState(weak < 6 || entries.length - weak <= 1);
  const visible = showContext ? entries : entries.filter(entry => entry.relationship !== "shared_context");
  const windowText = `事件前后各 ${window_seconds / 60} 分钟`;
  if (!entries.length && limit_reasons?.includes("revision_unavailable")) {
    return <Alert type="warning" message="当前来源修订缺少可核对的观测，已隐藏旧版补证" />;
  }
  if (!entries.length) return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="缺少可用于定位时间线的原始观测" />;
  return (
    <div className="probe-observations">
      {limited ? (
        <Alert
          type="warning"
          showIcon
          message={`${windowText}，已达到查询上限。`}
          description={`${limit_reasons?.map(reason => label(limitNames, reason, "候选记录过多")).join("、") || "部分记录未显示"}。优先保留进程身份匹配的记录，同级取时间最近的观测。`}
        />
      ) : <Typography.Text type="secondary">{windowText}，共 {entries.length} 条观测（含当前事件）</Typography.Text>}
      {anchor?.ransomware && <RansomwareEvidence evidence={anchor.ransomware} />}
      {anchor && (
        <section aria-label="进程树">
          <Space wrap>
            <Typography.Text strong>进程树</Typography.Text>
            {anchor.boot_id && <Typography.Text type="secondary">启动标识：{anchor.boot_id}</Typography.Text>}
          </Space>
          <ProcessTree anchor={anchor} entries={entries} />
        </section>
      )}
      {anchor && !anchor.ransomware && entries.length === 1 && anchor.boot_id && (
        <Typography.Text type="secondary">仅有当前事件，窗口内未找到符合条件的关联观测。</Typography.Text>
      )}
      {weak > 0 && (
        <Alert type="info" showIcon message={`${weak} 条弱关联仅共享上下文，不代表同一进程或因果关系。`}
          action={<Button size="small" onClick={() => setShowContext(value => !value)}>
            {showContext ? "收起弱关联" : `展开 ${weak} 条弱关联`}
          </Button>}
          description="名称、路径、包名或 IP 相同只提供调查线索。FD 写者候选和事后查询的身份不用于连线。" />
      )}
      <table aria-label="证据时间线">
        <thead><tr><th>观测时间（本地）</th><th>事件与匹配维度</th><th>证据来源</th></tr></thead>
        <tbody>{visible.map(entry => <Observation key={entry.source_event_id} entry={entry} anchor={anchor} />)}</tbody>
      </table>
    </div>
  );
}

type TimelineTarget = { eventId: string } | { sourceRecordId: string };

export default function ProbeTimelinePanel(target: TimelineTarget) {
  const path = "sourceRecordId" in target
    ? `/source-records/${encodeURIComponent(target.sourceRecordId)}/probe-timeline`
    : `/events/${encodeURIComponent(target.eventId)}/probe-timeline`;
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setTimeline(null);
    setLoading(true);
    setFailed(false);
    void apiClient.get<Timeline>(path, {
      signal: controller.signal,
    }).then(({ data }) => {
      if (!controller.signal.aborted) setTimeline(data);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [path, revision]);

  return (
    <Card size="small" title="探针证据时间线" extra={
      <Button
        aria-label={failed ? "重试" : "刷新时间线"}
        loading={loading}
        onClick={() => setRevision((value) => value + 1)}
      >
        {failed ? "重试" : "刷新时间线"}
      </Button>
    }>
      {failed ? <Alert type="error" message="探针时间线暂不可用" /> : loading || !timeline
        ? <Skeleton active aria-label="正在读取探针事件" />
        : <TimelineView timeline={timeline} />}
    </Card>
  );
}
