import { useState } from "react";
import { Alert, Button, Card, Space, Tag } from "antd";
import { currentAuthRoles, hasKnownAuthRoles } from "../../config/auth";
import { apiClient } from "../../services/apiClient";

const stages = { received: "最后收件", projected: "最后投影", completed: "最后关联", published: "最近在库案件发布" };
const labels: Record<string, string> = {
  unconfigured: "未配置影子序列", unknown: "尚无完整成功记录",
  caught_up: "队列已清空", backlog: "处理中或有积压", scheduled: "等待事件时刻", failed: "存在失败记录", degraded: "影子规则降级",
};
interface Health {
  input_queue_status?: string;
  status: string; snapshot_at: string; probe_connected: number;
  stages: Record<string, string | null>; age_ms: Record<string, number | null>;
  queue: { ready: number; backoff: number; rebuild: number; scheduled: number; oldest_ms: number | null };
  projection: { retry: number; dead: number }; shadow_retry: number; shadow_oldest_ms: number | null;
  last_batch: {
    online_ms?: number; shadow_ms?: number; max_queue_to_completion_ms?: number;
    shadow?: { limited_rules?: number; first_unread?: string; errors?: number };
  };
  shadow_governance?: {
    status: string; coverage_complete: boolean; last_run_at?: string | null;
    last_success_at?: string | null; last_run_empty?: boolean | null;
    unresolved_error_count: number; resolved_error_count: number;
    retryable_error_count: number; manual_review_error_count: number;
    limited_rule_count: number; last_error_category?: string | null;
    retry_count: number; retry_oldest_age_ms?: number | null;
    weak_retention_days: number; weak_reference_count: number; weak_sample_count: number;
    reference_amplification?: number | null; recent_weak?: WeakNote[];
    gaps?: { package_id: string; package_version: number | null; rule_id: string; rule_version: number | null;
      scope: string | null; window_start: string; window_end: string; watermark: string; retry_at?: string | null }[];
    last_success_window?: { package_id: string; package_version: number; rule_id: string; scope: string;
      window_start: string; window_end: string } | null;
    weak_context_count: number; weak_context_limit_per_rule: number;
  };
}
const duration = (ms?: number | null) => ms == null ? "暂无" : `${ms} ms`;

interface WeakNote { note_id: string; rule_id: string; rule_version: number; scope: string; count: number; last_seen: string }
const clock = (s?: string | null) => s ? new Date(s).toLocaleString() : "未知";

function WeakReferences({ note }: { note: WeakNote }) {
  const [page, setPage] = useState<{ observation_ids: string[]; next?: string }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  async function load() {
    setBusy(true);
    setFailed(false);
    try {
      const result = await apiClient.get(`/ops/correlation/weak/${encodeURIComponent(note.note_id)}`,
        { params: { after: page?.next, limit: 20 }, skipGlobalErrorToast: true });
      setPage(result.data);
    } catch { setPage(undefined); setFailed(true); }
    finally { setBusy(false); }
  }
  return <div>
    {note.scope} · {note.rule_id} v{note.rule_version} · {clock(note.last_seen)} · 共 {note.count} 条
    <Button size="small" loading={busy} onClick={() => void load()}>{page?.next ? "下一页" : "查看弱线索"}</Button>
    {failed && <span>窗口或授权已变化，请刷新</span>}
    {page && <div style={{ overflowWrap: "anywhere" }}>{page.observation_ids.join("，")}</div>}
  </div>;
}

export default function CorrelationHealth() {
  const [health, setHealth] = useState<Health>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  if (hasKnownAuthRoles() && !currentAuthRoles().includes("admin")) return null;
  async function load() {
    setFailed(false);
    setBusy(true);
    setHealth(undefined);
    try {
      const { data: latest } = await apiClient.get<Health>("/ops/correlation", { skipGlobalErrorToast: true });
      if (latest?.queue && latest.stages) setHealth(latest);
      else setFailed(true);
    } catch { setFailed(true); }
    finally { setBusy(false); }
  }
  const last = health?.last_batch;
  const shadow = health?.shadow_governance;
  const success = shadow?.last_success_window;
  return <div style={{ marginBottom: 12 }}>
    <Button loading={busy} onClick={() => void load()}>查看关联积压（运维）</Button>
    {failed && <Alert type="warning" message="关联诊断不可用，请核对服务与全设备运维授权" />}
    {health && <Card size="small" title={`关联快照 · ${new Date(health.snapshot_at).toLocaleString()}`}>
      <Space wrap>
        <Tag color={health.status === "caught_up" ? "green" : "orange"}>{labels[health.status] ?? "未知"}</Tag>
        <span>在线设备 {health.probe_connected} · 就绪 {health.queue.ready} · 退避 {health.queue.backoff}
          {" · "}定时 {health.queue.scheduled} · 重建 {health.queue.rebuild} · 最老排队 {duration(health.queue.oldest_ms)}</span>
      </Space>
      {Object.entries(stages).map(([key, name]) => <div key={key}>{name} · {health.stages[key]
        ? `${new Date(health.stages[key]!).toLocaleString()}（距快照 ${duration(health.age_ms[key])}）` : "暂无"}</div>)}
      <div>投影重试 {health.projection.retry} · 死信 {health.projection.dead} · 影子补算 {health.shadow_retry}
        {" · "}最老补算 {duration(health.shadow_oldest_ms)} · 未读完的规则 {last?.shadow?.limited_rules ?? 0}
        {last?.shadow?.first_unread && ` · 最早未读 ${new Date(last.shadow.first_unread).toLocaleString()}`}</div>
      {health.shadow_governance && <div>
        影子治理 · {health.shadow_governance.status === "unconfigured" ? "未运行" : (labels[health.shadow_governance.status] ?? health.shadow_governance.status)} ·
        覆盖 {health.shadow_governance.coverage_complete ? "完整" : "待核"} ·
        未解决错误 {health.shadow_governance.unresolved_error_count} ·
        已恢复 {health.shadow_governance.resolved_error_count} ·
        可重试 {health.shadow_governance.retryable_error_count} ·
        需人工 {health.shadow_governance.manual_review_error_count} ·
        弱上下文 {health.shadow_governance.weak_context_count}
        {health.shadow_governance.last_run_empty === true ? " · 最近空批次（不代表覆盖恢复）" : ""}
      </div>}
      {shadow && <>
        {health.input_queue_status && <div>输入队列 · {labels[health.input_queue_status]}</div>}
        {success && <div>最近成功窗口 · {success.package_id} v{success.package_version} · {success.scope} · {success.rule_id}
          {" · "}{clock(success.window_start)} 至 {clock(success.window_end)} · 完成于 {clock(shadow.last_success_at)}</div>}
        {shadow.gaps?.map((gap, i) => <div key={i}>
          缺口 · {gap.package_id} v{gap.package_version ?? "未知"} · {gap.scope ?? "范围待核"} · {gap.rule_id} v{gap.rule_version ?? "未知"}
          {" · "}{clock(gap.window_start)} 至 {clock(gap.window_end)} · 输入水位 {clock(gap.watermark)}
          {gap.retry_at ? ` · 计划补算 ${clock(gap.retry_at)}` : " · 需人工复核"}
        </div>)}
        <div>弱线索引用 {shadow.weak_reference_count} · 样本 {shadow.weak_sample_count} · 每条观察存储引用 {shadow.reference_amplification ?? "暂无"}
          {" · "}按事件时间保留 {shadow.weak_retention_days} 天，每个规则版本及范围最多 {shadow.weak_context_limit_per_rule} 个窗口</div>
        {shadow.recent_weak?.map(note => <WeakReferences key={note.note_id} note={note} />)}
      </>}
      <div>最近批次 · 影子 {duration(last?.shadow_ms)} · 线上 {duration(last?.online_ms)}
        {" · "}最长入队到完成 {duration(last?.max_queue_to_completion_ms)}</div>
    </Card>}
  </div>;
}
