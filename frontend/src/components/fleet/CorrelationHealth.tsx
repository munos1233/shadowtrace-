import { useState } from "react";
import { Alert, Button, Card, Space, Tag } from "antd";
import { currentAuthRoles, hasKnownAuthRoles } from "../../config/auth";
import { apiClient } from "../../services/apiClient";

const stages = { received: "最后收件", projected: "最后投影", completed: "最后关联", published: "最近在库案件发布" };
const labels: Record<string, string> = {
  caught_up: "队列已清空", backlog: "处理中或有积压", scheduled: "等待事件时刻", failed: "存在失败记录",
};
interface Health {
  status: string; snapshot_at: string; probe_connected: number;
  stages: Record<string, string | null>; age_ms: Record<string, number | null>;
  queue: { ready: number; backoff: number; rebuild: number; scheduled: number; oldest_ms: number | null };
  projection: { retry: number; dead: number }; shadow_retry: number; shadow_oldest_ms: number | null;
  last_batch: {
    online_ms?: number; shadow_ms?: number; max_queue_to_completion_ms?: number;
    shadow?: { limited_rules?: number; first_unread?: string; errors?: number };
  };
}
const duration = (ms?: number | null) => ms == null ? "暂无" : `${ms} ms`;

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
      <div>最近批次 · 影子 {duration(last?.shadow_ms)} · 线上 {duration(last?.online_ms)}
        {" · "}最长入队到完成 {duration(last?.max_queue_to_completion_ms)}</div>
    </Card>}
  </div>;
}
