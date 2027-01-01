import { useEffect, useState } from "react";
import { Alert, Button, Card, Input, Space, Typography } from "antd";
import apiClient from "../../services/apiClient";

const names = { account_audit: "账号审计", business_audit: "业务审计", upload_audit: "上传审计" };
const labels: Record<string, string> = {
  unconfigured: "未配置签发源", not_observed: "已配置，未见有效记录",
  access_policy_missing: "设备授权策略未配置", invalid_registry: "签发源配置无效",
  observed: "已收到记录", missing: "缺少记录", stale: "超过预期周期", delayed: "最近入库延迟",
};
const time = (value?: string | null) => value ? new Date(value).toLocaleString() : "未见记录";

interface AuditSourceHealth {
  status: string;
  sampled_at?: string;
  sources: Record<string, {
    status: string;
    devices?: {
      issuer: string; status: string; last_occurred_at?: string | null;
      last_received_at?: string | null; expected_interval_seconds?: number | null;
      gap_since?: string | null; delayed?: boolean; last_ingest_lag_seconds?: number | null;
    }[];
  }>;
}

interface ScopeCheck {
  scope?: string;
  onScopeChange?: () => void;
}

function Coverage({ device, scope, onScopeChange }: ScopeCheck & { device: string }) {
  const [data, setData] = useState<AuditSourceHealth>();
  const [error, setError] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError(false);
    setData(undefined);
    apiClient.get<AuditSourceHealth>("/incidents/audit-health", {
      params: { device }, signal: controller.signal, skipGlobalErrorToast: true,
    }).then(({ data: result, headers }) => {
      if (controller.signal.aborted) return;
      if (scope && scope !== headers?.["x-soc-scope"]) return onScopeChange?.();
      setData(result);
    }).catch((error) => {
      if (controller.signal.aborted) return;
      if (scope && error?.status === 401) return onScopeChange?.();
      setError(true);
    });
    return () => controller.abort();
  }, [device, revision, scope, onScopeChange]);
  return <Space direction="vertical" style={{ width: "100%" }}>
    <Button size="small" loading={!data && !error} onClick={() => setRevision(v => v + 1)}>刷新审计覆盖</Button>
    {error && <Alert type="warning" message="无法读取审计覆盖，请核对授权或重试" />}
    {data && Object.entries(names).map(([key, title]) => {
      const source = data.sources[key];
      return <div key={key}>
        <Typography.Text strong>{title} · {labels[source?.status] ?? "状态未知"}</Typography.Text>
        {source?.devices?.map(item => <div key={item.issuer}>
          {item.issuer} · {labels[item.status] ?? "状态未知"} · 最近发生 {time(item.last_occurred_at)} ·
          最近成功入库 {time(item.last_received_at)}
          {item.expected_interval_seconds ? ` · 预期周期 ${item.expected_interval_seconds} 秒` : " · 未约定周期，无法推断中断"}
          {item.gap_since && <Typography.Text type="warning"> · 疑似缺口 {time(item.gap_since)} 至 {time(data.sampled_at)}</Typography.Text>}
          {item.delayed && ` · 最近入库延迟 ${item.last_ingest_lag_seconds} 秒`}
        </div>)}
      </div>;
    })}
    <Typography.Text type="secondary">仅统计签发且仍有效的审计记录。登录、文件写入和 TCP 外联本身无法证明数据已外传。</Typography.Text>
  </Space>;
}

export default function AuditSourcePanel({
  deviceId, scope, onScopeChange,
}: ScopeCheck & { deviceId?: string }) {
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState(deviceId ?? "");
  const device = deviceId ?? selected;
  if (!open) return <Button onClick={() => setOpen(true)}>查看业务审计源覆盖</Button>;
  return <Card size="small" title="业务审计源覆盖" extra={<Button size="small" onClick={() => {
    setOpen(false); setSelected(deviceId ?? "");
  }}>收起</Button>}>
    {!deviceId && <Input placeholder="设备编号" value={selected} onChange={e => setSelected(e.target.value)} />}
    {device && <Coverage key={device} device={device} scope={scope} onScopeChange={onScopeChange} />}
  </Card>;
}
