import { useEffect, useState } from "react";
import { Alert, Button, Card, Select, Space, Typography } from "antd";
import { getAuditSourceHealth, listConnectors, type AuditSourceHealth } from "../../services/fleetApi";

const names = { account_audit: "账号审计", business_audit: "业务审计", upload_audit: "上传审计" };
const labels: Record<string, string> = {
  unconfigured: "未配置签发源", not_observed: "已配置，未见有效记录",
  access_policy_missing: "设备授权策略未配置", invalid_registry: "签发源配置无效",
  observed: "已收到记录", missing: "缺少记录", stale: "超过预期周期", delayed: "最近入库延迟",
};
const time = (value?: string | null) => value ? new Date(value).toLocaleString() : "未见记录";

function Coverage({ device }: { device: string }) {
  const [data, setData] = useState<AuditSourceHealth>();
  const [error, setError] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError(false);
    setData(undefined);
    getAuditSourceHealth(device, controller.signal).then(result => {
      if (!controller.signal.aborted) setData(result);
    }).catch(() => {
      if (!controller.signal.aborted) setError(true);
    });
    return () => controller.abort();
  }, [device, revision]);
  return <Space direction="vertical" style={{ width: "100%" }}>
    <Button size="small" loading={!data && !error} onClick={() => setRevision(v => v + 1)}>刷新审计覆盖</Button>
    {error && <Alert type="warning" message="无法读取审计覆盖，请核对设备授权或重试" />}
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

// 调查队列为空时，设备选项仍由已授权的资产列表提供。
export default function AuditSourcePanel({ deviceId }: { deviceId?: string }) {
  const [open, setOpen] = useState(false);
  const [devices, setDevices] = useState<string[]>();
  const [selected, setSelected] = useState<string>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!open || deviceId) return;
    const controller = new AbortController();
    listConnectors(controller.signal, { skipGlobalErrorToast: true }).then(items => {
      if (controller.signal.aborted) return;
      const ids = items.filter(item => item.source_product === "ohos_probe").map(item => item.connector_id);
      setDevices(ids);
      if (ids.length === 1) setSelected(ids[0]);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    });
    return () => controller.abort();
  }, [open, deviceId]);
  const device = deviceId ?? selected;
  if (!open) return <Button onClick={() => setOpen(true)}>查看业务审计源覆盖</Button>;
  return <Card size="small" title="业务审计源覆盖" extra={<Button size="small" onClick={() => {
    setOpen(false); setSelected(undefined); setFailed(false); setDevices(undefined);
  }}>收起</Button>}>
    {failed && <Alert type="warning" message="授权设备列表加载失败，请收起后重试" />}
    {!deviceId && !failed && <Select showSearch style={{ width: "100%" }} loading={!devices}
      placeholder={devices?.length === 0 ? "没有可查看的设备" : "选择授权设备"}
      options={devices?.map(value => ({ value, label: value }))} value={selected} onChange={setSelected} />}
    {device && <Coverage key={device} device={device} />}
  </Card>;
}
