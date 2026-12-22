import { useState } from "react";
import { Button, Popconfirm, Space, Tag, Typography, message } from "antd";
import { changeEvidenceCustody, downloadProbeEvidence, type ReceiptStep } from "../../services/fleetApi";

const labels = {
  device_pending: "等待设备生成制品",
  device_reported: "端侧制品待取",
  device_offline: "设备离线，暂不可取",
  preserved: "保全中，下载窗口已延长",
  expired: "下载授权已过期",
  unverified: "端侧证据未验证",
  access_required: "需要取证下载权限",
  not_applicable: "不适用",
};

const lifecycle: Record<string, string> = {
  registered: "已登记", downloaded: "已下载", handed_off: "已接管",
  pending_endpoint_delete: "待端侧回收", endpoint_removal_unverified: "删除待复核",
  endpoint_removed_verified: "端侧删除已验证",
};

export default function ProbeEvidenceStatus({ step, deviceId, downloadCommand, downloadLabel, onRefresh }: {
  step: ReceiptStep;
  deviceId?: string;
  downloadCommand?: string;
  downloadLabel?: string;
  onRefresh?: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState<ReceiptStep>();
  const hold = step.legal_hold;
  const aid = step.evidence?.artifactId;
  const digest = step.evidence?.sha256;
  const editable = deviceId && aid && onRefresh && hold !== undefined &&
    !["access_required", "unverified"].includes(step.evidence_availability ?? "") &&
    !["endpoint_removal_unverified", "endpoint_removed_verified"].includes(step.evidence_state ?? "");
  async function update(operation: () => Promise<void>, download = false) {
    if (!onRefresh || busy) return;
    setBusy(true);
    try {
      await operation();
      message.success(download ? "证据 SHA-256 校验通过" : "证据记录已更新");
    } catch {
      message.error(download ? "证据下载或 SHA-256 校验失败" : "证据状态变更失败，请核对权限和回收状态");
    }
    try {
      await onRefresh();
    } catch {
      setStale(step);
    } finally { setBusy(false); }
  }
  if (stale === step) {
    return <Typography.Text type="warning">证据状态刷新失败，请重新加载页面</Typography.Text>;
  }
  const pending = step.pending_download_ids ?? [];
  return (
    <Space size={[4, 0]} wrap>
      <span>{labels[step.evidence_availability ?? "not_applicable"]}</span>
      {step.evidence_state && <Tag>{lifecycle[step.evidence_state]}</Tag>}
      {hold && <Tag color="blue">已保全</Tag>}
      {editable && <Popconfirm title={hold ? "解除后到期制品将进入回收流程，确认解除？" : "确认保全此制品？"}
        onConfirm={() => update(() => changeEvidenceCustody(deviceId!, aid!, !hold))}>
        <Button type="link" disabled={busy}>{hold ? "解除保全" : "申请保全"}</Button>
      </Popconfirm>}
      {editable && step.evidence_state === "downloaded" && !step.handoff_confirmed &&
        pending.map(id => (
          <Popconfirm key={id} title={`确认已保存副本 ${id} 且完成 SHA-256 核对？`}
            onConfirm={() => update(() => changeEvidenceCustody(deviceId!, aid!, undefined, id))}>
            <Button type="link" disabled={busy}>确认接管{pending.length > 1 && ` · ${id.slice(0, 8)}`}</Button>
          </Popconfirm>
        ))}
      {onRefresh && deviceId && downloadCommand && aid && digest &&
        (step.evidence_availability === "device_reported" || step.evidence_availability === "preserved") &&
        <Button type="link" disabled={busy}
          onClick={() => void update(() => downloadProbeEvidence(deviceId, downloadCommand, aid, digest), true)}>
          {downloadLabel ?? "校验并下载"}
        </Button>}
      {step.evidence_integrity === "sha256_verified" && <Tag color="green">SOC 已校验 SHA-256</Tag>}
      {step.evidence_last_failure && <Tag color="orange">上次获取时制品缺失或已变化</Tag>}
      {step.evidence_expires_at_ms != null && (
        <Typography.Text type="secondary">
          截至 {new Date(step.evidence_expires_at_ms).toLocaleString()}
        </Typography.Text>
      )}
    </Space>
  );
}
