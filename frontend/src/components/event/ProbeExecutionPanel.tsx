import { Card, Descriptions, Space, Tag, Typography } from "antd";
import StagedDelivery from "./StagedDelivery";
import { ReviewClock, receiptReason } from "./ReviewClock";
import WatchReadback from "./WatchReadback";
import type { ReceiptItem, SchedulingItem } from "../../services/fleetApi";
import ProbeEvidenceStatus from "./ProbeEvidenceStatus";

const executionLabels: Record<string, string> = {
  confirmed: "执行已验证", unknown: "结果未知", queued: "等待设备连接", in_flight: "等待设备回执",
  failed: "执行失败", partial: "部分步骤成功", verified: "已验证", rejected: "已拒绝",
  rollback_reported: "已报告回滚", rollback_unverified: "回滚未验证",
  persistence_unverified: "持久化未验证", unverified: "未验证",
};
const readbackLabels: Record<string, string> = {
  effective: "仍生效", superseded: "已有后续处置", stale: "已过期",
  unverified: "未通过", unknown: "待复核", not_applicable: "不适用",
};

const schedulingReasons: Record<string, string> = {
  scheduler_unobserved: "未观测到定时消费，请核对调度配置",
  schedule_disabled: "定时调度未启用",
  consumer_missing: "尚无成功消费记录，请检查 worker 和 beat",
  consumer_stale: "消费已停滞，请检查 worker 和 beat",
  ready_backlog: "消费者运行中，请排查积压或前序动作",
};

export default function ProbeExecutionPanel({ receipts, eventStatus, onRefresh, scheduling = [] }: {
  scheduling?: SchedulingItem[];
  receipts: ReceiptItem[];
  eventStatus: string;
  onRefresh: () => Promise<void>;
}) {
  return (
    <Card title="探针执行与证据">
      <Descriptions size="small" column={1}>
        <Descriptions.Item label="事件状态"><Tag>{eventStatus}</Tag></Descriptions.Item>
      </Descriptions>
      {scheduling.map((item) => (
        <Card size="small" key={item.action_id} title={item.action_id}>
          <Tag color={item.reason ? "orange" : undefined}>已审批，等待调度</Tag>
          已等待 {item.ready_age_s} 秒，尚未生成命令号
          {item.reason && <div>{schedulingReasons[item.reason] ?? "调度状态待核实"}</div>}
        </Card>
      ))}
      {receipts.length === 0 && scheduling.length === 0 && <Typography.Text type="secondary">暂无探针执行记录</Typography.Text>}
      <Space direction="vertical" style={{ width: "100%" }}>
        {receipts.map((receipt) => (
          <Card key={receipt.command_id} size="small" title={receipt.command_id}>
            <Tag>{executionLabels[receipt.execution_status ?? "unknown"] ?? receipt.execution_status}</Tag>
            {receipt.verification_reason === "conflicting_receipts" && (
              <Tag color="orange">{receiptReason(receipt.verification_reason)}</Tag>
            )}
            {receipt.results.map((step, index) => (
              <Descriptions key={`${step.op}-${index}`} size="small" column={1} title={step.op}>
                <Descriptions.Item label="执行结果">
                  {executionLabels[step.execution_status ?? (step.readback_verified ? "verified" : "unverified")]}
                  {step.verification_reason && step.verification_reason !== "verified" && step.verification_reason !== "conflicting_receipts" && (
                    <Typography.Text type="secondary"> {step.verification_reason}</Typography.Text>
                  )}
                  {step.object_scope === "inbox_staged" && <Tag>仅 inbox 副本</Tag>}
                  <StagedDelivery step={step} verified={receipt.verified} />
                  {step.rollbackSupported === false && <Tag>不可回滚</Tag>}
                </Descriptions.Item>
                <Descriptions.Item label="最近复核">
                  {readbackLabels[step.latest_readback?.status ?? "not_applicable"]}
                  {step.latest_readback?.checked_at_ms
                    ? ` · ${new Date(step.latest_readback.checked_at_ms).toLocaleString()}` : ""}
                  <ReviewClock sample={step.latest_readback} />
                  <WatchReadback step={step} />
                </Descriptions.Item>
                <Descriptions.Item label="证据可用性">
                  <ProbeEvidenceStatus key={step.evidence?.artifactId} deviceId={receipt.device_id}
                    step={step} onRefresh={onRefresh}
                    downloadCommand={receipt.verified ? receipt.command_id : undefined} />
                </Descriptions.Item>
              </Descriptions>
            ))}
          </Card>
        ))}
      </Space>
    </Card>
  );
}
