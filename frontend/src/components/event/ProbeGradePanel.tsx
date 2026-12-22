import { Alert, Space, Tag, Typography } from "antd";
import type { EventDetailResponse } from "../../types/event";

const labels: Record<string, string> = {
  high: "高危", medium: "中危", low: "低危", critical: "严重", info: "信息",
  unknown: "未知", on: "开启", off: "关闭", risk_enabled: "风险开启", risk_disabled: "风险关闭",
  first_seen: "首次观察", changed: "设置变化", success: "阶段成功", failed: "阶段失败",
  canceled: "阶段取消", inconsistent: "证据冲突",
};
const label = (value?: string | number | null) => labels[String(value)] ?? value ?? "待核";

export default function ProbeGradePanel({grade}: {grade: NonNullable<EventDetailResponse["probe_grade"]>}) {
  const facts = grade.facts;
  return <Alert type={grade.status === "review" ? "warning" : "info"} showIcon
    message={<Space wrap>
      <Tag>原判 {label(grade.original)}</Tag>
      {grade.reported && <Tag>探针上报 {label(grade.reported)}</Tag>}
      <Tag>当前解释 {label(grade.current)}</Tag>
      <Typography.Text type="secondary">规则 {grade.version}</Typography.Text>
    </Space>}
    description={<>
      {facts.outcome && <div>{label(facts.outcome)}</div>}
      {facts.paramKey && <div>
        {facts.paramKey} · {label(facts.paramTransition)} · {label(facts.paramPreviousRisk)} → {label(facts.paramRisk)}
        <div>观察方 {facts.paramObserver} {facts.paramObserverPid ?? ""} · 操作者未确认</div>
        {facts.paramCandidatePid && <div>命令行候选 PID {facts.paramCandidatePid}</div>}
        {facts.paramBatch && <div>通知批次 {facts.paramBatch} · 顺序 {facts.paramSequence}</div>}
      </div>}
      <div>{grade.reason}</div>
      <div>本次解释不修改原始等级、复核记录或处置状态。</div>
    </>} />;
}
