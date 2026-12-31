/** Per-action writeback lamp — splits obligation vs applicability (ISSUE-331). */

import { Tooltip, Typography, theme } from "antd";
import {
  CheckCircleFilled,
  CloseCircleFilled,
  ExclamationCircleFilled,
  MinusCircleOutlined,
  SyncOutlined,
} from "@ant-design/icons";
import type { ActionWritebackInput } from "../../utils/actionWritebackDisplay";
import {
  resolveActionWritebackDisplay,
  type ActionWritebackDisplayTone,
} from "../../utils/actionWritebackDisplay";

export interface ActionWritebackStatusProps extends ActionWritebackInput {
  "data-testid"?: string;
  receipt?: { verified: boolean; label: string };
}

function ToneIcon({ tone }: { tone: ActionWritebackDisplayTone }) {
  if (tone === "success") return <CheckCircleFilled />;
  if (tone === "error") return <CloseCircleFilled />;
  if (tone === "warning") return <ExclamationCircleFilled />;
  if (tone === "info") return <SyncOutlined />;
  return <MinusCircleOutlined />;
}

export default function ActionWritebackStatus({
  writeback_required,
  writeback_applicable,
  writeback_status,
  receipt,
  "data-testid": testId,
}: ActionWritebackStatusProps) {
  const { token } = theme.useToken();
  const toneColors: Record<ActionWritebackDisplayTone, string> = {
    neutral: token.colorTextSecondary,
    success: token.colorSuccess,
    warning: token.colorWarning,
    error: token.colorError,
    info: token.colorInfo,
  };
  const display = resolveActionWritebackDisplay({
    writeback_required,
    writeback_applicable,
    writeback_status,
  });
  // 动作表的状态与独立回执是两种证据，不能仅凭动作快照把模拟或过期回执显示成绿色。
  const needsReview = display.tone === "success" && receipt && !receipt.verified;
  const tone = needsReview ? "warning" : display.tone;
  const color = toneColors[tone];

  return (
    <Tooltip title={needsReview ? receipt.label : display.tooltip}>
      <span data-testid={testId} style={{ fontSize: 12, color }}>
        <ToneIcon tone={tone} />
        <Typography.Text style={{ marginLeft: 4, color, fontSize: 12 }}>
          {needsReview ? receipt.label : display.label}
        </Typography.Text>
      </span>
    </Tooltip>
  );
}
