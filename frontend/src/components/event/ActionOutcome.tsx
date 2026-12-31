import { Space, Tag } from "antd";
import type { Action } from "../../types/action";

// 当前动作绑定到已受理的实体命令时，执行、独立效果和来源写回是不同事实。
export function ActionOutcome({action}: {action: Action}) {
  const accepted = action.entity_accepted_at;
  const status = action.effect_verification_status;
  const result = ({
    verified: "效果已验证",
    failed: "效果验证失败",
    unverifiable: "效果未核实",
    skipped: "未执行验证",
  } as Record<string, string>)[status ?? ""] ?? "待验证";
  return (
    <Space direction="vertical" size={3}>
      {accepted && <span>已受理 · {new Date(accepted).toLocaleString()}</span>}
      <Tag>{action.status}</Tag>
      {(accepted || status) && <Tag color={status === "verified" ? "green" : "default"}>{result}</Tag>}
      {action.effect_review_since && <Tag color="orange">已超期，待复核</Tag>}
    </Space>
  );
}
