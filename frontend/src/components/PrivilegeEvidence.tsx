import { Tag, Typography } from "antd";
import type { PrivilegeCheck } from "../services/incidentApi";

const explanation: Record<string, string> = {
  used: "签发的访问决定与本次读取、授权和资源相符",
  no_decision: "缺少本次读取的鉴权决定",
  issuer_not_authorized: "该签发方无权证明授权使用",
  ambiguous_grant: "同一授权编号存在多条授予记录",
  unknown_direction: "权限变更方向待核",
  revoked: "读取前或同刻已收权",
  reduced: "读取前或同刻已降权，原权限不再适用",
  not_yet_valid: "读取时授权尚未生效",
  expired: "读取时授权已到期",
  privilege_mismatch: "鉴权决定使用的权限不同",
  grant_mismatch: "鉴权决定引用其他授权",
  resource_unknown: "缺少权限与资源的映射",
  resource_mismatch: "授权资源与读取对象不符",
  task_unknown: "任务范围待核",
  scope_incomplete: "会话实例、授权编号或有效期不完整",
};

export default function PrivilegeEvidence({ check }: { check: PrivilegeCheck }) {
  const counter = check.counter_ref;
  return <div style={{ marginBlock: 6, overflowWrap: "anywhere" }}>
    <Tag>{check.granted ? "曾获授权" : "授予待核"}</Tag>
    <Tag>{check.effective_at_read == null ? "读取时效力待核" :
      check.effective_at_read ? "读取时有效" : "读取时不适用"}</Tag>
    <Tag color={check.use_proven ? "green" : "default"}>
      {check.use_proven ? "有使用证明" : "使用未证实"}
    </Tag>
    {explanation[check.reason] ?? "授权依据待核"}
    <div><Typography.Text type="secondary">
      授予记录 {check.grant_ref.observation_id}@{check.grant_ref.source_revision}
      {" · "}读取记录 {check.read_ref.observation_id}@{check.read_ref.source_revision}
      {counter && ` · 收权或降权记录 ${counter.observation_id}@${counter.source_revision}`}
      {check.closed_at && ` · ${new Date(check.closed_at).toLocaleString()}`}
    </Typography.Text></div>
  </div>;
}
