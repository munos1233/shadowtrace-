import { useState } from "react";
import { Link } from "react-router-dom";
import { App, Button, Card, Input, Select, Space, Tag, Typography } from "antd";
import { statusText, updateIncidentWork, workHistory, type WorkEntry, type WorkOutcome, type CaseWork, type Operation } from "../services/incidentApi";

const actionText: Record<Operation, string> = {
  claim: "领取调查", release: "退回队列", review: "记录复核", escalate: "升级调查",
  resolve: "确认办结", reopen: "重新打开",
};

export function EventReferences({
  ids,
  backTo,
  backLabel,
}: {
  ids?: string[];
  backTo?: string;
  backLabel?: string;
}) {
  if (!ids?.length) return null;
  const renderLink = (to: string, label: string) =>
    backTo ? (
      <Link to={to} state={{ backTo, backLabel }}>
        {label}
      </Link>
    ) : (
      <Typography.Link href={to}>{label}</Typography.Link>
    );
  return <Card size="small" title="关联事件" style={{ marginBlock: 12 }}>
    {ids.map(id => {
      const path = `/events/${encodeURIComponent(id)}`;
      return <div key={id}><Space wrap>
        {renderLink(path, id)}
        {renderLink(`${path}#actions`, "审批与处置")}
        {renderLink(`${path}#writeback`, "回执与复核")}
      </Space></div>;
    })}
  </Card>;
}

export function WorkStatus({ task }: { task?: CaseWork }) {
  if (!task) return <>待同步</>;
  return <Space wrap size={4}>
    <Tag color={task.state === "resolved" ? "green" : "blue"}>{statusText[task.state]}</Tag>
    {task.owner ?? (task.assignee ? `待 ${task.assignee} 接手` : "未分配")}
    {task.overdue && <Tag color="red">已超时</Tag>}
  </Space>;
}

const outcomes = { no_action: "无需处置", response_required: "要求处置", risk_accepted: "风险接受" };

export function WorkHistory({ id, version, initial }: { id: string; version: number; initial?: WorkEntry[] }) {
  const [items, setItems] = useState(initial ?? []);
  const [more, setMore] = useState(!initial || (initial.length === 20 && initial[19].revision > 1));
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  async function load() {
    setBusy(true);
    try {
      const page = await workHistory(id, version, items[items.length - 1]?.revision);
      setItems([...items, ...page.history]);
      setMore(Boolean(page.before));
      setFailed(false);
    } catch {
      setItems([]);
      setFailed(true);
    } finally { setBusy(false); }
  }
  return <>
    {items.map(entry => {
      const info = entry.details;
      return <Typography.Paragraph key={entry.revision} style={{ marginBlock: 8 }}>
        {new Date(entry.at).toLocaleString()} · {entry.actor} · {actionText[entry.operation]}
        {entry.operation === "escalate" && ` → ${info?.assignee ?? "升级队列"}`}
        {info?.outcome && outcomes[info.outcome] && ` · ${outcomes[info.outcome]}`}
        {info?.reviewer && ` · 原复核人 ${info.reviewer}`} · {entry.reason}
      </Typography.Paragraph>;
    })}
    {failed && <Typography.Text type="danger">调查记录不可访问，请刷新核对权限</Typography.Text>}
    {more && <Button size="small" loading={busy} onClick={() => void load()}>
      {items.length ? "更早调查记录" : "查看调查记录"}
    </Button>}
  </>;
}

export default function IncidentWorkPanel({ id, version, task, reload }: {
  id: string; version?: number; task?: CaseWork; reload: () => void;
}) {
  const [assignee, setAssignee] = useState("");
  const [outcome, setOutcome] = useState<WorkOutcome>();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const { message } = App.useApp();
  if (!task || !version) return null;
  const operations: Operation[] = [];
  if (task.can_work) {
    if (task.state === "resolved") operations.push("reopen");
    else {
      if (!task.owner) operations.push("claim");
      if (task.state === "reviewed" && task.mine) operations.push("resolve");
      if (task.mine) operations.push("review", "release");
      if (task.state !== "escalated") operations.push("escalate");
    }
  }
  const submit = async (operation: Operation) => {
    if (busy) return;
    setBusy(true);
    try {
      await updateIncidentWork(id, { publication_version: version, revision: task.revision,
        operation, reason: reason.trim(),
        ...(operation === "escalate" && assignee.trim() ? { assignee: assignee.trim() } : {}),
        ...(operation === "review" ? { outcome } : {}),
      });
      message.success("调查记录已更新");
    } catch {
      message.error("调查提交未确认，正在重新核对证据和权限");
    } finally {
      setBusy(false);
      reload();
    }
  };
  return <Card size="small" title="人工调查" style={{ marginBlock: 16 }} extra={<WorkStatus task={task} />}>
    <Typography.Paragraph type="secondary">
      调查时限 {task.due_at ? new Date(task.due_at).toLocaleString() : "待同步"} · 办结仅适用于当前证据版本，不会下发命令或关闭关联事件。
    </Typography.Paragraph>
    {operations.length > 0 && <Space direction="vertical" style={{ width: "100%" }}>
      {operations.includes("escalate") && <Input placeholder="升级接手人，留空转升级队列" value={assignee}
        maxLength={256} onChange={e => setAssignee(e.target.value)} />}
      {operations.includes("review") && <Select placeholder="选择复核结论" style={{ width: 170 }} value={outcome} onChange={setOutcome}
        options={Object.entries(outcomes).map(([value, label]) => ({ value, label }))} />}
      <Input.TextArea value={reason} maxLength={500} onChange={e => setReason(e.target.value)}
        placeholder="填写复核依据、处置结果或无需处置的原因。请勿填入凭据。" />
      <Space wrap>
        {operations.map((op, i) => <Button key={op} type={i === 0 ? "primary" : "default"}
          disabled={busy || (op !== "claim" && (reason.match(/[\p{L}\p{N}]/gu)?.length ?? 0) < 4)
            || (op === "review" && !outcome)}
          onClick={() => void submit(op)}>{actionText[op]}</Button>)}
      </Space>
    </Space>}
    <WorkHistory key={`${id}-${version}-${task.revision}`} id={id} version={version} initial={task.history} />
  </Card>;
}
