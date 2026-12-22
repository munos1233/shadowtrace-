import { useState } from "react";
import { App, Button, Card, Input, Space, Tag, Typography } from "antd";
import { statusText, updateIncidentWork, type CaseWork, type Operation } from "../services/incidentApi";

const actionText: Record<Operation, string> = {
  claim: "领取调查", release: "退回队列", review: "记录复核", escalate: "升级调查",
  resolve: "确认办结", reopen: "重新打开",
};

export function EventReferences({ ids }: { ids?: string[] }) {
  if (!ids?.length) return null;
  return <Card size="small" title="关联事件" style={{ marginBlock: 12 }}>
    {ids.map(id => {
      const path = `/events/${encodeURIComponent(id)}`;
      return <div key={id}><Space wrap>
        <Typography.Link href={path}>{id}</Typography.Link>
        <Typography.Link href={`${path}#actions`}>审批与处置</Typography.Link>
        <Typography.Link href={`${path}#writeback`}>回执与复核</Typography.Link>
      </Space></div>;
    })}
  </Card>;
}

export function WorkStatus({ task }: { task?: CaseWork }) {
  if (!task) return <>待同步</>;
  return <Space wrap size={4}>
    <Tag color={task.state === "resolved" ? "green" : "blue"}>{statusText[task.state]}</Tag>
    {task.owner ?? "未分配"}{task.overdue && <Tag color="red">已超时</Tag>}
  </Space>;
}

export default function IncidentWorkPanel({ id, version, task, reload }: {
  id: string; version?: number; task?: CaseWork; reload: () => void;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const { message } = App.useApp();
  if (!task || !version) return null;
  const operations: Operation[] = [];
  if (task.can_work) {
    if (task.state === "resolved") operations.push("reopen");
    else {
      if (!task.owner) operations.push("claim");
      if (task.mine) operations.push(task.state === "reviewed" ? "resolve" : "review", "release");
      if (task.state !== "escalated") operations.push("escalate");
    }
  }
  const submit = async (operation: Operation) => {
    if (busy) return;
    setBusy(true);
    try {
      await updateIncidentWork(id, { publication_version: version, revision: task.revision,
        operation, reason: reason.trim() });
      message.success("调查记录已更新");
    } catch {
      message.error("调查提交未确认，正在重新核对证据和权限");
    } finally {
      reload();
    }
  };
  return <Card size="small" title="人工调查" style={{ marginBlock: 16 }} extra={<WorkStatus task={task} />}>
    <Typography.Paragraph type="secondary">
      调查时限 {new Date(task.due_at).toLocaleString()} · 办结仅适用于当前证据版本，不会下发命令或关闭关联事件。
    </Typography.Paragraph>
    {operations.length > 0 && <Space direction="vertical" style={{ width: "100%" }}>
      <Input.TextArea value={reason} maxLength={500} onChange={e => setReason(e.target.value)}
        placeholder="填写复核依据、处置结果或无需处置的原因。请勿填入凭据。" />
      <Space wrap>
        {operations.map((op, i) => <Button key={op} type={i === 0 ? "primary" : "default"}
          disabled={busy || (op !== "claim" && !reason.trim())}
          onClick={() => void submit(op)}>{actionText[op]}</Button>)}
      </Space>
    </Space>}
    {task.history?.map(entry => <Typography.Paragraph key={entry.revision} style={{ marginBlock: 8 }}>
      {new Date(entry.at).toLocaleString()} · {entry.actor} · {actionText[entry.operation]} {entry.reason}
    </Typography.Paragraph>)}
  </Card>;
}
