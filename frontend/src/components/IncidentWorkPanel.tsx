import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { App, Button, Card, Checkbox, Input, Select, Space, Tag, Typography } from "antd";
import { statusText, updateIncidentWork, verifyWorkAssignee, workHistory, type WorkEntry, type WorkOutcome, type CaseWork, type Operation } from "../services/incidentApi";

const actionText: Record<Operation, string> = {
  claim: "领取调查", release: "退回队列", review: "记录复核", escalate: "升级调查",
  resolve: "确认办结", reopen: "重新打开", withdraw: "撤回交接", reassign: "改派调查", takeover: "接管调查",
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

export function WorkHistory({ id, version, initial, archived = false, onAccessLost }: {
  id: string; version: number; initial?: WorkEntry[]; archived?: boolean; onAccessLost?: () => void;
}) {
  const [items, setItems] = useState(initial ?? []);
  const [before, setBefore] = useState<number | null | undefined>(
    !initial ? undefined : initial.length === 20 && initial[19].revision > 1 ? initial[19].revision : null,
  );
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [expanded, setExpanded] = useState(!archived);
  // 历史页按案号和修订号挂载。翻页、切案、折叠后，旧请求不得再影响新页。
  const sequence = useRef(0);
  useEffect(() => () => { sequence.current++; }, []);
  async function load() {
    if (busy || before === null) return;
    const token = ++sequence.current;
    setBusy(true);
    setFailed(false);
    setExpanded(true);
    try {
      const page = await workHistory(id, version, before);
      if (token !== sequence.current) return;
      setItems([...items, ...page.history]);
      setBefore(page.before);
    } catch (error) {
      if (token !== sequence.current) return;
      setItems([]);
      setBefore(undefined);
      setFailed(true);
      const status = (error as { status?: number } | null)?.status;
      if (status === 401 || status === 403 || status === 404) onAccessLost?.();
    } finally {
      if (token === sequence.current) setBusy(false);
    }
  }
  function collapse() {
    sequence.current++;
    setItems([]);
    setExpanded(false);
    setBefore(undefined);
    setBusy(false);
    setFailed(false);
  }
  return <>
    {archived && <Button size="small" aria-expanded={expanded}
      onClick={expanded ? collapse : () => void load()}>
      {expanded ? "收起" : "查看"}版本 {version} 的调查记录
    </Button>}
    {archived && expanded && busy && items.length === 0 && <span role="status"> 正在读取调查记录</span>}
    {items.map(entry => {
      const info = entry.details;
      return <Typography.Paragraph key={entry.revision} style={{ marginBlock: 8 }}>
        {new Date(entry.at).toLocaleString()} · {entry.actor} · {actionText[entry.operation]}
        {info?.previous_assignee && ` · 原接手人 ${info.previous_assignee}`}
        {info?.previous_owner && ` · 原负责人 ${info.previous_owner}`}
        {["escalate", "reassign"].includes(entry.operation) && ` → ${info?.assignee ?? "升级队列"}`}
        {info?.outcome === "legacy" ? " · 历史复核未明确结论" : info?.outcome && ` · ${outcomes[info.outcome]}`}
        {info?.takeover_basis && ` · ${info.takeover_basis === "overdue" ? "已超期" : "原指派不可用"}`}
        {info?.follow_up_owner && ` · 后续责任人 ${info.follow_up_owner}`}
        {info?.follow_up_ticket && ` · 关联工单 ${info.follow_up_ticket}`}
        {info?.reviewer && ` · 原复核人 ${info.reviewer}`} · {entry.reason}
      </Typography.Paragraph>;
    })}
    {failed && <Typography.Text type="danger">调查记录不可访问，请刷新核对权限</Typography.Text>}
    {expanded && before !== null && (!archived || failed || items.length > 0) &&
      <Button size="small" loading={busy} onClick={() => void load()}>
      {items.length ? "更早调查记录" : "查看调查记录"}
    </Button>}
  </>;
}

export default function IncidentWorkPanel({ id, version, task, reload }: {
  id: string; version?: number; task?: CaseWork; reload: () => void;
}) {
  if (!task || !version) return null;
  const stamp = JSON.stringify([id, version, task.revision, task.mine, task.can_work,
    task.sender, task.assignee, task.operations, task.can_nominate]);
  return <WorkForm key={stamp} id={id} version={version} task={task} reload={reload} />;
}

function WorkForm({ id, version, task, reload }: {
  id: string; version: number; task: CaseWork; reload: () => void;
}) {
  const [assignee, setAssignee] = useState("");
  const [verified, setVerified] = useState("");
  const [outcome, setOutcome] = useState<WorkOutcome>();
  const [reason, setReason] = useState("");
  const [ticket, setTicket] = useState("");
  const [own, setOwn] = useState(false);
  const [busy, setBusy] = useState(false);
  const active = useRef(false);
  const { message } = App.useApp();
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  // 旧版服务没有操作清单，只保留未分配新案的领取入口。
  const fallback: Operation[] = task.state === "open" && !task.owner ? ["claim"] : [];
  const operations = task.can_work ? task.operations ?? fallback : [];
  const target = assignee.trim();
  const canNominate = task.can_nominate && operations.some(op => op === "escalate" || op === "reassign");
  const followUp = operations.includes("resolve") && task.review_outcome === "response_required";
  const reference = ticket.trim();
  const validTicket = !reference || (/^[A-Za-z0-9][A-Za-z0-9._/-]{2,95}$/.test(reference) && /[0-9]/.test(reference));
  const verify = async () => {
    if (busy || !target || !canNominate) return;
    setBusy(true);
    try {
      const { data } = await verifyWorkAssignee(id, {
        assignee: target, revision: task.revision, publication_version: version,
      });
      if (!active.current) return;
      if (data.assignee !== target) throw new Error("接手人不匹配");
      setVerified(data.assignee);
    } catch {
      if (!active.current) return;
      setVerified("");
      message.error("未能核验接手人，请核对账号、值班名册和案件权限");
    } finally {
      if (active.current) setBusy(false);
    }
  };
  const disabled = (op: Operation) =>
    busy || (op !== "claim" && (reason.match(/[\p{L}\p{N}]/gu)?.length ?? 0) < 4)
    || (op === "review" && !outcome)
    || (op === "reassign" && !target)
    || ((op === "escalate" || op === "reassign") && !!target && verified !== target)
    || (op === "resolve" && (!!outcome || (followUp && (!validTicket || (!own && !reference)))));
  const submit = async (operation: Operation) => {
    if (disabled(operation) || !operations.includes(operation)) return;
    setBusy(true);
    try {
      await updateIncidentWork(id, { publication_version: version, revision: task.revision,
        operation, reason: reason.trim(),
        ...((operation === "escalate" || operation === "reassign") && target ? { assignee: target } : {}),
        ...(operation === "review" ? { outcome } : {}),
        ...(operation === "resolve" && followUp && own ? { follow_up_self: true } : {}),
        ...(operation === "resolve" && followUp && reference ? { follow_up_ticket: reference } : {}),
      });
      if (active.current) message.success("调查记录已更新");
    } catch {
      if (active.current) message.error("调查提交未确认，正在重新核对证据和权限");
    } finally {
      if (active.current) {
        setBusy(false);
        reload();
      }
    }
  };
  return <Card size="small" title="人工调查" style={{ marginBlock: 16 }} extra={<WorkStatus task={task} />}>
    <Typography.Paragraph type="secondary">
      调查时限 {task.due_at ? new Date(task.due_at).toLocaleString() : "待同步"} · 办结仅适用于当前证据版本，不会下发命令或关闭关联事件。
    </Typography.Paragraph>
    {task.sender && <Typography.Paragraph>交接发起人 {task.sender}</Typography.Paragraph>}
    {task.takeover_basis && <Typography.Paragraph type="warning">
      {task.takeover_basis === "overdue" ? "调查已超期" : "当前指派已无法核实"}，填写依据后可以接管。
    </Typography.Paragraph>}
    {task.state === "reviewed" && !operations.includes("resolve") && task.mine && task.can_work &&
      <Typography.Paragraph type="warning">旧复核缺少明确结论，请重新复核。</Typography.Paragraph>}
    {operations.length > 0 && <Space direction="vertical" style={{ width: "100%" }}>
      {canNominate && <Space wrap>
        <Input aria-label="接手人账号" disabled={busy}
          placeholder={operations.includes("reassign") ? "新的接手人账号" : "留空转升级队列"}
          value={assignee} maxLength={256} onChange={e => {
            setAssignee(e.target.value);
            setVerified("");
          }} />
        <Button disabled={!target || busy || verified === target} onClick={() => void verify()}>核验接手人</Button>
        {verified && <Tag color="green">已核验 {verified}</Tag>}
      </Space>}
      {operations.includes("escalate") && !canNominate &&
        <Typography.Text type="secondary">当前仅可转入升级队列，由其他有权调查员领取。</Typography.Text>}
      {operations.includes("review") && <Select aria-label="复核结论" allowClear placeholder="选择复核结论"
        disabled={busy} style={{ width: 170 }} value={outcome} onChange={setOutcome}
        options={Object.entries(outcomes).map(([value, label]) => ({ value, label }))} />}
      {followUp && <Space direction="vertical">
        <Typography.Text>要求处置，办结前请确认后续责任人或填写工单编号。</Typography.Text>
        <Checkbox disabled={busy} checked={own} onChange={e => setOwn(e.target.checked)}>由我负责后续处置</Checkbox>
        <Input aria-label="后续工单号" placeholder="外部工单编号，例如 SOC-123" disabled={busy}
          status={validTicket ? undefined : "error"} value={ticket} maxLength={96} onChange={e => setTicket(e.target.value)} />
      </Space>}
      <Input.TextArea aria-label="调查依据" disabled={busy} value={reason} maxLength={500} onChange={e => setReason(e.target.value)}
        placeholder="填写至少四个有效文字或数字作为依据。请勿填入凭据。" />
      <Space wrap>
        {operations.map((op, i) => <Button key={op} type={i === 0 ? "primary" : "default"}
          disabled={disabled(op)} onClick={() => void submit(op)}>{actionText[op]}</Button>)}
      </Space>
    </Space>}
    <WorkHistory key={task.revision} id={id} version={version} initial={task.history} />
  </Card>;
}
