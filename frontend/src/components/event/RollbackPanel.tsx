import { Alert, Button, Input, Modal, Space, Tag, Typography } from "antd";
import { useEffect, useRef, useState } from "react";
import { apiClient } from "../../services/apiClient";
import type { Action } from "../../types/action";

interface History {
  items: Array<{ action_id: string; source_action_id: string; operation: string;
    status: string; readback: string | null; automatic: boolean }>;
  manual: Array<{ action_id: string | null; reason: string }>;
}

const reversible = new Set(["ADD_APP_RUNNING_CONTROL_RULE", "UPDATE_WATCH_DIRS",
  "SET_MUTE_POLICY", "SET_DISABLE_POLICY", "ISOLATE_HOST", "QUARANTINE_FILE"]);

export function RollbackPanel({ eventId, actions, disabled, onChange }: {
  eventId: string; actions: Action[]; disabled: boolean; onChange: () => void;
}) {
  const [history, setHistory] = useState<History>();
  const [selection, setSelection] = useState<string>();
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [version, refresh] = useState(0);
  const alive = useRef(true);
  const path = "/events/" + encodeURIComponent(eventId);
  const signature = actions.map(a => a.action_id + a.status).join("-");
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  useEffect(() => {
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const { data } = await apiClient.get<History>(path + "/rollbacks", {signal: ctrl.signal});
        if (ctrl.signal.aborted) return;
        setHistory(data);
        if (data.items.some(r => ["approved", "executing", "pending"].includes(r.status))) {
          timer = setTimeout(load, 4000);
        }
      } catch {
        if (!ctrl.signal.aborted) setHistory(undefined);
      }
    }
    void load();
    return () => { ctrl.abort(); clearTimeout(timer); };
  }, [path, version, signature]);

  const eligible = actions.filter(a => a.action_category === "response" &&
    a.status === "success" && reversible.has(a.tool_name ?? "") &&
    !history?.items.some(r => r.source_action_id === a.action_id));
  async function submit() {
    if (!selection || !reason.trim() || pending || disabled) return;
    setPending(true);
    try {
      const url = selection === "*" ? path : "/actions/" + encodeURIComponent(selection);
      const { data } = await apiClient.post(url + "/rollback", {reason: reason.trim()});
      if (!alive.current) return;
      const results = Array.isArray(data) ? data : [data];
      setError(results.some(r => !r.rollback_action_id) ? "有动作无法安全恢复，请查看人工复核记录。" : "");
      setSelection(undefined);
      setReason("");
      refresh(v => v + 1);
      onChange();
    } catch {
      if (alive.current) setError("未能确认回滚申请。请刷新核对设备权限和动作状态。");
    } finally {
      if (alive.current) setPending(false);
    }
  }
  return <Space direction="vertical" style={{width:"100%", marginBlock:12}}>
    <Space wrap>
      <Typography.Text strong>回滚与复核</Typography.Text>
      <Button size="small" onClick={() => refresh(v => v + 1)}>刷新状态</Button>
      {!disabled && history && eligible.length > 1 &&
        <Button onClick={() => setSelection("*")}>回滚事件处置</Button>}
    </Space>
    {!history && <Typography.Text type="secondary">暂无可用的回滚状态</Typography.Text>}
    {history && !history.items.length && !history.manual.length &&
      <Typography.Text type="secondary">尚无回滚记录</Typography.Text>}
    {error && <Alert type="warning" message={error} />}
    {history?.items.map(r => <Space key={r.action_id} wrap>
      <Tag>{r.automatic ? "自动" : "人工"}</Tag>
      <Typography.Text>{r.operation} · {r.source_action_id}</Typography.Text>
      {r.status === "success" && r.readback === "readback_verified"
        ? <Tag color="green">已恢复，读回通过</Tag>
        : ["pending","approved","executing"].includes(r.status)
          ? <Tag color="blue">等待回执</Tag> : <Tag color="red">待复核 · {r.status}</Tag>}
    </Space>)}
    {history?.manual.map((m,i) => <Alert key={i} type="warning" showIcon
      message={`高优人工复核 · ${m.action_id ?? eventId} · ${m.reason}`} />)}
    {history && !disabled && eligible.map(a =>
      <Button key={a.action_id} onClick={() => setSelection(a.action_id)}>
        回滚 {a.action_name} · {a.target}
      </Button>)}
    <Modal title="确认回滚处置" open={!!selection} onCancel={() => setSelection(undefined)}
      okText="确认回滚" cancelText="取消" onOk={() => void submit()} confirmLoading={pending}
      okButtonProps={{disabled: disabled || !reason.trim()}} closable={!pending}
      cancelButtonProps={{disabled:pending}} maskClosable={false} keyboard={!pending}>
      <p>{selection === "*" ? "按执行顺序逆序复核所有处置" : selection}。只有恢复命令读回通过后才标记已恢复。</p>
      <Input.TextArea value={reason} onChange={e => setReason(e.target.value)}
        maxLength={256} placeholder="填写回滚原因" />
    </Modal>
  </Space>;
}
