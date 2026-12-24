import { useEffect, useRef, useState } from "react";
import { Alert, Button, Collapse, Modal, Select, Space, Spin, Tag, Typography } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import {
  getProbeReview, submitProbeReview,
  type Finding, type ReviewMode, type ReviewSnapshot, type ReviewState,
} from "../../services/probeReviewApi";
import EventActionDraftPanel from "./EventActionDraftPanel";

const relationships = {
  anchor: "触发", same_process: "同进程", same_execution: "同次执行",
  parent_child: "父子进程", shared_context: "仅上下文",
};
const findings = { supports: "支持告警", contradicts: "反驳告警", inconclusive: "无法判断" };
const statuses = { pending: "等待回传", reported: "设备已回报", unverified: "未核验", conflict: "核验冲突" };
const conclusions = { insufficient: "证据不足", suspicious: "存在疑点", likely_benign: "倾向正常" };

function Sources({ snapshot, references }: { snapshot: ReviewSnapshot; references?: number[] }) {
  return <ol style={{ paddingInlineStart: 26, maxHeight: 275, overflow: "auto" }}>
    {snapshot.facts.map((item, i) => (
      <li key={item.id} style={{ padding: "5px 0", overflowWrap: "anywhere", borderBottom: "1px solid #eef1f4" }}>
        <Tag color={item.relation === "shared_context" ? "default" : "blue"}>{relationships[item.relation]}</Tag>
        {references?.includes(i + 1) && <Tag color="cyan">已引用</Tag>}
        {item.name} · {new Date(item.time).toLocaleString()} <Typography.Text code>{item.id}</Typography.Text>
        {item.observations?.length ? <div>观测属性：{item.observations.join(" · ")}</div> : null}
      </li>
    ))}
  </ol>;
}

function Delta({ change }: { change: ReviewState["delta"] }) {
  return <div style={{ overflowWrap: "anywhere" }}>
    新增 {change.added.length} · 更新 {change.changed.length} · 移出窗口 {change.removed.length}
    {" · "}缺口新增 {change.new_gaps.length} / 解除 {change.resolved.length}
    {change.collection_changed && " · 补证状态变化"}
    {([["新增", change.added], ["更新", change.changed], ["移出", change.removed]] as const)
      .map(([label, ids]) => ids.length > 0 && <div key={label}>{label}：{ids.join("、")}</div>)}
  </div>;
}

function ReviewHistory({ state }: { state: ReviewState }) {
  return <Collapse size="small" defaultActiveKey={[String(state.revision)]}
    items={state.history.map(({ revision, assessment, principal, created_at, snapshot, delta }) => ({
      key: String(revision),
      label: `版本 ${revision} · ${assessment ? conclusions[assessment.conclusion] : "证据基线"} · ${new Date(created_at).toLocaleString()}`,
      children: <>
        <Typography.Text type="secondary">发起人 {principal} · {assessment?.model ?? "未调用模型"}</Typography.Text>
        {assessment && <>
          <p><b>模型意见：</b>{assessment.explanation}</p>
          <p><b>另一种解释：</b>{assessment.alternative}</p>
          <p><b>下一步核查：</b>{assessment.next_check}</p>
          引用记录：{assessment.references.map((index) => `#${index}`).join("、")}
        </>}
        {delta && <Delta change={delta} />}
        {snapshot.gaps.map((key) => <div key={key}>当时缺口：{state.gap_labels[key] ?? key}</div>)}
        {snapshot.collections.map((item) => <div key={item.id}>
          {item.command_id} · {statuses[item.status]} {item.digest_verified && "· 摘要一致 "}
          {item.finding && `${item.reviewer}：${findings[item.finding]}`}
        </div>)}
        <Sources snapshot={snapshot} references={assessment?.references} />
      </>,
    }))} />;
}

function suggestion(snapshot: ReviewSnapshot) {
  const anchor = snapshot.facts[0];
  if (!anchor) return null;
  const process = ["A1_PROCESS", "A4_MEM_INJECT"].includes(anchor.category);
  const question = process
    ? "核对进程实例和父子关系，确认是否有独立行为佐证。当前快照不能证明历史进程状态。"
    : "核对告警前后的探针日志，确认是否存在同一主体的独立行为，并排除采集缺口。";
  return { kind: process ? "processes" as const : "log" as const, reason: question };
}

export default function ProbeReviewPanel({ eventId, deviceId, onNavigate, onCreated }: {
  eventId: string;
  deviceId: string;
  onNavigate: (key: string) => void;
  onCreated: () => void;
}) {
  const [state, setState] = useState<ReviewState>();
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const [loading, setLoading] = useState(true);
  const [mode, setMode] = useState<ReviewMode>();
  const [confirm, setConfirm] = useState(false);
  const [marks, setMarks] = useState<Record<string, Finding>>({});
  const posting = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setConfirm(false);
    setError("");
    setMarks({});
    void getProbeReview(eventId, controller.signal).then((result) => {
      if (!controller.signal.aborted) setState(result);
    }).catch(() => {
      if (!controller.signal.aborted) setError("无法更新证据，请检查当前访问权限和设备来源后重试。");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [eventId, reload]);

  const retry = <Button size="small" icon={<ReloadOutlined />} disabled={!!mode}
    loading={loading} onClick={() => setReload((v) => v + 1)}>刷新证据</Button>;
  if (!state) return loading ? <Spin /> : <Alert type="error" message={error} action={retry} />;

  const { current, history, revision, fingerprint, can_review, can_request } = state;
  const same = history[0]?.fingerprint === fingerprint && !Object.keys(marks).length;
  const busy = loading || !!mode || !!error;
  const supplement = suggestion(current);
  const save = async (selected: ReviewMode) => {
    if (posting.current || busy || !can_review) return;
    posting.current = true;
    setMode(selected);
    setConfirm(false);
    try {
      await submitProbeReview(eventId, state, selected, marks);
      setReload((v) => v + 1);
    } catch {
      setError("复核未确认。请先刷新检查版本、授权和模型状态，避免重复提交。");
    } finally {
      posting.current = false;
      setMode(undefined);
    }
  };

  return <Space direction="vertical" size={12} style={{ width: "100%", marginBottom: 16 }}>
    <Space wrap>
      <Typography.Title style={{ margin: 0 }} level={5}>证据复核</Typography.Title>
      <Tag color={current.gaps.length ? "gold" : "cyan"}>{current.facts.length} 条观测 · {current.gaps.length} 个缺口</Tag>
      {retry}
      <Button type="link" onClick={() => onNavigate("timeline")}>查看进程树与时间线</Button>
    </Space>
    {error && <Alert type="error" showIcon message={error} description="下方为上次读取的记录，刷新成功前不能提交。" />}
    {revision > 0 && (history[0]?.fingerprint !== fingerprint
      ? <Alert type="info" message={`证据已变化 · 与版本 ${revision} 比较`} description={<Delta change={state.delta} />} />
      : <Typography.Text type="secondary">与版本 {revision} 一致，无新增证据。</Typography.Text>)}
    {current.gaps.length > 0 && <div style={{ paddingLeft: 12, borderLeft: "3px solid #d48806" }}>
      {current.gaps.map((key) => <div key={key}>{state.gap_labels[key] ?? key}</div>)}
    </div>}
    <Collapse size="small" items={[{
      key: "records", label: `本次来源记录（${current.facts.length}）`, children: <Sources snapshot={current} />,
    }]} />
    {current.collections.map((item) => (
      <Space wrap key={item.id}>
        <Tag>{statuses[item.status]}</Tag><Typography.Text code>{item.command_id}</Typography.Text>
        {item.digest_verified && <Tag color="cyan">下载摘要一致</Tag>}
        {item.finding && <span>{item.reviewer}：{findings[item.finding]}</span>}
        {can_review && state.attestable.includes(item.id) && (
          <Select placeholder="已核对内容，登记判断" style={{ minWidth: 200 }} disabled={busy}
            aria-label={`制品判断 ${item.command_id}`} value={marks[item.id]}
            onChange={(v: Finding) => setMarks((prev) => ({ ...prev, [item.id]: v }))}
            options={Object.entries(findings).map(([value, label]) => ({ value, label }))} />
        )}
      </Space>
    ))}
    {current.collections.length > 0 && <div>
      下载摘要一致仅证明文件一致。仅本人有权下载且已完成校验后，才可核对内容并登记判断。
      <Button type="link" onClick={() => onNavigate("writeback")}>查看回执和下载核验</Button>
    </div>}
    {can_review ? <Space wrap>
      <Button onClick={() => void save("checkpoint")} disabled={busy || same} loading={mode === "checkpoint"}>
        {revision ? "保存证据变更" : "保存证据基线"}
      </Button>
      <Button type="primary" onClick={() => setConfirm(true)} loading={mode === "analyse"}
        disabled={busy || !state.model || (same && !!history[0]?.assessment)}>
        {history.some((row) => row.assessment) ? "根据新证据复核" : "手动 AI 复核"}
      </Button>
      <Typography.Text type="secondary">独立记录，不会改变案件结论或执行处置。</Typography.Text>
    </Space> : <Typography.Text type="secondary">当前账号只能查看复核记录。</Typography.Text>}
    {supplement && current.gaps.length > 0 && !busy && (can_request
      ? (!revision || !same
        ? <Typography.Text type="secondary">补证建议：{supplement.reason} 请先保存当前证据，以便回传后比较。</Typography.Text>
        : <EventActionDraftPanel eventId={eventId} deviceId={deviceId} supplement={supplement}
          onCreated={() => { setReload((v) => v + 1); onCreated(); onNavigate("actions"); }} />)
      : <Typography.Text type="secondary">补证建议：{supplement.reason} 本账号不能下发取证，请交由有权限的人员送审。</Typography.Text>)}
    {history.length > 0 && <ReviewHistory key={revision} state={state} />}
    <Modal title="确认调用模型复核" open={confirm} onCancel={() => setConfirm(false)}
      onOk={() => void save("analyse")} okText="确认复核" cancelText="取消">
      将向 {state.model} 发送结构化的事件类型、相对时间、关联维度、观测与签名状态、证据缺口与人工判断统计。
      不包含原始日志、设备标识、路径或文件内容。
      {state.model_state === "mock" ? "当前为模拟模型，不产生供应商账单。" : `价格状态：${state.price_status ?? "待核"}。`}
      此操作只生成复核意见，不会改变案件结论或执行处置。
    </Modal>
  </Space>;
}
