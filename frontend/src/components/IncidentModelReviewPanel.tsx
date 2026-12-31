import { Alert, Button, Card, Input, Modal, Space, Tag, Typography } from "antd";
import { useEffect, useRef, useState } from "react";
import {
  admissionLabel,
  conclusionLabel,
  confirmIncidentModelReview,
  getIncidentModelReview,
  riskReasons,
  type IncidentModelReview,
} from "../services/incidentApi";

interface Props {
  incidentId: string;
  version?: string;
  publication?: number;
  lazy?: boolean;
  refresh: () => void;
  unavailable: () => void;
}

const categoryText: Record<string, string> = {
  login: "登录", anomalous_login: "异常登录", privilege_change: "权限变更",
  sensitive_access: "敏感读取", bulk_read: "批量读取", egress: "上传",
};

function isStale(data: IncidentModelReview, version?: string, publication?: number, lazy?: boolean) {
  if (data.reason === "evidence_changed") return true;
  if (data.publication_version != null && data.publication_version !== publication) return true;
  if (!data.eligible && !data.review) return false;
  if (!version || version !== data.case_version || !data.fingerprint) return true;
  if (lazy && data.publication_version == null) return true;
  const { review, projection } = data;
  if (!review) return false;
  return review.case_version !== version || review.evidence_fingerprint !== data.fingerprint ||
    (lazy && !projection) || (projection != null && review.references.some(index =>
      !projection.steps.some(step => step.index === index)));
}

function ReviewEvidence({ data }: { data: IncidentModelReview }) {
  const { projection, review } = data;
  return <>
    {projection && (
      <div style={{ marginBlock: 12 }}>
        <Typography.Text strong>脱敏证据 · 相对首步时间</Typography.Text>
        <div style={{ maxHeight: 200, overflowY: "auto" }}>
          {projection.steps.map(step => (
            <div key={step.index} style={{ marginBlock: 4 }}>
              <Tag>步骤 {step.index}</Tag>{categoryText[step.category] ?? "其他证据"}
              <Typography.Text type="secondary"> · +{step.seconds} 秒 </Typography.Text>
              {review?.references.includes(step.index) && <Tag color="blue">研判引用</Tag>}
            </div>
          ))}
        </div>
        {projection.gaps.length > 0 && <Typography.Text type="warning">
          待核实 · {projection.gaps.map(code => riskReasons[code] ?? "证据存在缺口").join("、")}
        </Typography.Text>}
      </div>
    )}
    {review && (
      <div>
        <Typography.Paragraph>
          <Tag color={review.simulated ? "orange" : "blue"}>{review.simulated ? "模拟研判" : "本版研判"}</Tag>
          {data.reused && <Tag>已复用本版结果</Tag>}
          <strong>{conclusionLabel[review.conclusion] ?? "待人工判断"}</strong>
          {review.references.length > 0 && ` · 引用步骤 ${review.references.join("、")}`}
        </Typography.Paragraph>
        {review.explanation && <Typography.Paragraph>依据 · {review.explanation}</Typography.Paragraph>}
        {review.alternative && <Typography.Paragraph>其他解释 · {review.alternative}</Typography.Paragraph>}
        {review.next_check && <Typography.Paragraph>下一步核实 · {review.next_check}</Typography.Paragraph>}
        <Typography.Paragraph type="secondary">
          模型 {review.model_name}
          {review.actor && ` · 发起人 ${review.actor}`}
          {review.created_at && ` · ${new Date(review.created_at).toLocaleString()}`}
          {review.reason && <><br />审阅理由 · {review.reason}</>}
        </Typography.Paragraph>
      </div>
    )}
  </>;
}

function statusOf(error: unknown) {
  return error && typeof error === "object" && "status" in error ? error.status : undefined;
}

export default function IncidentModelReviewPanel({
  incidentId, version, publication, lazy, refresh, unavailable,
}: Props) {
  const [attempt, setAttempt] = useState(lazy ? 0 : 1);
  const [data, setData] = useState<IncidentModelReview | null>(null);
  const [error, setError] = useState("");
  const [reason, setReason] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const post = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!attempt) return;
    const controller = new AbortController();
    setError("");
    setData(null);
    setConfirming(false);
    setReason("");
    setSubmitting(false);
    getIncidentModelReview(incidentId, controller.signal).then(({ data }) => {
      if (!controller.signal.aborted) setData(data);
    }).catch(failure => {
      if (controller.signal.aborted) return;
      const status = statusOf(failure);
      if (status === 401 || status === 403 || status === 404) return unavailable();
      setError(status === 409 ? "案件或证据已变化，请刷新案件" : "研判准入暂不可用");
    });
    return () => {
      controller.abort();
      post.current?.abort();
      post.current = null;
    };
  }, [incidentId, version, publication, attempt, unavailable]);

  const stale = data && isStale(data, version, publication, lazy);
  const allowed = !stale && data?.eligible === true && data.can_confirm === true && !data.review &&
    data.in_progress === false && !!data.projection?.steps.length && data.publication_version === publication &&
    !!data.fingerprint?.match(/^[a-f0-9]{64}$/) && !!version && version === String(publication);
  const validReason = (reason.match(/[\p{L}\p{N}]/gu)?.length ?? 0) >= 4 && reason.length <= 500;

  async function submit() {
    if (!allowed || !validReason || !data?.fingerprint || !version || post.current) return;
    const controller = new AbortController();
    post.current = controller;
    setSubmitting(true);
    setConfirming(false);
    setReason("");
    try {
      const { data: saved } = await confirmIncidentModelReview(
        incidentId, data.fingerprint, version, reason, controller.signal);
      if (controller.signal.aborted) return;
      if (isStale(saved, version, publication, lazy) || saved.fingerprint !== data.fingerprint) {
        setError("证据已更新，请刷新案件后重新核对");
        setData(null);
      } else {
        setData(saved);
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      setData(null);
      const status = statusOf(failure);
      if (status === 401 || status === 403 || status === 404) return unavailable();
      setError(status === 409 ? "案件已变化或正在研判，请重新核对"
        : status === 422 ? "研判请求未通过检查，请核对审阅理由并移除敏感内容"
        : "研判结果尚未确认，请查询本版结果。请勿重复提交。");
    } finally {
      if (!controller.signal.aborted) {
        post.current = null;
        setSubmitting(false);
      }
    }
  }

  const load = () => setAttempt(value => value + 1);
  return <Card size="small" title="只读模型研判" style={{ marginBlock: 12 }}>
    <Typography.Paragraph type="secondary">
      {publication && `证据版本 ${publication} · `}模型建议仅供人工复核，不会创建处置或办结案件。
    </Typography.Paragraph>
    {!attempt ? <Button onClick={load}>查看研判依据</Button>
      : stale || error ? <Alert type="warning" showIcon message={error || "证据版本已变化，请刷新后再确认"}
        action={<Space wrap>
          {error && <Button onClick={load}>查询本版结果</Button>}
          <Button onClick={refresh}>刷新案件</Button>
        </Space>} />
      : !data ? <Typography.Text>正在核对研判资格…</Typography.Text>
      : <>
        {!data.eligible && <Alert type="info" showIcon message="不能调用模型"
          description={admissionLabel[data.reason ?? ""] ?? "当前案件不符合研判要求"} />}
        {data.network === "connect_unverified" && <Alert type="info" showIcon
          message="外联未证实，不能据此认定数据外传。" />}
        <ReviewEvidence data={data} />
        <Space wrap>
          {submitting || data.in_progress ? <Typography.Text>正在研判，请稍后查询</Typography.Text>
            : allowed ? <Button type="primary" onClick={() => setConfirming(true)}>
              {data.simulated ? "发起模拟研判" : "发起只读研判"}
            </Button>
            : data.eligible && !data.review && <Typography.Text type="secondary">
              {data.can_confirm ? "研判依据不完整，无法发起" : admissionLabel[data.reason ?? ""] ?? "仅可查看，当前无发起权限"}
            </Typography.Text>}
          {!submitting && <Button onClick={load}>{data.in_progress ? "查询本版结果" : "重新核对"}</Button>}
        </Space>
        {confirming && <Modal title="确认调用模型" open okText="确认研判" cancelText="取消"
          onCancel={() => { setConfirming(false); setReason(""); }}
          okButtonProps={{ disabled: !validReason || !allowed }}
          onOk={() => void submit()}>
          <Typography.Paragraph>
            即将复核版本 {publication} 的 {data.projection?.steps.length} 条脱敏步骤。只发送步骤序号、类别、
            相对时间和证据缺口。审阅理由用于留档，请勿填入凭据或个人信息。
          </Typography.Paragraph>
          <Input.TextArea aria-label="审阅理由" placeholder="填写需核实的问题，至少 4 个文字或数字"
            value={reason} showCount maxLength={500} rows={3} onChange={event => setReason(event.target.value)} />
        </Modal>}
      </>}
  </Card>;
}
