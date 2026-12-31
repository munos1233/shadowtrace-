import { useEffect, useRef, useState } from "react";
import { Alert, Button, Card, Form, Input, Select, Space, Typography, message } from "antd";
import {
  createActionDraft,
  getInvestigationCapability,
  type ActionDraftPreview,
  type InvestigationCapability,
  type ResponseOperation,
} from "../../services/eventApi";
import { ApiError } from "../../services/apiClient";
import { usableChannel } from "../../utils/adapterChannel";
import AdapterStatus from "./AdapterStatus";

const rejectionLabels: Record<string, string> = {
  preview_changed: "对象或申请内容已变化，请重新预览",
  unlinked_target_reason_required: "手填目标尚无本案证据关联，请填写业务依据后重新预览",
  no_permission: "当前账号缺少处置权限",
  operation_not_supported: "当前来源不支持该操作",
  operation_not_allowed: "当前来源未授权该操作",
  no_capability: "当前来源不支持该操作",
  no_evidence: "事件缺少可操作的目标归因",
};

type Preview = { requestId: string; actionId: string; value: ActionDraftPreview };

function operationKey(item: ResponseOperation) {
  return JSON.stringify([item.operation_code, item.target_type]);
}

function operationCatalog(data: InvestigationCapability): ResponseOperation[] {
  const operations = data.response_operations;
  if (!usableChannel(data) || !Array.isArray(operations)) return [];
  const seen = new Set<string>();
  for (const operation of operations) {
    if (!operation || ![operation.operation_code, operation.target_type,
      operation.display_name, operation.action_level].every(value => typeof value === "string" && value.trim()) ||
      seen.has(operationKey(operation))) return [];
    seen.add(operationKey(operation));
  }
  return operations;
}

interface DraftProps {
  eventId: string;
  connectorId?: string | null;
  onCreated?: () => void;
}

export default function EventActionDraftPanel(props: DraftProps) {
  // 切换来源或事件时卸载所有表单状态，旧预览不能跨事件使用。
  return <DraftForm key={JSON.stringify([props.eventId, props.connectorId])} {...props} />;
}

function DraftForm({ eventId, connectorId, onCreated }: DraftProps) {
  const [capability, setCapability] = useState<InvestigationCapability>();
  const [loadFailed, setLoadFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const [operation, setOperation] = useState<string>();
  const [preview, setPreview] = useState<Preview | null>(null);
  const [rejection, setRejection] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const active = useRef(false);
  const [form] = Form.useForm<{ target: string; reason?: string }>();
  const unlinked = preview?.value.target_evidence === "manual_unlinked";
  const catalog = capability ? operationCatalog(capability) : [];
  const selected = operation ? catalog.find(item => operationKey(item) === operation) : catalog[0];

  useEffect(() => {
    active.current = true;
    let current = true;
    async function load() {
      try {
        const { data } = await getInvestigationCapability(eventId);
        if (data.event_id !== eventId || !connectorId || data.connector_id !== connectorId) {
          throw new Error("来源未绑定");
        }
        if (current) setCapability(data);
      } catch {
        if (current) setLoadFailed(true);
      }
    }
    if (connectorId) void load();
    else setLoadFailed(true);
    return () => { current = false; active.current = false; };
  }, [eventId, connectorId, reload]);

  const refresh = () => {
    setCapability(undefined);
    setLoadFailed(false);
    setRejection("");
    setOperation(undefined);
    setPreview(null);
    setReload(value => value + 1);
  };

  const submit = async () => {
    if (!selected || !connectorId || submitting) return;
    setSubmitting(true);
    setRejection("");
    try {
      const values = await form.validateFields().catch(() => null);
      if (!values || !active.current) return;
      const requestId = preview?.requestId ?? "draft-" + crypto.randomUUID();
      const payload = {
        request_id: requestId,
        preview_only: !preview,
        preview_hash: preview?.value.preview_hash,
        device_id: connectorId,
        operation_code: selected.operation_code,
        target_type: selected.target_type,
        target: values.target.trim(),
        parameters: {},
        reason: values.reason?.trim() || undefined,
      };
      const { data } = await createActionDraft(eventId, payload);
      if (!active.current) return;
      const fresh = data.preview;
      if (!fresh || !data.action_id || fresh.device_id !== connectorId ||
          fresh.operation_code !== payload.operation_code || fresh.target_type !== payload.target_type ||
          fresh.target !== payload.target || !/^[a-f0-9]{64}$/.test(fresh.preview_hash) ||
          (preview && (fresh.preview_hash !== preview.value.preview_hash ||
            data.action_id !== preview.actionId))) {
        setRejection("返回内容与草案不一致，请核对审批记录。");
        setPreview(null);
        return;
      }
      if (!preview) {
        setPreview({ requestId, actionId: data.action_id, value: fresh });
        return;
      }
      message.success(data.idempotent ? "该草案已有审批记录" : "处置草案已提交审批");
      setPreview(null);
      form.resetFields();
      onCreated?.();
    } catch (error) {
      if (!active.current) return;
      const code = error instanceof ApiError ? String(error.details?.reason || error.error_code) : "";
      if (error instanceof ApiError && [401, 403, 404, 409, 422].includes(error.status ?? 0)) {
        setPreview(null);
        setCapability(undefined);
        setLoadFailed(true);
      }
      setRejection(rejectionLabels[code] ??
        (preview ? "提交结果未知，请先核对审批记录。原样重试会使用相同请求编号。" : "预览未确认，请刷新后重试。"));
    } finally {
      if (active.current) setSubmitting(false);
    }
  };

  return (
    <Card size="small" title="人工处置草案" style={{ marginBottom: 12 }}
      extra={<Button type="link" disabled={submitting} onClick={refresh}>刷新操作目录</Button>}>
      {rejection && <Alert type="error" showIcon message={rejection} style={{ marginBottom: 12 }} />}
      {capability && <AdapterStatus channel={capability} />}
      {!selected ? (
        <Typography.Paragraph type="secondary">
          {loadFailed ? "无法核实事件来源或处置权限，请重新读取。"
            : !capability ? "正在核对操作目录…"
            : "此事件当前没有可用的人工操作，仍可查看调查证据。"}
        </Typography.Paragraph>
      ) : (
        <Form form={form} layout="vertical" disabled={submitting}
          onValuesChange={() => { setPreview(null); setRejection(""); }}>
          <Form.Item label="操作">
            <Select
              aria-label="选择处置操作"
              value={operationKey(selected)}
              options={catalog.map(item => ({
                value: operationKey(item),
                label: [item.display_name, item.target_type, item.action_level.toUpperCase()].join(" · "),
              }))}
              onChange={value => {
                setOperation(value);
                form.resetFields();
                setPreview(null);
                setRejection("");
              }}
            />
          </Form.Item>
          <Form.Item name="target" label="目标" rules={[{ required: true, whitespace: true, message: "请填写处置目标" }]}>
            <Input placeholder={"目标类型 " + selected.target_type} maxLength={4096} />
          </Form.Item>
          <Form.Item name="reason" label="依据">
            <Input.TextArea rows={2} />
          </Form.Item>
          {preview && (
            <Alert
              type={unlinked ? "warning" : "info"} showIcon style={{ marginBottom: 10 }}
              message={preview.value.expected_outcome}
              description={<Space direction="vertical" size={2}>
                <span>来源 {connectorId} · {preview.value.operation_code} · {preview.value.target}</span>
                {preview.value.investigation_version != null && (
                  <span>证据版本 {preview.value.investigation_version}</span>
                )}
                {unlinked && <strong>手填目标，尚无本案证据关联。提交前请核对业务依据。</strong>}
                {preview.value.target_evidence === "entity_match" && <span>目标与本案实体字段匹配</span>}
                {preview.value.current_readback?.status === "not_queried" && (
                  <span>尚未查询当前状态，影响范围未知。</span>
                )}
                <span>{preview.value.recovery_plan}</span>
                <span>申请人 {preview.value.requester} · 有效期 {preview.value.validity_seconds} 秒</span>
              </Space>}
            />
          )}
          <Button type="primary" loading={submitting} onClick={() => void submit()}
            disabled={unlinked && !form.getFieldValue("reason")?.trim()}>
            {preview ? "确认提交审批" : "预览草案"}
          </Button>
        </Form>
      )}
    </Card>
  );
}
