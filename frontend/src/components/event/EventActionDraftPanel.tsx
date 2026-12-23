import { useState } from "react";
import { Alert, Button, Card, Form, Input, Select, Space, message } from "antd";
import { createActionDraft, type ActionDraftPreview } from "../../services/eventApi";
import { ApiError } from "../../services/apiClient";

const OPERATION_OPTIONS = [
  { value: "block_ip", label: "阻断 IP", targetType: "ip" },
  { value: "block_domain", label: "阻断域名", targetType: "domain" },
  { value: "block_process", label: "阻断进程", targetType: "process" },
  { value: "isolate_host", label: "隔离主机", targetType: "host" },
  { value: "quarantine_file", label: "隔离文件", targetType: "file" },
  { value: "disable_account", label: "禁用账号", targetType: "account" },
];

const rejectionLabels: Record<string, string> = {
  preview_changed: "对象或申请内容已变化，请重新预览",
  no_permission: "无权限：当前账号缺少处置权限",
  no_capability: "无能力：当前来源不支持该操作",
  no_evidence: "无证据：事件缺少可操作的目标归因",
};

export default function EventActionDraftPanel({
  eventId,
  deviceId,
  onCreated,
}: {
  onCreated?: () => void;
  eventId: string;
  deviceId?: string | null;
  supplement?: { kind: "processes" | "log"; reason: string };
}) {
  const [operation, setOperation] = useState(OPERATION_OPTIONS[0].value);
  const [preview, setPreview] = useState<ActionDraftPreview | null>(null);
  const [rejection, setRejection] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm();
  const selected = OPERATION_OPTIONS.find((item) => item.value === operation) ?? OPERATION_OPTIONS[0];

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) return;
    setSubmitting(true);
    setRejection(null);
    try {
      const requestId = preview ? String(form.getFieldValue("request_id") || "") : `draft-${Date.now()}`;
      form.setFieldValue("request_id", requestId);
      const result = await createActionDraft(eventId, {
        request_id: requestId,
        preview_only: !preview,
        preview_hash: preview?.preview_hash,
        device_id: deviceId || "local",
        operation_code: selected.value,
        target_type: selected.targetType,
        target: String(values.target),
        parameters: {},
        reason: values.reason,
      });
      setPreview(result.data.preview);
      if (!result.data.preview || preview) {
        message.success("处置草案已提交审批");
        setPreview(null);
        onCreated?.();
      }
    } catch (error) {
      const reason = error instanceof ApiError ? String(error.details?.reason || error.message) : "提交失败";
      setRejection(rejectionLabels[reason] || reason);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card size="small" title="人工处置草案" style={{ marginBottom: 12 }}>
      {rejection && <Alert type="error" showIcon message={rejection} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical">
        <Form.Item name="request_id" hidden>
          <Input />
        </Form.Item>
        <Form.Item label="操作">
          <Select
            value={operation}
            options={OPERATION_OPTIONS.map(({ value, label }) => ({ value, label }))}
            onChange={(value) => {
              setOperation(value);
              setPreview(null);
            }}
          />
        </Form.Item>
        <Form.Item name="target" label="目标" rules={[{ required: true, message: "请填写处置目标" }]}>
          <Input placeholder="IP / 域名 / 主机 / 进程 / 文件 / 账号" />
        </Form.Item>
        <Form.Item name="reason" label="依据">
          <Input.TextArea rows={2} />
        </Form.Item>
        {preview && (
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            message={preview.expected_outcome}
            description={preview.recovery_plan}
          />
        )}
        <Space>
          <Button type="primary" loading={submitting} onClick={() => void submit()}>
            {preview ? "确认提交审批" : "预览草案"}
          </Button>
        </Space>
      </Form>
    </Card>
  );
}
