import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  Modal,
  Space,
  Select,
  Switch,
  Table,
  Tag,
  message,
} from "antd";
import {
  createActionDraft,
  getProbeOperations,
  type ActionDraftPreview,
  type DeviceOperationCatalog,
} from "../../services/fleetApi";
import { ApiError } from "../../services/apiClient";

const rejectionLabels: Record<string, string> = {
  preview_changed: "设备、对象或申请内容已变化，请重新预览",
  no_permission: "无权限：当前账号缺少该设备的处置权限",
  no_capability: "无能力：设备未报告所需能力或前置条件未满足",
  no_evidence: "无证据：事件缺少可操作的目标归因",
  evidence_expired: "证据过期：归因来自上一启动实例，与当前设备不符",
};

const reversibilityLabels: Record<string, string> = {
  readonly: "只读",
  auto_rollback: "支持自动回滚",
  approval_required_restore: "需另行审批恢复",
  irreversible: "不可逆",
};

export default function EventActionDraftPanel({
  eventId,
  deviceId,
  onCreated,
  supplement,
}: {
  onCreated?: () => void;
  eventId: string;
  deviceId?: string | null;
  supplement?: { kind: "processes" | "log"; reason: string };
}) {
  const [catalog, setCatalog] = useState<DeviceOperationCatalog | null>(null);
  const [activeOp, setActiveOp] = useState<string | null>(null);
  const [preview, setPreview] = useState<ActionDraftPreview | null>(null);
  const [rejection, setRejection] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm();
  const kind = Form.useWatch("kind", form);
  const [requestId, setRequestId] = useState("");

  useEffect(() => {
    setCatalog(null);
    setActiveOp(null);
    setPreview(null);
    setRejection(null);
    if (!deviceId) return;
    const controller = new AbortController();
    void getProbeOperations(deviceId, controller.signal, eventId).then(
      (value) => {
        if (!controller.signal.aborted) setCatalog(value);
      },
      () => { if (!controller.signal.aborted) setRejection("设备操作目录读取失败"); },
    );
    return () => controller.abort();
  }, [deviceId, eventId]);

  if (!deviceId) return null;
  const available = catalog?.operations.filter((op) =>
    op.available && (!supplement || op.op === "COLLECT_EVIDENCE")) ?? [];
  const gated = catalog?.display_hint === "device_prerequisites_met";

  const hint = available.find((row) => row.op === activeOp)?.suggested_parameters ?? {};
  const inbox = activeOp === "QUARANTINE_FILE" || activeOp === "RESTORE_QUARANTINED_FILE";
  const app = activeOp?.endsWith("_APP_RUNNING_CONTROL_RULE");
  const privacy = activeOp === "SET_DISABLE_POLICY" || activeOp === "SET_MUTE_POLICY";
  const required = [{ required: true }];
  const options = (...items: string[]) => items.map((value) => ({ value, label: value }));

  const submit = async () => {
    if (!activeOp || submitting) return;
    const values = await form.validateFields().catch(() => null);
    if (!values) return;
    let target = deviceId;
    let targetType = "host";
    let parameters: Record<string, unknown> = {};
    if (activeOp === "KILL_NATIVE_PROCESS" || app) {
      parameters = hint;
      targetType = "process";
      target = String(app ? hint.bundleName : hint.pid);
    } else if (activeOp === "COLLECT_EVIDENCE") {
      parameters = { kind: values.kind };
      if (values.kind === "log") parameters.log = values.log;
      if (values.kind === "file") {
        parameters.sha256 = values.sha256;
        parameters.stagingId = values.stagingId;
      }
      if (values.kind === "file" || values.kind === "realfile") parameters.path = values.path;
    } else if (inbox || activeOp === "UPDATE_WATCH_DIRS") {
      targetType = "file";
      target = values.path;
      parameters = inbox ? { path: target, sha256: values.sha256 } : { mode: values.mode, dirs: [target] };
      if (inbox && values.stagingId) parameters.stagingId = values.stagingId;
      if (activeOp === "RESTORE_QUARANTINED_FILE") parameters.quarantineId = values.quarantineId;
    } else if (privacy) {
      parameters = activeOp === "SET_DISABLE_POLICY"
        ? { permissionName: "ohos.permission." + values.sensor, isDisable: !!values.enabled }
        : { callerType: values.sensor, isMute: !!values.enabled };
    } else if (activeOp === "UPDATE_IOC_RULES") {
      targetType = values.type;
      target = values.indicator;
    }
    setSubmitting(true);
    setRejection(null);
    try {
      const result = await createActionDraft(eventId, {
        request_id: requestId,
        preview_only: !preview,
        preview_hash: preview?.preview_hash,
        device_id: deviceId,
        operation_code: activeOp,
        target_type: targetType,
        target,
        parameters,
        reason: values.reason,
      });
      if (!preview) {
        setPreview(result.preview);
        return;
      }
      setActiveOp(null);
      onCreated?.();
      message.success(result.idempotent ? "申请已存在" : "已提交人工审批");
    } catch (error) {
      const reason =
        error instanceof ApiError ? (error.details?.reason as string | undefined) : undefined;
      setPreview(null);
      setRejection(reason ?? "申请失败，请核对参数和当前授权");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card size="small" title={supplement ? "补证申请 · 人工审批" : "从本事件发起操作"} style={{ marginBottom: 12 }}>
      {!activeOp && rejection && <Alert type="error" message={rejection} />}
      {supplement && <Alert type="info" message={supplement.reason}
        description="请先保存证据基线。草案仅送审，不直接向设备发送命令。" />}
      {!supplement && catalog?.operations.some((row) => row.reason === "probe_already_released") && (
        <Alert type="info" message="设备已解除隔离，无需再次解除。可查询最新隔离状态。" />
      )}
      {!supplement && gated && (
        <Alert
          type="info"
          showIcon
          message="设备前提满足"
          description="当前设备暂无可发起的操作入口；能力与权限满足后将显示发起按钮。"
          style={{ marginBottom: 12 }}
        />
      )}
      <Table
        rowKey="op"
        size="small"
        dataSource={available}
        pagination={false}
        locale={{ emptyText: supplement ? "当前设备不满足补证条件或没有取证权限" :
          gated ? "设备前提满足，暂无可用入口" : "暂无可发起操作" }}
        columns={[
          { title: "操作", dataIndex: "op" },
          {
            title: "约束",
            render: (_, row) => (
              <Space size={[4, 0]} wrap>
                {row.manual_approval && <Tag>人工审批</Tag>}
                {row.reversibility && <Tag>{reversibilityLabels[row.reversibility]}</Tag>}
                {row.target_scope === "inbox_staged" && <Tag>仅 inbox 暂存</Tag>}
              </Space>
            ),
          },
          {
            title: "发起",
            render: (_, row) => (
              <Button
                size="small"
                type="primary"
                onClick={() => {
                  setRequestId(crypto.getRandomValues(new Uint32Array(4)).join("-"));
                  setActiveOp(row.op);
                  setPreview(null);
                  setRejection(null);
                }}
              >
                {supplement ? "准备补证草案" : "发起草案"}
              </Button>
            ),
          },
        ]}
      />
      <Modal
        open={!!activeOp}
        title={`发起草案：${activeOp ?? ""}`}
        onCancel={() => { if (!submitting) setActiveOp(null); }}
        onOk={submit}
        confirmLoading={submitting}
        okText={preview ? "确认送审" : "预览影响"}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" disabled={submitting} preserve={false}
          initialValues={supplement && {
            kind: supplement.kind, reason: supplement.reason,
            log: supplement.kind === "log" ? "probe_events" : undefined,
          }}
          onValuesChange={() => { setPreview(null); setRejection(null); }}>
          <Form.Item label="目标设备">{deviceId}</Form.Item>
          {(activeOp === "KILL_NATIVE_PROCESS" || app) &&
            <Form.Item label="事件绑定身份"><code>{JSON.stringify(hint)}</code></Form.Item>}
          {activeOp === "COLLECT_EVIDENCE" && <>
            <Form.Item name="kind" label="取证类型" rules={required}>
              <Select options={supplement ? options("processes", "log")
                : options("processes", "log", ...(catalog?.evidence_inbox ? ["file"] : []), "realfile")} />
            </Form.Item>
            {kind === "log" && <Form.Item name="log" label="日志" rules={required}>
              <Select options={options("probe_events", "command_audit")} />
            </Form.Item>}
          </>}
          {(inbox || activeOp === "UPDATE_WATCH_DIRS" ||
            (activeOp === "COLLECT_EVIDENCE" && ["file", "realfile"].includes(kind))) &&
            <Form.Item name="path" label={inbox ? "inbox 副本绝对路径" : "受限路径"} rules={required}><Input /></Form.Item>}
          {(inbox || (activeOp === "COLLECT_EVIDENCE" && kind === "file")) && <>
            <Alert type="info" message="仅处理受信投递的 inbox 副本，原件保持不变。请核对投递凭条。" />
            <Form.Item name="sha256" label="副本 SHA-256"
              rules={[...required, { pattern: /^[a-f0-9]{64}$/, message: "请输入 64 位小写十六进制摘要" }]}>
              <Input />
            </Form.Item>
            <Form.Item name="stagingId" label="投递凭条 ID"
              extra={activeOp === "RESTORE_QUARANTINED_FILE" ? "只有升级前已隔离且无凭条的副本可留空" : undefined}
              rules={[{ required: activeOp !== "RESTORE_QUARANTINED_FILE" },
                { pattern: /^[a-f0-9]{64}$/, message: "请核对投递凭条 ID" }]}>
              <Input />
            </Form.Item>
          </>}
          {activeOp === "RESTORE_QUARANTINED_FILE" &&
            <Form.Item name="quarantineId" label="隔离记录 ID" rules={required}><Input /></Form.Item>}
          {activeOp === "UPDATE_WATCH_DIRS" && <Form.Item name="mode" label="操作" rules={required}>
            <Select options={options("ADD", "REMOVE")} />
          </Form.Item>}
          {privacy && <>
            <Form.Item name="sensor" label="设备能力" rules={required}>
              <Select options={options(...(catalog?.privacy_targets ?? []))} />
            </Form.Item>
            <Form.Item name="enabled" label="开启限制" valuePropName="checked"><Switch /></Form.Item>
          </>}
          {activeOp === "UPDATE_IOC_RULES" && <>
            <Alert type="warning" message="单项规则更新可能替换已有清单，请核对基线" />
            <Form.Item name="type" label="指标类型" rules={required}><Select options={options("ip", "domain", "file")} /></Form.Item>
            <Form.Item name="indicator" label="指标" rules={required}><Input /></Form.Item>
          </>}
          <Form.Item name="reason" label="申请理由" rules={required}>
            <Input.TextArea rows={2} maxLength={512} />
          </Form.Item>
        </Form>
        {rejection && (
          <Alert
            type="error"
            showIcon
            message={rejectionLabels[rejection] ?? rejection}
            style={{ marginTop: 8 }}
          />
        )}
        {preview && (
          <Descriptions size="small" column={1} bordered style={{ marginTop: 8 }}>
            <Descriptions.Item label="申请人">{preview.requester}</Descriptions.Item>
            <Descriptions.Item label="确认目标">{preview.target}</Descriptions.Item>
            <Descriptions.Item label="确认参数">{JSON.stringify(preview.parameters)}</Descriptions.Item>
            <Descriptions.Item label="预期结果">{preview.expected_outcome}</Descriptions.Item>
            <Descriptions.Item label="影响用户">
              {preview.impact_users.join("、") || "无"}
            </Descriptions.Item>
            <Descriptions.Item label="审批有效期">
              {Math.round(preview.validity_seconds / 60)} 分钟
            </Descriptions.Item>
            <Descriptions.Item label="不可逆性">
              {reversibilityLabels[preview.reversibility] ?? preview.reversibility}
            </Descriptions.Item>
            <Descriptions.Item label="恢复计划">{preview.recovery_plan}</Descriptions.Item>
            <Descriptions.Item label="当前读回">
              {JSON.stringify(preview.current_readback)}
            </Descriptions.Item>
          </Descriptions>
        )}
      </Modal>
    </Card>
  );
}
