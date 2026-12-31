/** Event overview: type chip, low-confidence, reclassify modal (ISSUE-209). */

import { isLowConfidenceClassification } from "../../utils/classification";
import { assessed } from "../../utils/assessment";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
  Form,
  Input,
  Modal,
  Progress,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from "antd";
import { useEffect, useMemo, useState } from "react";
import type { ClassificationSource, EventDetailResponse, EventType } from "../../types/event";
import { currentAuthRoles, hasKnownAuthRoles } from "../../config/auth";
import InvestigationTaskBadge from "./InvestigationTaskBadge";
import { acceptedTask, validCapability, isTerminalTaskState } from "../../utils/investigationTaskTracking";
import { useInvestigationTasks } from "../../hooks/useCeleryInvestigationTasks";
import { getInvestigationCapability, type InvestigationCapability, patchEventClassification } from "../../services/eventApi";
import { ApiError } from "../../services/apiClient";
import StatusBadge from "./StatusBadge";
import SeverityTag from "./SeverityTag";
import VerdictTag from "./VerdictTag";
import WritebackBadge from "./WritebackBadge";
import RagCitationStrip from "./RagCitationStrip";
import { getSeverityConfig } from "./constants";
import {
  isHighRiskNoneMismatch,
  labelVerdictReasonCode,
  resolveVerdictDemotionCodes,
} from "../../utils/verdictObservability";

const EVENT_TYPE_OPTIONS: { value: EventType; label: string }[] = [
  { value: "account_anomaly", label: "account_anomaly" },
  { value: "host_compromise", label: "host_compromise" },
  { value: "data_exfiltration", label: "data_exfiltration" },
  { value: "insider_threat", label: "insider_threat" },
  { value: "malicious_process", label: "malicious_process" },
  { value: "suspicious_domain", label: "suspicious_domain" },
  { value: "lateral_movement", label: "lateral_movement" },
  { value: "other", label: "other" },
];

const SOURCE_LABEL: Record<ClassificationSource, string> = {
  source: "源映射",
  heuristic: "启发式",
  llm_fallback: "LLM 回退",
  human: "人工",
};

interface Props {
  detail: EventDetailResponse;
  receipt?: { label: string; verified: boolean };
  onRefresh?: () => Promise<void>;
  onNavigateTab?: (tabKey: string) => void;
  primaryActionTool?: string;
}

export default function EventOverviewCard({
  detail,
  receipt,
  onRefresh,
  onNavigateTab,
  primaryActionTool,
}: Props) {
  const { event } = detail;
  const score = assessed(detail.assessment_score, event.risk_score);
  const confidence = assessed(detail.assessment_confidence, event.confidence);
  const roles = currentAuthRoles();
  const canReclassify =
    !hasKnownAuthRoles() || roles.includes("analyst") || roles.includes("admin");
  const classificationSource = event.classification_source ?? "source";
  const lowConfidence = isLowConfidenceClassification(event.event_type, classificationSource);

  const [open, setOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm<{
    event_type: EventType;
    reason: string;
    reinvestigate: boolean;
  }>();

  const { tracksByEventId, registerTrack, clearTrack, refreshSoon } =
    useInvestigationTasks(true, onRefresh, event.event_id);
  const track = tracksByEventId.get(event.event_id);
  const [capability, setCapability] = useState<InvestigationCapability>();
  const [unavailable, setUnavailable] = useState(false);
  const [retry, setRetry] = useState(0);
  const mayRestart = event.status === "new" && capability?.event_id === event.event_id &&
    capability.can_analyze && !capability.active_task && (!track || isTerminalTaskState(track.state));

  useEffect(() => {
    if (!open || event.status !== "new") return;
    let cancelled = false;
    const id = event.event_id;
    setCapability(undefined);
    setUnavailable(false);
    async function load() {
      try {
        const { data } = await getInvestigationCapability(id);
        if (cancelled) return;
        if (!validCapability(data, id)) throw new Error("invalid investigation capability");
        if (data.active_task) registerTrack(data.active_task);
        else clearTrack(id);
        setCapability(data);
      } catch (error) {
        if (cancelled) return;
        if (error instanceof ApiError && [401, 403, 404].includes(error.status ?? 0)) {
          clearTrack(id);
          refreshSoon();
        }
        setUnavailable(true);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [open, event.event_id, event.status, retry, registerTrack, clearTrack, refreshSoon]);

  const typeChipColor = useMemo(() => {
    if (classificationSource === "human") return "blue";
    if (lowConfidence) return "orange";
    return "default";
  }, [classificationSource, lowConfidence]);

  const riskAssessment = event.event_context_snapshot?.risk_assessment;
  const outwardSeverity = riskAssessment?.severity ?? event.severity;
  const triageSeverity = event.event_context_snapshot?.triage_severity;
  const showTriageSeverityChip =
    triageSeverity !== undefined &&
    triageSeverity !== null &&
    triageSeverity !== outwardSeverity;
  const demotionCodes = useMemo(
    () =>
      resolveVerdictDemotionCodes({
        riskScore: event.risk_score,
        finalVerdict: event.final_verdict,
        evidenceLimited: riskAssessment?.evidence_limited,
        verdictReasonCodes: riskAssessment?.verdict_reason_codes,
      }),
    [event.final_verdict, event.risk_score, riskAssessment],
  );
  const showDemotionNotice = isHighRiskNoneMismatch({
    riskScore: event.risk_score,
    finalVerdict: event.final_verdict,
  }) && demotionCodes.length > 0;

  const snapshot = event.event_context_snapshot;

  const openModal = () => {
    setCapability(undefined);
    setUnavailable(false);
    form.setFieldsValue({
      event_type: event.event_type,
      reason: "",
      reinvestigate: false,
    });
    setOpen(true);
  };

  const submit = async () => {
    const values = await form.validateFields();
    if (values.reinvestigate && !mayRestart) {
      message.warning("请先重新核对调查权限，或取消重调查。");
      form.setFieldValue("reinvestigate", false);
      return;
    }
    const reason = values.reason.trim();
    if (!reason) {
      message.warning("请填写改类型原因");
      return;
    }
    setSubmitting(true);
    try {
      const response = await patchEventClassification(event.event_id, {
        event_type: values.event_type,
        reason,
        reinvestigate: Boolean(values.reinvestigate),
      });
      const result = response.data;
      if (result.event_id !== event.event_id) {
        message.warning("分类回执与事件不符，请刷新后核对。");
        refreshSoon();
        return;
      }
      if (result.investigation) {
        const accepted = acceptedTask(result.investigation, event.event_id);
        if (accepted && values.reinvestigate) {
          registerTrack(accepted);
          message.success("已更新类型，重调查已受理，请以任务和事件的最新状态为准。");
        } else message.warning("类型已更新，调查回执不完整，请刷新后核对。");
      } else if (result.reinvestigate_requested && !result.reinvestigate_started) {
        message.success("事件类型已更新（已审计）；当前状态未立即启动重调查");
      } else if (result.reinvestigate_started) {
        message.warning("类型已更新，调查任务缺少可核对的回执。");
      } else {
        message.success("事件类型已更新（已审计）");
      }
      setOpen(false);
      await onRefresh?.();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 409 || err.error_code === "classification_conflict_active_investigation") {
          refreshSoon();
          form.setFieldValue("reinvestigate", false);
          setRetry(value => value + 1);
        }
        message.error(err.message || "改类型失败");
      } else {
        message.error("改类型失败");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card data-testid="event-overview-card">
      <Row gutter={[24, 16]} align="middle">
        <Col flex="auto">
          <Space direction="vertical" size={6}>
            <Typography.Title level={3} style={{ margin: 0 }}>
              {event.title || "暂无数据"}
            </Typography.Title>
            <Typography.Text type="secondary">{event.event_id}</Typography.Text>
            <Space wrap>
              <StatusBadge status={event.status} />
              <InvestigationTaskBadge track={track} />
              {detail.detection_severity && <Tag>
                检测等级 {getSeverityConfig(detail.detection_severity).label}
              </Tag>}
              <SeverityTag severity={outwardSeverity} />
              {showTriageSeverityChip && triageSeverity ? (
                <Tag data-testid="overview-triage-severity-tag">
                  分诊 {getSeverityConfig(triageSeverity).label}
                </Tag>
              ) : null}
              <VerdictTag verdict={event.final_verdict} />
              {event.external_unsynced && <Tag color="orange">外部状态未同步</Tag>}
              {showDemotionNotice ? (
                <Tag color="gold" data-testid="overview-verdict-demotion-tag">
                  高分未确认威胁
                </Tag>
              ) : null}
            </Space>
          </Space>
        </Col>
        <Col xs={24} sm={8} md={6}>
          <Typography.Text type="secondary">综合风险</Typography.Text>
          {score === undefined ? <div>未评估</div> : <Progress
            percent={score} format={() => `${score} 分`}
            status={score >= 80 ? "exception" : "normal"}
            strokeColor={score >= 60 ? "#fa8c16" : "#1677ff"}
          />}
          {showDemotionNotice ? (
            <Typography.Paragraph
              type="secondary"
              style={{ marginTop: 8, marginBottom: 0, fontSize: 12 }}
              data-testid="overview-verdict-demotion-reason"
            >
              {demotionCodes.map(labelVerdictReasonCode).join("；")}
            </Typography.Paragraph>
          ) : null}
        </Col>
      </Row>
      <RagCitationStrip
        snapshot={snapshot}
        primaryActionTool={primaryActionTool}
        onNavigateTab={onNavigateTab}
      />
      <Descriptions size="small" column={{ xs: 1, sm: 2, lg: 4 }} style={{ marginTop: 20 }}>
        <Descriptions.Item label="事件类型">
          <Space wrap size={6}>
            <Tag color={typeChipColor} data-testid="event-type-chip">
              {event.event_type || "暂无数据"}
            </Tag>
            <Tag data-testid="classification-source-chip">
              {SOURCE_LABEL[classificationSource] ?? classificationSource}
            </Tag>
            {lowConfidence && (
              <Tag color="warning" data-testid="low-confidence-chip">
                低置信
              </Tag>
            )}
            {canReclassify && (
              <Button
                type="link"
                size="small"
                onClick={openModal}
                data-testid="reclassify-open"
                style={{ paddingInline: 0 }}
              >
                改类型
              </Button>
            )}
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="置信度">
          {confidence === undefined ? "未提供" : `${Math.round(confidence * 100)}%`}
        </Descriptions.Item>
        <Descriptions.Item label="发生时间">{event.occurred_at || "暂无数据"}</Descriptions.Item>
        <Descriptions.Item label="外部写回">
          <WritebackBadge
            receipt={receipt}
            required={detail.writeback_required}
            status={detail.writeback_overall_status}
            eventStatus={event.status}
            externalUnsynced={event.external_unsynced}
          />
        </Descriptions.Item>
      </Descriptions>

      <Modal
        title="修正事件类型"
        open={open}
        onCancel={() => {
          if (!submitting) setOpen(false);
        }}
        onOk={() => void submit()}
        confirmLoading={submitting}
        okText="保存"
        destroyOnHidden
        data-testid="reclassify-modal"
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="改类型可能影响 severity 判定与后续处置规则；请填写审计原因。"
        />
        <Form form={form} layout="vertical" requiredMark>
          <Form.Item
            name="event_type"
            label="事件类型"
            rules={[{ required: true, message: "请选择事件类型" }]}
          >
            <Select options={EVENT_TYPE_OPTIONS} />
          </Form.Item>
          <Form.Item
            name="reason"
            label="原因（审计）"
            rules={[
              { required: true, message: "请填写改类型原因" },
              {
                validator: async (_, value: string) => {
                  if (!String(value ?? "").trim()) {
                    throw new Error("原因不能为空");
                  }
                },
              },
            ]}
          >
            <Input.TextArea rows={3} maxLength={500} showCount placeholder="说明为何覆盖当前类型" />
          </Form.Item>
          <Form.Item name="reinvestigate" valuePropName="checked" initialValue={false}>
            <Checkbox disabled={!mayRestart}>同时触发受控重调查</Checkbox>
          </Form.Item>
          {event.status !== "new" ? (
            <Typography.Text type="secondary">只有新建事件可立即重调查。</Typography.Text>
          ) : unavailable ? (
            <Alert type="warning" message="暂时无法核对重调查权限，仍可单独修正类型。"
              action={<Button onClick={() => setRetry(value => value + 1)}>重试</Button>} />
          ) : capability ? (
            <Typography.Text type="secondary">
              {mayRestart ? `执行方式 · ${capability.task_mode === "celery" ? "Celery" : "后台任务"}`
                : "已有调查或当前不可发起重调查。"}
            </Typography.Text>
          ) : <Typography.Text role="status">正在核对重调查权限…</Typography.Text>}
        </Form>
      </Modal>
    </Card>
  );
}
