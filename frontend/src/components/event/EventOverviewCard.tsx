/** Event overview: type chip, low-confidence, reclassify modal (ISSUE-209). */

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
import { useMemo, useState } from "react";
import type { ClassificationSource, EventDetailResponse, EventType } from "../../types/event";
import { currentAuthRoles, hasKnownAuthRoles } from "../../config/auth";
import { patchEventClassification } from "../../services/eventApi";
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
  { value: "A1_PROCESS", label: "A1_PROCESS" },
  { value: "A2_FILE", label: "A2_FILE" },
  { value: "A3_NETWORK", label: "A3_NETWORK" },
  { value: "A4_MEM_INJECT", label: "A4_MEM_INJECT" },
  { value: "A5_PERSISTENCE", label: "A5_PERSISTENCE" },
  { value: "A7_BASELINE", label: "A7_BASELINE" },
  { value: "A8_HAP_PERM", label: "A8_HAP_PERM" },
  { value: "A9_SYS_LOG", label: "A9_SYS_LOG" },
  { value: "B1_DSOFTBUS", label: "B1_DSOFTBUS" },
];

const SOURCE_LABEL: Record<ClassificationSource, string> = {
  source: "源映射",
  heuristic: "启发式",
  llm_fallback: "LLM 回退",
  human: "人工",
};

export function isLowConfidenceClassification(
  eventType: EventType | string | undefined,
  source: ClassificationSource | null | undefined,
): boolean {
  if (eventType === "A7_BASELINE") return true;
  if (eventType === "other") return true;
  return source === "heuristic" || source === "llm_fallback";
}

interface Props {
  detail: EventDetailResponse;
  onRefresh?: () => Promise<void>;
  onNavigateTab?: (tabKey: string) => void;
  primaryActionTool?: string;
}

export default function EventOverviewCard({
  detail,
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
    form.setFieldsValue({
      event_type: event.event_type,
      reason: "",
      reinvestigate: false,
    });
    setOpen(true);
  };

  const submit = async () => {
    const values = await form.validateFields();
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
      if (result.reinvestigate_requested && !result.reinvestigate_started) {
        message.success("事件类型已更新（已审计）；当前状态未立即启动重调查");
      } else if (result.reinvestigate_started) {
        message.success("类型已更新，并已启动受控重调查");
      } else {
        message.success("事件类型已更新（已审计）");
      }
      setOpen(false);
      await onRefresh?.();
    } catch (err) {
      if (err instanceof ApiError) {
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
            <Checkbox>
              同时触发受控重调查（仅 NEW 状态会立即启动；将获取调查租约并调度分析）
            </Checkbox>
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
}
