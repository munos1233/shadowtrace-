/** ApprovalCenterPage — approval queue with cards and real-time updates (ISSUE-073). */

import { useApprovalFeedback } from "../hooks/useApprovalFeedback";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Typography, Space, Empty, Spin, Alert, Button, Pagination, message } from "antd";
import { CheckCircleOutlined } from "@ant-design/icons";
import {
  useApprovalStore,
  isActionTimedOut,
  type ApprovalDecisionBody,
} from "../stores/approvalStore";
import ApprovalCard from "../components/approval/ApprovalCard";
import EffectReviewQueue from "../components/approval/EffectReviewQueue";
import ApprovalActionModal from "../components/approval/ApprovalActionModal";
import { ApiError } from "../services/apiClient";
import { isApprovalUiDisabled } from "../config/auth";
import { showResumeFeedback, isApprovalOutcomeUnknown } from "../utils/approvalFeedback";
import { approvalPreview, STALE_APPROVAL, UNKNOWN_APPROVAL } from "../utils/approvalDecision";
import { APPROVAL_PAGE_SIZE, type PendingApproval } from "../services/approvalApi";

const { Title, Text } = Typography;

interface ModalState {
  open: boolean;
  actionId: string | null;
  preview?: string;
  mode: "approve" | "reject";
}

export default function ApprovalPage() {
  const {
    globalQueue,
    eventQueue,
    eventScope,
    approvalDeadlines,
    loadPendingApprovals,
    setEventScope,
    approve,
    reject,
  } = useApprovalStore();

  const [modal, setModal] = useState<ModalState>({ open: false, actionId: null, mode: "approve" });
  const [submitting, setSubmitting] = useState(false);
  const [searchParams] = useSearchParams();
  const eventFilter = searchParams.get("event_id") || null;
  const approvalDisabled = isApprovalUiDisabled();

  useEffect(() => {
    setEventScope(eventFilter);
    void loadPendingApprovals();
    return () => setEventScope(null);
  }, [eventFilter, loadPendingApprovals, setEventScope]);

  const queue = eventFilter ? eventQueue : globalQueue;
  const feedback = useApprovalFeedback(eventFilter, queue.items);
  const groupedByRevision = useMemo(() => {
    const groups = new Map<string, PendingApproval[]>();
    for (const action of queue.items) {
      const key = `${action.event_id}:${action.plan_revision}`;
      const list = groups.get(key) ?? [];
      list.push(action);
      groups.set(key, list);
    }
    return [...groups.entries()];
  }, [queue.items]);

  if (eventScope !== eventFilter) return <Spin />;

  const openDecision = (mode: ModalState["mode"]) => (actionId: string) => {
    if (submitting || approvalDisabled) return;
    const preview = approvalPreview(queue.items.find((a) => a.action_id === actionId));
    if (!preview) return;
    setModal({ open: true, actionId, preview, mode });
  };
  const handleApprove = openDecision("approve");
  const handleReject = openDecision("reject");

  const refresh = () => loadPendingApprovals({ silent: true, force: true });
  const handleConfirm = async (actionId: string, body: ApprovalDecisionBody) => {
    const mode = modal.mode;
    const action = queue.items.find((a) => a.action_id === actionId);
    if (approvalDisabled || submitting) return;
    if (!modal.open || !action?.approval_id || approvalPreview(action) !== modal.preview
      || isActionTimedOut(action, action.deadline ?? approvalDeadlines[actionId])) {
      handleCancel();
      message.warning(STALE_APPROVAL);
      await refresh();
      return;
    }
    body = { ...body, approval_id: action.approval_id };
    if (mode === "reject" && !body.comment?.trim()) {
      message.error("拒绝必须填写原因");
      throw new Error("reject comment required");
    }
    const notice = feedback.bind(actionId, action.approval_id);
    setSubmitting(true);
    try {
      const result =
        mode === "approve" ? await approve(actionId, body) : await reject(actionId, body);
      handleCancel();
      showResumeFeedback(actionId, mode, result, notice);
      if (action.revision_total - action.revision_decided > 1) {
        message.info("本事件仍有待审批动作，计划尚未全部决出。");
      }
    } catch (err: unknown) {
      if (err instanceof ApiError && err.error_code === "approval_decision_conflict") {
        notice.release();
        handleCancel();
        const refreshed = await refresh();
        const messageText =
          refreshed === "ok"
            ? "审批状态或轮次已变化，已刷新最新状态。"
            : "审批状态或轮次已变化，但刷新失败，请手动刷新查看最新状态。";
        message.warning(messageText);
        return;
      }
      if (err instanceof ApiError && err.error_code === "forbidden") {
        handleCancel();
        notice.error("无审批权限（403）：需要 approver 角色，请联系管理员授权。");
        return;
      }
      if (isApprovalOutcomeUnknown(err)) {
        handleCancel();
        notice.warning(UNKNOWN_APPROVAL);
        await refresh();
        return;
      }
      if (err instanceof ApiError) {
        notice.error(err.message || err.error_code || "审批操作失败");
      } else {
        notice.error("审批操作失败");
      }
      throw err; // Retain the comment for retry in ApprovalActionModal.
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancel = () => {
    setModal({ open: false, actionId: null, mode: "approve" });
  };

  return (
    <div style={{ padding: 24 }}>
      {feedback.holder}
      <Title level={3}>
        <CheckCircleOutlined style={{ marginRight: 8 }} />
        审批中心
      </Title>

      <Text type="secondary">
        需审批的处置动作。同一事件的审批计划需全部决出后方可进入执行。
        {queue.total > 0 && (
          <span style={{ marginLeft: 16 }}>共 {queue.total} 个待审批动作</span>
        )}
      </Text>
      <Button type="link" disabled={queue.loading} onClick={() => void loadPendingApprovals()}>
        刷新
      </Button>
      <EffectReviewQueue eventId={eventFilter} />

      {eventFilter && (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message={`仅显示事件 ${eventFilter} 的待审批动作`}
          action={<Link to="/approvals">查看全部</Link>}
          data-testid="approval-event-filter-hint"
        />
      )}

      {queue.error && (
        <Alert message={queue.error} type="error" showIcon style={{ marginBottom: 16 }}
          action={<Button size="small" onClick={() => void loadPendingApprovals()}>重试</Button>}
        />
      )}

      {queue.items.length > 0 && approvalDisabled && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="当前角色无审批权限"
          description="批准/拒绝需要 approver 或 admin 角色，操作已禁用；请使用具备审批角色的账号操作。"
          data-testid="approval-role-hint"
        />
      )}

      <Spin spinning={queue.loading}>
        {queue.items.length === 0 && !queue.loading && !queue.error ? (
          <Empty
            description={eventFilter ? "该事件暂无待审批动作" : "暂无待审批动作"}
            style={{ marginTop: 48 }}
          >
            <div style={{ maxWidth: 460, textAlign: "left", marginTop: 8 }}>
              <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
                待审批动作的产生条件：对事件发起「分析并生成处置方案」调查，且计划中包含
                L2+（或策略要求审批）的处置动作。仅「分析」调查不会产生待审批动作。
              </Typography.Paragraph>
              <Link to="/events" data-testid="approval-empty-goto-events">
                前往事件看板发起调查
              </Link>
            </div>
          </Empty>
        ) : (
          <Space direction="vertical" size="large" style={{ width: "100%", marginTop: 16 }}>
            {groupedByRevision.map(([key, actions]) => {
              const { event_id, plan_revision, revision_decided, revision_total } = actions[0];
              return (
                <Space key={key} direction="vertical" size="middle" style={{ width: "100%" }}>
                  <Alert
                    type="info"
                    showIcon
                    message={`事件 ${event_id} · revision ${plan_revision} · 本 revision 已决出 ${revision_decided}/${revision_total}`}
                    description="同一计划须全部审批完（含 deferred）后才进入执行。"
                  />
                  {actions.map((action) => (
                    <ApprovalCard
                      key={action.action_id}
                      action={action}
                      deadline={action.deadline ?? approvalDeadlines[action.action_id]}
                      timedOut={isActionTimedOut(
                        action,
                        action.deadline ?? approvalDeadlines[action.action_id],
                      )}
                      onApprove={handleApprove}
                      onReject={handleReject}
                      approvalDisabled={approvalDisabled}
                    />
                  ))}
                </Space>
              );
            })}
          </Space>
        )}
      </Spin>
      <Pagination
        hideOnSinglePage
        showSizeChanger={false}
        current={queue.page}
        pageSize={APPROVAL_PAGE_SIZE}
        total={queue.total}
        disabled={queue.loading}
        onChange={(page) => void loadPendingApprovals({ page })}
        style={{ marginTop: 16 }}
      />

      <ApprovalActionModal
        open={modal.open}
        actionId={modal.actionId}
        mode={modal.mode}
        loading={submitting}
        onConfirm={handleConfirm}
        onCancel={handleCancel}
      />
    </div>
  );
}
