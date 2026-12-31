"""按回执投影执行状态，不依赖具体平台或模拟工具。"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from app.adapters._util import sanitize_disposition_receipt, sanitize_raw_result
from app.models.disposition import DispositionReceipt
from app.models.enums import (
    ConfirmationEvidence,
    ExecutionJobStatus,
    TargetExecutionStatus,
    TargetWritebackStatus,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob, TargetExecutionResult

_TERMINAL_JOB_STATUSES = frozenset(
    {
        ExecutionJobStatus.PARTIAL_SUCCESS,
        ExecutionJobStatus.SUCCESS,
        ExecutionJobStatus.FAILED,
        ExecutionJobStatus.TIMED_OUT,
        ExecutionJobStatus.CANCELLED,
    }
)


def map_disposition_receipt_to_job(
    receipt: DispositionReceipt,
    *,
    provider_name: str,
    event_id: str,
    idempotency_key: str,
    job_id: str | None = None,
    action_id: str | None = None,
) -> ActionExecutionJob:
    """把已校验的回执映射到执行记录，不向平台二次提交。"""
    provider_writeback_id = receipt.raw_result.get("provider_writeback_id")
    receipt = sanitize_disposition_receipt(receipt)
    observed = receipt.observed_at or receipt.confirmed_at or datetime.now(UTC)
    submitted = receipt.submitted_at or observed
    status_map = {
        WritebackStatus.PENDING: ExecutionJobStatus.QUEUED,
        WritebackStatus.SENDING: ExecutionJobStatus.RUNNING,
        WritebackStatus.ACCEPTED: ExecutionJobStatus.RUNNING,
        WritebackStatus.CONFIRMED: ExecutionJobStatus.SUCCESS,
        WritebackStatus.PARTIAL: ExecutionJobStatus.PARTIAL_SUCCESS,
        WritebackStatus.FAILED: ExecutionJobStatus.FAILED,
        WritebackStatus.CONFLICT: ExecutionJobStatus.FAILED,
        WritebackStatus.UNKNOWN: ExecutionJobStatus.UNKNOWN,
    }
    target_status_map = {
        TargetWritebackStatus.PENDING: TargetExecutionStatus.UNKNOWN,
        TargetWritebackStatus.ACCEPTED: TargetExecutionStatus.UNKNOWN,
        TargetWritebackStatus.CONFIRMED: TargetExecutionStatus.SUCCESS,
        TargetWritebackStatus.FAILED: TargetExecutionStatus.FAILED,
        TargetWritebackStatus.CONFLICT: TargetExecutionStatus.FAILED,
        TargetWritebackStatus.UNKNOWN: TargetExecutionStatus.UNKNOWN,
    }
    status = (
        ExecutionJobStatus.QUEUED
        if receipt.status is WritebackStatus.ACCEPTED and receipt.provider_job_id is not None
        else status_map[receipt.status]
    )
    stable_job_id = job_id or f"job-{hashlib.sha256(receipt.writeback_id.encode()).hexdigest()[:8]}"
    finished_at = receipt.confirmed_at or observed if status in _TERMINAL_JOB_STATUSES else None
    target_results = [
        TargetExecutionResult(
            canonical_target=item.canonical_target,
            status=target_status_map[item.status],
            code=item.provider_code,
            message=item.message_code,
            artifact_id=item.artifact_ref,
        )
        for item in receipt.target_results
    ]
    # 受理载荷本身或加上作业元数据后都可能超限。正文留在回执，作业优先保留读回键。
    binding = {
        "simulated": receipt.simulated,
        "writeback_id": receipt.writeback_id,
        "confirmation_evidence": (
            ConfirmationEvidence(receipt.confirmation_evidence).value
            if receipt.confirmation_evidence is not None
            else None
        ),
    }
    if isinstance(provider_writeback_id, str) and 0 < len(provider_writeback_id) <= 256:
        binding["provider_writeback_id"] = provider_writeback_id
    raw_result = sanitize_raw_result({**receipt.raw_result, **binding})
    if "writeback_id" not in raw_result:
        raw_result = sanitize_raw_result({"truncated": True, **binding})
    return ActionExecutionJob(
        job_id=stable_job_id,
        event_id=event_id,
        action_id=action_id or receipt.action_id,
        provider_name=provider_name,
        idempotency_key=idempotency_key,
        provider_job_id=receipt.provider_job_id,
        status=status,
        created_at=submitted,
        updated_at=observed,
        started_at=submitted if status is not ExecutionJobStatus.QUEUED else None,
        finished_at=finished_at,
        target_results=target_results,
        provider_code=receipt.provider_code,
        provider_message=receipt.provider_message,
        raw_result=raw_result,
    )
