"""P0-05：批准后排队周期的时效与有限等待。

审批冻结业务到期时间、目标状态版本与撤销版本；派发覆盖完整批准后排队周期。
仅缺心跳时有限等待（不立即结算失败），硬拒绝或过期终止。原命令窗（过去>5min、
未来>60s 拒绝）由端侧 command_gate 保留，本模块不放宽。
"""

from __future__ import annotations

from typing import Any

# 批准后业务有效期：审批超时之外再给一段排队宽限，覆盖离线排队周期。
DEFAULT_BUSINESS_TTL_SECONDS = 30 * 60
QUEUE_GRACE_SECONDS = 10 * 60
# 仅缺心跳时的有限等待上限（可观测）；超过则终止，避免永久排队或过早重连失败。
MAX_HEARTBEAT_WAIT_MS = 5 * 60 * 1000


def approval_freeze(
    *,
    approved_at_ms: int,
    business_ttl_seconds: int = DEFAULT_BUSINESS_TTL_SECONDS,
    queue_grace_seconds: int = QUEUE_GRACE_SECONDS,
    target_state_version: str = "",
    revocation_version: str = "",
) -> dict[str, Any]:
    """审批通过时冻结的业务到期/目标状态版本/撤销版本。"""
    return {
        "approved_at_ms": int(approved_at_ms),
        "business_expires_at_ms": int(approved_at_ms)
        + (int(business_ttl_seconds) + int(queue_grace_seconds)) * 1000,
        "target_state_version": str(target_state_version),
        "revocation_version": str(revocation_version),
    }


def dispatch_timing_rejection(
    *,
    now_ms: int,
    freeze: dict[str, Any] | None,
    heartbeat_missing_only: bool,
    queued_since_ms: int | None = None,
    max_heartbeat_wait_ms: int = MAX_HEARTBEAT_WAIT_MS,
) -> str | None:
    """返回时效拒绝理由或 None（None 且 heartbeat_missing_only 表示继续有限等待）。

    - approval_business_expired：超过审批冻结的业务到期时间，硬终止。
    - queue_wait_exceeded：仅缺心跳但有限等待超上限，终止。
    - target_state_changed：目标状态版本与冻结不一致，需重新审批。
    """
    if isinstance(freeze, dict):
        expires = freeze.get("business_expires_at_ms")
        if type(expires) is int and now_ms > expires:
            return "approval_business_expired"
    if heartbeat_missing_only:
        if type(queued_since_ms) is int and now_ms - queued_since_ms > max_heartbeat_wait_ms:
            return "queue_wait_exceeded"
        return None
    return None


def target_state_rejection(
    *, freeze: dict[str, Any] | None, current_target_state_version: str
) -> str | None:
    """目标状态版本变化需重新审批（撤权/隔离解除等跨工单交错）。"""
    if not isinstance(freeze, dict):
        return "target_state_missing"
    frozen = freeze.get("target_state_version")
    if not isinstance(frozen, str) or not frozen.strip():
        return "target_state_missing"
    if current_target_state_version != frozen:
        return "target_state_changed"
    return None