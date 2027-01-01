"""在线与影子共用的审计证据解释。"""

from datetime import datetime
from typing import Any, NamedTuple, TypeVar

from app.models.behavior_observation import BehaviorObservation


# 在线检测使用完整观察，影子分页只保留同构的最小引用。
class StepRef(NamedTuple):
    observation_id: str
    observed_at: datetime
    action: str | None
    category: str | None
    source_revision: int
    normalized_attributes: dict[str, Any]


Point = TypeVar("Point", BehaviorObservation, StepRef)


def current_evidence(observation: BehaviorObservation) -> BehaviorObservation:
    # 历史投影允许缺结果的外发。重建使用当前证据口径，原观察与历史修订保持不可变。
    if observation.source_ref.source_product != "upload_audit" or observation.action != "egress":
        return observation
    attrs = observation.normalized_attributes
    result = attrs.get("result")
    sizes = [attrs.get(key) for key in ("upload_bytes", "object_count", "quantity")]
    amount = max((n for n in sizes if type(n) is int and n > 0), default=0)
    if result == "success" and amount > 1:
        return observation
    change: dict[str, Any]
    if result in ("failure", "denied"):
        change = {"action": "egress_failed", "category": "transfer_attempt"}
    elif not amount and result in (None, "", "unknown"):
        change = {"action": None, "category": None}
    else:
        reason = (
            "result_unconfirmed"
            if result != "success"
            else "minimal_volume"
            if amount
            else "quantity_unknown"
        )
        change = {"action": "egress_review", "category": "transfer_review", "review_reason": reason}
    return observation.model_copy(
        update={
            "action": change["action"],
            "category": change["category"],
            "normalized_attributes": {**attrs, **change},
        }
    )
