"""Versioned identity/exfiltration sequence rule material (ISSUE-123 Phase A / #628)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, cast

import orjson

IDENTITY_EXFIL_SEQUENCE_ID = "identity-exfil-v1"
GEO_SENSITIVE_SEQUENCE_ID = "geo-sensitive-v1"
ACCOUNT_EXFIL_SEQUENCE_ID = "account-exfil-v1"

# Upper bound for inter-step gap; runtime window_kind still caps observable span.
DEFAULT_MAX_STEP_GAP_SECONDS = 86_400


def _canonical_bytes(value: Any) -> bytes:
    return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)


@dataclass(frozen=True)
class SequenceRelease:
    """Immutable ordered-step package — hash must match for shadow execution."""

    sequence_id: str
    sequence_hash: str
    sequence_steps: tuple[dict[str, object], ...]
    max_step_gap_seconds: int
    description: str

    @property
    def max_window_seconds(self) -> int:
        # 运行时总窗独立于已冻结的单步间隔。四步保留跨日调查，其他链限定一天。
        return 172_800 if self.sequence_id == IDENTITY_EXFIL_SEQUENCE_ID else 86_400

    def as_match_criteria(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "sequence_hash": self.sequence_hash,
            "sequence_steps": [dict(step) for step in self.sequence_steps],
            "max_step_gap_seconds": self.max_step_gap_seconds,
        }


def sequence_match_threshold(release: SequenceRelease) -> float:
    """All-or-nothing matcher requires threshold == frozen step count."""
    return float(len(release.sequence_steps))


def _build_sequence_hash(material: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(material)).hexdigest()


def build_identity_exfil_sequence_v1() -> SequenceRelease:
    steps: tuple[dict[str, object], ...] = (
        {"action": "login", "category": "identity"},
        {"action": "privilege_change", "category": "identity"},
        {"action": "bulk_read", "category": "data_access"},
        {"action": "egress", "category": "data_exfiltration"},
    )
    description = "abnormal login → privilege change → bulk read → egress"
    material: dict[str, Any] = {
        "sequence_id": IDENTITY_EXFIL_SEQUENCE_ID,
        "sequence_steps": list(steps),
        "max_step_gap_seconds": DEFAULT_MAX_STEP_GAP_SECONDS,
        "description": description,
    }
    return SequenceRelease(
        sequence_id=IDENTITY_EXFIL_SEQUENCE_ID,
        sequence_hash=_build_sequence_hash(material),
        sequence_steps=steps,
        max_step_gap_seconds=DEFAULT_MAX_STEP_GAP_SECONDS,
        description=description,
    )


def build_geo_sensitive_sequence_v1() -> SequenceRelease:
    steps = cast(
        tuple[dict[str, object], ...],
        (
            {"action": "anomalous_login", "category": "identity"},
            {"action": "sensitive_access", "category": "data_access"},
        ),
    )
    description = "new device/geo anomaly → sensitive access"
    material: dict[str, Any] = {
        "sequence_id": GEO_SENSITIVE_SEQUENCE_ID,
        "sequence_steps": list(steps),
        "max_step_gap_seconds": DEFAULT_MAX_STEP_GAP_SECONDS,
        "description": description,
    }
    return SequenceRelease(
        sequence_id=GEO_SENSITIVE_SEQUENCE_ID,
        sequence_hash=_build_sequence_hash(material),
        sequence_steps=steps,
        max_step_gap_seconds=DEFAULT_MAX_STEP_GAP_SECONDS,
        description=description,
    )


def build_account_exfil_sequence_v1() -> SequenceRelease:
    steps = cast(
        tuple[dict[str, object], ...],
        (
            {"action": "anomalous_login", "category": "identity"},
            {"action": "egress", "category": "data_exfiltration"},
        ),
    )
    description = "anomalous login → egress"
    material: dict[str, Any] = {
        "sequence_id": ACCOUNT_EXFIL_SEQUENCE_ID,
        "sequence_steps": list(steps),
        "max_step_gap_seconds": DEFAULT_MAX_STEP_GAP_SECONDS,
        "description": description,
    }
    return SequenceRelease(
        sequence_id=ACCOUNT_EXFIL_SEQUENCE_ID,
        sequence_hash=_build_sequence_hash(material),
        sequence_steps=steps,
        max_step_gap_seconds=DEFAULT_MAX_STEP_GAP_SECONDS,
        description=description,
    )


IDENTITY_EXFIL_SEQUENCE_V1 = build_identity_exfil_sequence_v1()
GEO_SENSITIVE_SEQUENCE_V1 = build_geo_sensitive_sequence_v1()
ACCOUNT_EXFIL_SEQUENCE_V1 = build_account_exfil_sequence_v1()


def _audit_sequence(
    key: str, steps: tuple[dict[str, object], ...], description: str
) -> SequenceRelease:
    material = {
        "sequence_id": key,
        "sequence_steps": list(steps),
        "max_step_gap_seconds": DEFAULT_MAX_STEP_GAP_SECONDS,
        "description": description,
    }
    return SequenceRelease(
        sequence_id=key,
        sequence_hash=_build_sequence_hash(material),
        sequence_steps=steps,
        max_step_gap_seconds=DEFAULT_MAX_STEP_GAP_SECONDS,
        description=description,
    )


ACCOUNT_REVIEW_SEQUENCE_V1 = _audit_sequence(
    "account-transfer-review-v1",
    (
        {"action": "anomalous_login", "category": "identity"},
        {"action": "egress_review", "category": "transfer_review"},
    ),
    "异常登录后有待核的上传记录",
)
SENSITIVE_UPLOAD_SEQUENCE_V1 = _audit_sequence(
    "sensitive-new-upload-v1",
    (
        {"action": "anomalous_login", "category": "identity"},
        {"action": "sensitive_access", "category": "data_access"},
        {"action": "egress", "category": "data_exfiltration"},
    ),
    "异常登录后访问敏感对象并向新目的地上传",
)


# 复用已发布的步骤摘要。执行契约另行冻结，旧规则包仍可校验和回放。
BULK_MINIMUM = 1000
NEW_DEVICE_REVIEW_V1 = _audit_sequence(
    "new-device-restricted-upload-review-v1",
    (
        {"action": "login", "category": "identity"},
        {"action": "sensitive_access", "category": "data_access"},
        {"action": "egress", "category": "data_exfiltration"},
    ),
    "新设备登录后大量读取受限对象并向新目的地上传，需人工核查",
)
NEW_DEVICE_BULK_V1 = _audit_sequence(
    "new-device-bulk-upload-review-v1",
    (
        NEW_DEVICE_REVIEW_V1.sequence_steps[0],
        {"action": "bulk_read", "category": "data_access"},
        NEW_DEVICE_REVIEW_V1.sequence_steps[2],
    ),
    NEW_DEVICE_REVIEW_V1.description,
)
ANOMALOUS_BULK_V1 = _audit_sequence(
    "anomalous-bulk-upload-v1",
    (
        SENSITIVE_UPLOAD_SEQUENCE_V1.sequence_steps[0],
        NEW_DEVICE_BULK_V1.sequence_steps[1],
        SENSITIVE_UPLOAD_SEQUENCE_V1.sequence_steps[2],
    ),
    "异常登录后批量读取敏感对象并向新目的地上传",
)
DEVICE_REVIEWS = (NEW_DEVICE_REVIEW_V1, NEW_DEVICE_BULK_V1)
SENSITIVE_UPLOADS = (SENSITIVE_UPLOAD_SEQUENCE_V1, ANOMALOUS_BULK_V1)
SEQUENCES = {
    r.sequence_id: r
    for r in (
        GEO_SENSITIVE_SEQUENCE_V1,
        IDENTITY_EXFIL_SEQUENCE_V1,
        ACCOUNT_EXFIL_SEQUENCE_V1,
        ACCOUNT_REVIEW_SEQUENCE_V1,
        *SENSITIVE_UPLOADS,
        *DEVICE_REVIEWS,
    )
}


def execution_policy(release: SequenceRelease) -> dict[str, Any]:
    policy = {
        "version": 2,
        "sequence_hash": release.sequence_hash,
        "order": "strict",
        "max_window_seconds": release.max_window_seconds,
        "max_step_gap_seconds": release.max_step_gap_seconds,
        "partition": "account-session-authority-instance-device",
        "audit_upload": "success_and_volume_gt_one",
    }
    if release in (*SENSITIVE_UPLOADS, *DEVICE_REVIEWS):
        policy.update(
            destination_trust="new", signed=True, object_classes=["sensitive", "restricted"]
        )
    if release in DEVICE_REVIEWS:
        policy.update(
            new_device=True,
            minimum_quantity=BULK_MINIMUM,
            signed=True,
            object_classes=["restricted"],
            review_only=True,
        )
    return {**policy, "policy_hash": _build_sequence_hash(policy)}


def eligible_step(release: SequenceRelease, item: Any) -> bool:
    attrs = item.normalized_attributes
    if attrs.get("audit_exception") or attrs.get("withdrawn"):
        return False
    if release not in (*SENSITIVE_UPLOADS, *DEVICE_REVIEWS):
        return True
    if not attrs.get("audit_issuer") or not attrs.get("trusted_device_fingerprint"):
        return False
    if item.action == "egress":
        return attrs.get("destination_trust") == "new" and attrs.get("result") == "success"
    if release in DEVICE_REVIEWS:
        if item.action == "login":
            return attrs.get("new_device") is True and attrs.get("result") == "success"
        return (
            item.action in ("sensitive_access", "bulk_read")
            and attrs.get("object_class") == "restricted"
            and type(attrs.get("quantity")) is int
            and attrs["quantity"] >= BULK_MINIMUM
        )
    return item.action == "anomalous_login" or (
        item.action in ("sensitive_access", "bulk_read")
        and attrs.get("object_class") in ("sensitive", "restricted")
    )
