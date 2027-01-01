"""Versioned identity/exfiltration sequence rule material (ISSUE-123 Phase A / #628)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, cast

import orjson

from app.detection.sequences.evidence import StepRef
from app.models.behavior_observation import BehaviorObservation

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
        return 172_800 if len(self.sequence_steps) == 4 else 86_400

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


# 规则族 ID 稳定。旧步骤摘要仅供已签发的影子包精确匹配，在线按新步骤发布。
GEO_SENSITIVE_SEQUENCE_V2 = _audit_sequence(
    GEO_SENSITIVE_SEQUENCE_ID,
    (
        GEO_SENSITIVE_SEQUENCE_V1.sequence_steps[0],
        {"action": "sensitive_access|bulk_read", "category": "data_access"},
    ),
    "异常登录后访问已确认的敏感或受限对象（包括批量读取）",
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
        GEO_SENSITIVE_SEQUENCE_V2,
        IDENTITY_EXFIL_SEQUENCE_V1,
        ACCOUNT_EXFIL_SEQUENCE_V1,
        ACCOUNT_REVIEW_SEQUENCE_V1,
        *SENSITIVE_UPLOADS,
        *DEVICE_REVIEWS,
    )
}


ANOMALOUS_PRIVILEGE = _audit_sequence(
    "anomalous-privilege-transfer-v1",
    (
        SENSITIVE_UPLOAD_SEQUENCE_V1.sequence_steps[0],
        *IDENTITY_EXFIL_SEQUENCE_V1.sequence_steps[1:],
    ),
    "异常登录后权限变更、批量读取与上传，需核对权限方向",
)
# 沿用已发布规则的动作与摘要。不同读取动作单独发布，共享核验与计分口径。
ACCESS_PRIVILEGES = tuple(
    _audit_sequence(
        key,
        (
            *base.sequence_steps[:2],
            SENSITIVE_UPLOAD_SEQUENCE_V1.sequence_steps[1],
            base.sequence_steps[-1],
        ),
        "登录后权限变化、敏感访问与上传，核实读取时有效范围及使用决策",
    )
    for key, base in (
        ("identity-privilege-access-v1", IDENTITY_EXFIL_SEQUENCE_V1),
        ("anomalous-privilege-access-v1", ANOMALOUS_PRIVILEGE),
    )
)
PRIVILEGE_RULES = (IDENTITY_EXFIL_SEQUENCE_V1, ANOMALOUS_PRIVILEGE, *ACCESS_PRIVILEGES)
ANOMALOUS_UNTRUSTED = tuple(
    _audit_sequence(key, base.sequence_steps, "异常登录、敏感数据读取及向明确不受信目标上传")
    for key, base in zip(
        ("sensitive-untrusted-upload-v1", "bulk-untrusted-upload-v1"),
        SENSITIVE_UPLOADS,
        strict=True,
    )
)
READ_SECONDS = 1800
LARGE_UPLOAD = 1048576
TRANSFER_ACTIONS = {
    "login": "identity",
    "anomalous_login": "identity",
    "sensitive_access": "data_access",
    "bulk_read": "data_access",
    "egress": "data_exfiltration",
}


def _transfer(key: str, description: str) -> SequenceRelease:
    return _audit_sequence(
        key,
        (
            {"action": "login|anomalous_login", "category": "identity"},
            {"action": "sensitive_access|bulk_read", "category": "data_access"},
            {"action": "egress", "category": "data_exfiltration"},
        ),
        description,
    )


UNTRUSTED_TRANSFER = _transfer("untrusted-transfer-v1", "受限数据大量读取后向明确不受信目标上传")
ORDINARY_TRANSFER = _transfer(
    "restricted-transfer-review-v1", "普通登录后大量读取受限数据并向新目标大额上传"
)
UNKNOWN_TRANSFER = _transfer(
    "unknown-transfer-review-v1", "受限数据大量读取后向信任未知目标大额上传，需补证"
)
CUMULATIVE_TRANSFER = _transfer(
    "cumulative-transfer-review-v1", "窗口累计读取受限数据后上传，数量可能重复"
)
TRANSFER_RULES = (UNTRUSTED_TRANSFER, ORDINARY_TRANSFER, UNKNOWN_TRANSFER, CUMULATIVE_TRANSFER)
ALL_SEQUENCES = {
    **SEQUENCES,
    **{r.sequence_id: r for r in (*TRANSFER_RULES, *PRIVILEGE_RULES, *ANOMALOUS_UNTRUSTED)},
}


def frozen_release(sequence_id: str, digest: object) -> SequenceRelease | None:
    if (
        sequence_id == GEO_SENSITIVE_SEQUENCE_ID
        and digest == GEO_SENSITIVE_SEQUENCE_V1.sequence_hash
    ):
        return GEO_SENSITIVE_SEQUENCE_V1
    return ALL_SEQUENCES.get(sequence_id)


def execution_policy(release: SequenceRelease) -> dict[str, Any]:
    policy = {
        "version": 7,
        "selection": "task-risk-frontier-v2",
        "sequence_hash": release.sequence_hash,
        "order": "strict",
        "max_window_seconds": release.max_window_seconds,
        "max_step_gap_seconds": release.max_step_gap_seconds,
        "partition": "account-session-authority-instance-device",
        "audit_upload": "success_and_volume_gt_one",
    }
    if any("egress" == step["action"] for step in release.sequence_steps):
        policy.update(
            estimates="non_additive",
            transfer_scope="task-resource-destination-v2",
            upload_seconds=READ_SECONDS,
            upload_threshold=LARGE_UPLOAD,
            volume_modes=["delta", "snapshot", "retry", "legacy_estimate"],
        )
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
    if release in ANOMALOUS_UNTRUSTED:
        policy.update(
            destination_trust="untrusted", signed=True, object_classes=["sensitive", "restricted"]
        )
    if release in PRIVILEGE_RULES:
        policy.update(
            grant_policy=6,
            counterevidence=["reduce", "revoke"],
            signed_only=release != IDENTITY_EXFIL_SEQUENCE_V1,
            privilege_usage="signed-decision-grant-task-resource-v1",
            validity="inclusive-start-exclusive-end",
            unproven_privilege_points=0,
        )
    if release in TRANSFER_RULES:
        policy.update(
            selection="signed-transfer-v3",
            signed=True,
            review_only=True,
            object_classes=["restricted"],
            minimum_quantity=BULK_MINIMUM,
            destinations=(
                ["untrusted"]
                if release == UNTRUSTED_TRANSFER
                else ["new"]
                if release == ORDINARY_TRANSFER
                else ["unknown"]
                if release == UNKNOWN_TRANSFER
                else ["new", "untrusted", "unknown"]
            ),
            ordinary_login_only=release == ORDINARY_TRANSFER,
            prefer_strong_login=True,
            cumulative_seconds=READ_SECONDS if release == CUMULATIVE_TRANSFER else 0,
            ordinary_new_minimum_bytes=LARGE_UPLOAD,
            unknown_minimum_bytes=LARGE_UPLOAD,
            minimum_upload_bytes=LARGE_UPLOAD
            if release in (ORDINARY_TRANSFER, UNKNOWN_TRANSFER)
            else 0,
        )
    if release.sequence_id == GEO_SENSITIVE_SEQUENCE_ID:
        policy.update(object_classes=["sensitive", "restricted"], signed_read="confirmed")
    return {**policy, "policy_hash": _build_sequence_hash(policy)}


def transfer_trust_matches(release: SequenceRelease, item: BehaviorObservation | StepRef) -> bool:
    attrs = item.normalized_attributes
    trust = attrs.get("destination_trust", "unknown")
    new = trust == "new" or attrs.get("destination_new") is True
    # 先准入成功的分片，门槛由同范围上传窗口统一判定。
    if release == UNTRUSTED_TRANSFER:
        return bool(trust == "untrusted")
    if release == ORDINARY_TRANSFER:
        return new and trust in ("new", "unknown")
    if release == UNKNOWN_TRANSFER:
        return trust == "unknown" and not new
    return trust in ("new", "untrusted", "unknown")


def eligible_rows(
    release: SequenceRelease, rows: Iterable[BehaviorObservation]
) -> Iterator[BehaviorObservation]:
    # 成功的一字节尾片可补足上传总量。保留原始待核记录，单独一片绝不完成外传。
    upload = release.sequence_steps[-1]["action"] == "egress"
    for row in rows:
        a = row.normalized_attributes
        if (
            upload
            and row.action == "egress_review"
            and a.get("audit_issuer")
            and a.get("result") == "success"
            and a.get("upload_bytes") == 1
            and a.get("review_reason") == "minimal_volume"
            and a.get("volume_kind") in (None, "delta")
        ):
            row = row.model_copy(
                update={
                    "action": "egress",
                    "category": "data_exfiltration",
                    "normalized_attributes": {**a, "fragment_only": True},
                }
            )
        if eligible_step(release, row, defer_upload_trust=True):
            yield row


def eligible_step(
    release: SequenceRelease,
    item: BehaviorObservation | StepRef,
    *,
    defer_upload_trust: bool = False,
) -> bool:
    attrs = item.normalized_attributes
    if attrs.get("audit_exception") or attrs.get("withdrawn"):
        return False
    if release.sequence_id == GEO_SENSITIVE_SEQUENCE_ID and item.category == "data_access":
        # 签发端的批量标记与对象密级正交。旧匿名源只承认原有的显式敏感动作。
        if attrs.get("audit_issuer") or "object_class" in attrs:
            return attrs.get("object_class") in ("sensitive", "restricted") and (
                not attrs.get("audit_issuer") or attrs.get("result") == "success"
            )
        return item.action == "sensitive_access"
    if release in PRIVILEGE_RULES:
        if not attrs.get("audit_issuer"):
            return release == IDENTITY_EXFIL_SEQUENCE_V1
        if not attrs.get("trusted_device_fingerprint") or attrs.get("result") != "success":
            return False
        if release in ACCESS_PRIVILEGES and item.category == "data_access":
            return attrs.get("object_class") in ("sensitive", "restricted")
        # 收权和降权保留到同主体分区组装完成，不能在分页准入时丢掉。
        return True
    if release in TRANSFER_RULES:
        if not (
            attrs.get("audit_issuer")
            and attrs.get("trusted_device_fingerprint")
            and attrs.get("result") == "success"
        ):
            return False
        if item.action not in TRANSFER_ACTIONS or item.category != TRANSFER_ACTIONS[item.action]:
            return False
        if item.category == "identity":
            # 普通登录规则也要保留强登录作为排重依据，只允许普通登录完成其首步。
            return True
        if item.category == "data_access":
            n = attrs.get("quantity")
            return (
                attrs.get("object_class") == "restricted"
                and type(n) is int
                and n > 0
                and ((n < BULK_MINIMUM) == (release == CUMULATIVE_TRANSFER))
            )
        # 跨页影子批处理保留同一传输的 snapshot/delta 全部版本，
        # 待完整分组后由 metered() 先按稳定传输键折叠，再按 destination_trust 分档过滤。
        if attrs.get("volume_kind") in ("snapshot", "delta"):
            return True
        return transfer_trust_matches(release, item)
    if release not in (*SENSITIVE_UPLOADS, *DEVICE_REVIEWS, *ANOMALOUS_UNTRUSTED):
        return True
    if not attrs.get("audit_issuer") or not attrs.get("trusted_device_fingerprint"):
        return False
    if item.action == "egress":
        # 先收齐同一传输的跨页版本。按目的地提前丢弃原凭据，会让一份改标的
        # 重复快照冒充较晚的新上传，或掩盖同一分片的计量冲突。
        if defer_upload_trust and attrs.get("volume_kind") in ("snapshot", "delta"):
            return attrs.get("result") == "success"
        if release in ANOMALOUS_UNTRUSTED:
            return bool(
                attrs.get("destination_trust") == "untrusted" and attrs.get("result") == "success"
            )
        return (
            attrs.get("destination_trust") == "new"
            or (
                attrs.get("destination_new") is True and attrs.get("destination_trust") == "unknown"
            )
        ) and attrs.get("result") == "success"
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
