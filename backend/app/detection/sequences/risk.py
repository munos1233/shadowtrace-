"""对一条已验证的有序链打分。选证、重放、发布共用同一套分值和阈值。"""

from collections.abc import Sequence
from statistics import median
from typing import Any

from app.detection.sequences.evidence import Point
from app.detection.sequences.releases import (
    BULK_MINIMUM,
    DEVICE_REVIEWS,
    TRANSFER_RULES,
    SequenceRelease,
)
from app.detection.sequences.volume import large

HISTORY_DAYS = 30
HISTORY_BONUS = 7


def score_chain(
    facts: Sequence[Point],
    release: SequenceRelease,
    *,
    trusted: bool,
    prior: Sequence[int] = (),
    bound: bool = False,
) -> tuple[int, str, list[str], dict[str, Any]]:
    review = release in (*DEVICE_REVIEWS, *TRANSFER_RULES)
    grouped: dict[str | None, list[dict[str, Any]]] = {}
    for fact in facts:
        grouped.setdefault(fact.action, []).append(fact.normalized_attributes)
    logins = grouped.get("login", []) + grouped.get("anomalous_login", [])
    reads = grouped.get("sensitive_access", []) + grouped.get("bulk_read", [])
    uploads = grouped.get("egress", [])
    uploaded = next((a["upload_window"] for a in uploads if a.get("upload_window")), None)
    scope_missing = bool(
        reads
        and uploads
        and any(
            a.get("audit_issuer") and (not a.get("task_alias") or not a.get("session_instance"))
            for a in reads + uploads
        )
    )
    samples = max(
        (
            a["baseline_samples"]
            for a in logins
            if a.get("audit_issuer") and type(a.get("baseline_samples")) is int
        ),
        default=0,
    )
    restricted = any(a.get("object_class") == "restricted" for a in reads)
    amount = max((a["quantity"] for a in reads if type(a.get("quantity")) is int), default=0)
    aggregate = next((a["read_window"] for a in reads if a.get("read_window")), None)
    if aggregate:
        amount = aggregate["reported_quantity"]
    changes = grouped.get("privilege_change", [])
    check = next((a["privilege_check"] for a in changes if a.get("privilege_check")), None)
    used = bool(check and check["use_proven"])
    elevated = bool(check and check["granted"])
    typical = median(prior) if len(prior) >= 3 else None
    anomaly = "anomalous_login" in grouped
    new = any(
        a.get("destination_trust") == "new" or a.get("destination_new") is True for a in uploads
    )
    success = any(a.get("result") == "success" for a in uploads)
    tiny = (
        bool(uploads)
        and not reads
        and all(
            a.get("destination_trust") == "trusted"
            and 0 < (a.get("upload_bytes") or 0) <= 1024
            and (a.get("object_count") or 0) <= 1
            for a in uploads
        )
    )
    reasons = []
    score = 15
    for condition, reason, points in (
        (trusted, "trusted_audit_partition", 5),
        (anomaly, "anomalous_login", 16),
        (any(a.get("device_exception") for a in logins), "shared_device_explained", 0),
        (any(a.get("location_exception") for a in logins), "location_explained", 0),
        (
            release in DEVICE_REVIEWS
            or (review and not anomaly and any(a.get("new_device") for a in logins)),
            "new_device_review",
            6,
        ),
        (aggregate, "cumulative_read_may_repeat", 0),
        (aggregate and aggregate.get("session_only"), "resource_cooccurrence_only", 0),
        (scope_missing, "transfer_scope_incomplete", 0),
        (uploaded, "cumulative_upload", 0),
        (uploaded and uploaded["estimated"], "estimated_upload", 0),
        (
            any(
                a.get("exception_reason", "").endswith("mismatch")
                or a.get("exception_reason")
                in ("outside_window", "scope_missing", "legacy_expired")
                for group in grouped.values()
                for a in group
            ),
            "exception_out_of_scope",
            0,
        ),
        (restricted, "restricted_object", 13),
        (
            not restricted and any(a.get("object_class") == "sensitive" for a in reads),
            "sensitive_object",
            8,
        ),
        (amount >= BULK_MINIMUM, "large_read", 10),
        (not aggregate and typical and amount >= 4 * typical, "above_read_baseline", HISTORY_BONUS),
        (changes, "privilege_change", 0),
        (changes and not elevated, "privilege_direction_unknown", 0),
        (elevated and not used, "privilege_unproven", 0),
        (check and check["effective_at_read"] is True, "privilege_active_at_read", 0),
        (used, "privilege_granted", 0),
        (used, "privilege_used", 12),
        (
            used and any(a.get("privilege_level") == "admin" for a in changes),
            "admin_granted",
            5,
        ),
        (
            any(a.get("destination_trust") == "untrusted" for a in uploads),
            "untrusted_destination",
            14,
        ),
        (
            any(a.get("destination_trust") == "unknown" for a in uploads),
            "destination_needs_review",
            0,
        ),
        (new, "new_destination", 12),
        (success, "egress_confirmed", 12),
        (
            success and any(large(a) for a in uploads),
            "large_upload",
            7,
        ),
        (bound, "bound_endpoint", 4),
        (tiny, "trusted_minimal_transfer", -22),
        ("egress_review" in grouped, "transfer_unconfirmed", 0),
        (success and reads, "content_link_unconfirmed", 0),
        (samples < 2, "baseline_cold_start", 0),
    ):
        if condition:
            score += points
            reasons.append(reason)
    baseline = {
        "policy_version": 3,
        **({"privilege_check": check} if check else {}),
        **(
            {"read_window": {k: v for k, v in aggregate.items() if k != "refs"}}
            if aggregate
            else {}
        ),
        **(
            {"upload_window": {k: v for k, v in uploaded.items() if k != "refs"}}
            if uploaded
            else {}
        ),
        "sample_count": samples,
        "status": "established" if samples >= 2 else "cold_start",
        "read_samples": len(prior),
        "median_read_quantity": typical,
        "history_days": HISTORY_DAYS,
        "unique_facts": len(facts)
        + (aggregate["read_count"] - 1 if aggregate else 0)
        + (uploaded["upload_count"] - 1 if uploaded else 0),
        "review_only": review
        or scope_missing
        or bool(uploaded and uploaded["estimated"])
        or bool(changes and not used),
    }
    score = max(0, min(100, score))
    level = (
        "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"
    )
    return score, level, reasons, baseline
