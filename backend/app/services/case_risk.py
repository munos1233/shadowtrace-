"""可回放的调查优先级。所有分数仅用于排序，不能生成处置或批准模型调用。"""

from datetime import timedelta
from statistics import median
from typing import Any

from sqlalchemy import select

from app.db import models as orm
from app.detection.sequences.releases import BULK_MINIMUM, DEVICE_REVIEWS
from app.services import cross_context

HISTORY_DAYS = 30
HISTORY_LIMIT = 32


async def historical_reads(db, match, first):
    """只看本案之前同域、同账号、同设备的其他会话。无可信分区时不借用历史。"""
    kind, authority, _, device = match["partition"]
    if kind != "trusted" or not device:
        return []
    row = orm.BehaviorObservation
    attrs = row.normalized_attributes
    realm = attrs["audit_realm"].astext
    query = (
        select(attrs["quantity"])
        .where(
            row.source_tenant_id == match["tenant"],
            row.source_product == "business_audit",
            row.action.in_(["sensitive_access", "bulk_read"]),
            attrs["account_id"].astext == match["account"],
            attrs["session_id"].astext != match["session"],
            attrs["trusted_device_fingerprint"].astext == device,
            realm == authority[6:]
            if authority.startswith("realm/")
            else realm.is_(None) & (attrs["audit_issuer"].astext == authority[7:]),
            attrs["result"].astext == "success",
            attrs["audit_exception"].astext.is_(None),
            row.observed_at < first,
            row.observed_at >= first - timedelta(days=HISTORY_DAYS),
            cross_context.active(row),
        )
        .order_by(row.observed_at.desc(), row.observation_id.desc())
        .limit(HISTORY_LIMIT)
    )
    return [n for n in await db.scalars(query) if type(n) is int and n > 0]


def project(
    matches: list[dict[str, Any]], *, prior=(), bound=False
) -> tuple[int, str, list[str], dict[str, Any]]:
    # 多规则共享证据只能贡献一次。相邻但没有被引用的行为不能抬高案情。
    facts = {o.observation_id: o for m in matches for o in m["observations"]}
    grouped = {}
    for fact in facts.values():
        grouped.setdefault(fact.action, []).append(fact.normalized_attributes)
    logins = grouped.get("login", []) + grouped.get("anomalous_login", [])
    reads = grouped.get("sensitive_access", []) + grouped.get("bulk_read", [])
    uploads = grouped.get("egress", [])
    samples = max(
        (
            a["baseline_samples"]
            for a in logins
            if a.get("audit_issuer") and type(a.get("baseline_samples")) is int
        ),
        default=0,
    )
    trusted = matches[0]["partition"][0] == "trusted"
    restricted = any(a.get("object_class") == "restricted" for a in reads)
    amount = max((a["quantity"] for a in reads if type(a.get("quantity")) is int), default=0)
    typical = median(prior) if len(prior) >= 3 else None
    anomaly = "anomalous_login" in grouped
    review = any(m["release"] in DEVICE_REVIEWS for m in matches)
    new = any(a.get("destination_trust") == "new" for a in uploads)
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
        (review, "new_device_review", 6),
        (restricted, "restricted_object", 13),
        (
            not restricted and any(a.get("object_class") == "sensitive" for a in reads),
            "sensitive_object",
            8,
        ),
        (amount >= BULK_MINIMUM, "large_read", 10),
        (typical and amount >= 4 * typical, "above_read_baseline", 7),
        ("privilege_change" in grouped, "privilege_change", 12),
        (new, "new_destination", 12),
        (success, "egress_confirmed", 12),
        (
            success and any((a.get("upload_bytes") or 0) >= 1048576 for a in uploads),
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
        "policy_version": 1,
        "sample_count": samples,
        "status": "established" if samples >= 2 else "cold_start",
        "read_samples": len(prior),
        "median_read_quantity": typical,
        "history_days": HISTORY_DAYS,
        "unique_facts": len(facts),
        "review_only": review and not anomaly,
    }
    score = max(0, min(100, score))
    level = (
        "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"
    )
    return score, level, reasons, baseline
