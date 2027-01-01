"""可回放的调查优先级。所有分数仅用于排序，不能生成处置或批准模型调用。"""

from collections.abc import Iterator, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as orm
from app.detection.sequences.releases import ACCOUNT_EXFIL_SEQUENCE_V1, GEO_SENSITIVE_SEQUENCE_V2
from app.detection.sequences.risk import HISTORY_DAYS as HISTORY_DAYS
from app.detection.sequences.risk import score_chain
from app.detection.sequences.selection import paired_paths
from app.detection.sequences.volume import expand, windows
from app.services import cross_context

HISTORY_LIMIT = 32


async def historical_reads(db: AsyncSession, match: dict[str, Any], first: datetime) -> list[int]:
    """只看本案之前同域、同账号、同设备的其他会话。无可信分区时不借用历史。"""
    kind, authority, instance, device = match["partition"]
    if kind != "trusted" or not device:
        return []
    row = orm.BehaviorObservation
    attrs = row.normalized_attributes
    realm = attrs["audit_realm"].astext
    # 旧来源缺实例号时不能证明是另一会话。同号只有两侧实例均明确且不同才可用。
    other = attrs["session_id"].astext != match["session"]
    if instance:
        previous = attrs["session_instance"].astext
        other |= (previous != "") & (previous != instance)
    query = (
        select(
            attrs["quantity"].label("amount"),
            row.observed_at,
            row.observation_id,
            func.row_number()
            .over(
                partition_by=(attrs["session_id"].astext, attrs["session_instance"].astext),
                order_by=(row.observed_at.desc(), row.observation_id.desc()),
            )
            .label("position"),
        )
        .where(
            row.source_tenant_id == match["tenant"],
            row.source_product == "business_audit",
            row.action.in_(["sensitive_access", "bulk_read"]),
            attrs["account_id"].astext == match["account"],
            attrs["session_id"].astext.is_not(None),
            other,
            attrs["trusted_device_fingerprint"].astext == device,
            realm == authority[6:]
            if authority.startswith("realm/")
            else realm.is_(None) & (attrs["audit_issuer"].astext == authority[7:]),
            attrs["result"].astext == "success",
            attrs["withdrawn"].astext.is_distinct_from("true"),
            attrs["audit_exception"].astext.is_(None),
            # 未验证的例外声明参与调查，不作为正常读取样本。
            attrs["exception_declared"].astext.is_(None),
            row.observed_at < first,
            row.observed_at >= first - timedelta(days=HISTORY_DAYS),
            cross_context.active(row),
        )
        .subquery()
    )
    amounts = (
        select(query.c.amount)
        .where(query.c.position == 1)
        .order_by(query.c.observed_at.desc(), query.c.observation_id.desc())
        .limit(HISTORY_LIMIT)
    )
    return [n for n in await db.scalars(amounts) if type(n) is int and n > 0]


def _chains(matches: list[dict[str, Any]]) -> Iterator[tuple[dict[str, Any], Any]]:
    # 两条短规则可共享同一次异常登录。保留原先的有序组合能力，即便目的地并非
    # 新地址，也不能遗漏读后外发。分别发生在不同会话或读晚于上传的不能拼接。
    geo = None
    account = None
    for item in matches:
        yield item, item["observations"]
        if item["release"] == GEO_SENSITIVE_SEQUENCE_V2:
            geo = item
        if item["release"] == ACCOUNT_EXFIL_SEQUENCE_V1:
            account = item
    if geo and account:
        # 发布端传入同一已校验分区，直接单测或无分区上下文时只用原有完整链。
        context = geo.get("context")
        if context is account.get("context") and isinstance(context, list):
            for path in paired_paths(context):
                yield account, path


def project(
    matches: list[dict[str, Any]],
    *,
    prior: Sequence[int] = (),
    bound: bool = False,
    scored_windows: dict[str, dict[str, Any]] | None = None,
) -> tuple[int, str, list[str], dict[str, Any]]:
    def scored() -> Iterator[tuple[Any, Any, tuple[int, str, list[str], dict[str, Any]]]]:
        for item, steps in _chains(matches):
            score, level, reasons, baseline = score_chain(
                steps,
                item["release"],
                trusted=item["partition"][0] == "trusted",
                prior=prior,
                bound=bound,
            )
            baseline["scored_rules"] = (
                [GEO_SENSITIVE_SEQUENCE_V2.sequence_id, ACCOUNT_EXFIL_SEQUENCE_V1.sequence_id]
                if item["release"] == ACCOUNT_EXFIL_SEQUENCE_V1 and len(steps) == 3
                else [item["release"].sequence_id]
            )
            # 同分优先完整证据和独立规则。引用只展开一次，避免每条备选重复遍历分片。
            order = (
                -score,
                "transfer_scope_incomplete" in reasons,
                "estimated_upload" in reasons,
                -baseline["unique_facts"],
                len(baseline["scored_rules"]),
                [o.observation_id for o in steps],
            )
            yield order, steps, (score, level, reasons, baseline)

    _, steps, result = min(scored(), key=lambda entry: entry[0])
    refs = []
    for step in steps:
        proof = windows(expand(step))
        if scored_windows is not None:
            scored_windows[step.observation_id] = proof
        if proof:
            for window in proof.values():
                refs.extend(window["refs"])
        else:
            refs.append(
                dict(
                    observation_id=step.observation_id,
                    source_revision=getattr(
                        getattr(step, "source_ref", None), "source_revision", None
                    ),
                )
            )
    result[3]["scored_observation_ids"] = [r["observation_id"] for r in refs]
    result[3]["scored_source_revisions"] = [r["source_revision"] for r in refs]
    return result
