"""冲突只撤销自动投影的可信度。绝不重新排队、回滚设备或替写人工裁决。"""

from __future__ import annotations

from sqlalchemy import String, literal_column, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.adapters.ohos_probe import ioc_state
from app.adapters.ohos_probe.receipt_consensus import CONFLICT
from app.db import models as orm
from app.models.enums import ActionStatus, ExecutionJobStatus, WritebackStatus


async def invalidate_ioc(db: AsyncSession, box: orm.DispositionOutbox) -> None:
    # 旧命令不能影响之后已确认的基线。保留原始版本供取证，漂移状态禁止增量。
    baseline = await ioc_state.locked_state(db, box.probe_device_id)
    state = baseline.state
    if state.get("confirmed_command_id") == box.probe_command_id:
        if state.get("drift") != CONFLICT:
            baseline.state = {**state, "drift": CONFLICT, "revision": state["revision"] + 1}
    elif state.get("command_id") == box.probe_command_id:
        baseline.state = {**state, "unknown": True, "drift": CONFLICT}


async def retract_projection(
    db: AsyncSession, box: orm.DispositionOutbox, action: orm.Action | None
) -> None:
    """只纠正属于本命令的自动结论，不开放通用状态机的终态回退。"""
    if (
        action is None
        or action.event_id != box.event_id
        or action.superseded_by_revision is not None
        or box.superseded_by_disposition_id
        or action.rollback_status
    ):
        return
    # 人工解决 UNKNOWN 后 effect_verification_status 仍是 unknown。
    automatic = {
        "success": "readback_verified",
        "failed": "readback_failed",
        "partial_success": "partially_verified",
    }
    terminal = action.status in automatic
    if terminal and action.effect_verification_status != automatic[action.status]:
        return
    if not terminal and action.status not in (ActionStatus.UNKNOWN, ActionStatus.EXECUTING):
        return
    job = None
    if action.execution_job_id:
        job = await db.get(orm.ActionExecutionJob, action.execution_job_id, with_for_update=True)
        if job and (
            job.action_id != action.action_id
            or job.event_id != box.event_id
            or job.provider_job_id not in (None, box.probe_command_id)
        ):
            return
    newer = orm.DispositionOutbox
    if await db.scalar(
        select(newer.outbox_id)
        .where(
            newer.action_id == box.action_id,
            newer.outbox_id != box.outbox_id,
            newer.probe_claimed_at >= box.probe_claimed_at,
        )
        .limit(1)
    ):
        return
    action.status = ActionStatus.UNKNOWN.value
    if action.writeback_applicable:
        action.writeback_status = WritebackStatus.UNKNOWN.value
    action.effect_verification_status = "unknown"
    if job and job.status in ("running", "unknown", *automatic):
        job.status = ExecutionJobStatus.UNKNOWN.value
        job.provider_code = job.provider_message = CONFLICT
        job.poll_after_ms = job.lease_expires_at = None
        # 原证明仍在不可变的执行回执里，当前任务不能继续携带成功证明。
        job.raw_result = dict(
            job.raw_result or {}, confirmation_evidence=None, receipt_conflict=True
        )


async def recheck_work(
    db: AsyncSession, box: orm.DispositionOutbox, *, conflict: bool, apply: bool
) -> int:
    """追加调查修订。保留原结论与负责人，只处理确实引用本命令办结的当前记录。"""
    log = orm.IncidentWorkLog
    tenant = (box.command_payload.get("source_locator") or {}).get("source_tenant_id")
    if not tenant:
        return 0
    newer = aliased(log)
    stmt = select(log).where(
        log.source_tenant_id == tenant,
        log.state == "resolved",
        (
            log.details.op("#>>", return_type=String())(literal_column("'{response,command_id}'"))
            == box.probe_command_id
        )
        | log.details.contains({"verified_responses": [{"command_id": box.probe_command_id}]}),
        ~select(newer.revision)
        .where(
            newer.source_tenant_id == log.source_tenant_id,
            newer.incident_id == log.incident_id,
            # 换人和更新证据不能代替处置。只认后续办结、对本命令的纠正、替换或豁免。
            (newer.state == "resolved")
            | (newer.details["waived"]["command_id"].astext == box.probe_command_id)
            | (newer.details["replaces"]["command_id"].astext == box.probe_command_id)
            | (
                (newer.details["command_id"].astext == box.probe_command_id)
                & newer.details.has_key("correction")
            ),
            (newer.publication_version > log.publication_version)
            | (
                (newer.publication_version == log.publication_version)
                & (newer.revision > log.revision)
            ),
        )
        .exists(),
    )
    count = 0
    for old in await db.scalars(stmt):
        response = next(
            (
                item
                for item in old.details.get("verified_responses", [])
                if item.get("command_id") == box.probe_command_id
            ),
            old.details.get("response") or {},
        )
        if (
            old.details.get("outcome") != "response_required"
            or response.get("device_id") != box.probe_device_id
            or response.get("action_id") != box.action_id
            or response.get("event_id") != box.event_id
            or response.get("effective") is not True
        ):
            continue
        operations = response.get("operations")
        if not conflict:
            # 旧记录未保存双栈交叉核对凭据。不能借今天的心跳反推历史执行失败。
            if operations not in (["ISOLATE_HOST"], ["RELEASE_HOST_ISOLATION"]):
                continue
            samples = response.get("readbacks") or []
            if samples and all(s.get("basis") == "command_and_network_v1" for s in samples):
                continue
        if not apply:
            count += 1
            continue
        target = [box.probe_device_id, box.event_id, operations]
        if response.get("watch_digest"):
            target.append(response["watch_digest"])
        code = CONFLICT if conflict else "historical_network_review_missing"
        latest = await db.scalar(
            select(log)
            .where(log.source_tenant_id == tenant, log.incident_id == old.incident_id)
            .order_by(log.publication_version.desc(), log.revision.desc())
            .limit(1)
        )
        if not latest:
            continue
        escalated = latest.state == "escalated"
        assignment = (
            {k: latest.details.get(k) for k in ("assignee", "from_owner")} if escalated else {}
        )
        inserted = await db.scalar(
            insert(log)
            .values(
                source_tenant_id=tenant,
                incident_id=old.incident_id,
                publication_version=latest.publication_version,
                revision=latest.revision + 1,
                actor="soc-receipt-audit",
                owner=latest.owner,
                operation="reopen",
                state="escalated" if escalated else "reopened",
                reason="归档回执矛盾，请重新核实"
                if conflict
                else "历史网络复核缺少能力快照，请重新核实",
                details=dict(
                    response_required=True,
                    required_target=target,
                    correction=code,
                    **assignment,
                    command_id=box.probe_command_id,
                ),
            )
            .on_conflict_do_nothing()
            .returning(log.revision)
        )
        if inserted is None:
            # 同时提交的人工修订抢占序号，回滚整个事务，交由原投递重试。
            raise RuntimeError("调查修订同时发生变化，请重试回执归档")
        from app.services.incident_work import binding

        duty = await db.get(
            orm.IncidentObligation, (tenant, box.probe_command_id), with_for_update=True
        )
        if duty is None:
            duty = orm.IncidentObligation(
                source_tenant_id=tenant,
                event_id=box.event_id,
                command_id=box.probe_command_id,
                binding=binding(response),
                actor=old.actor,
                incident_ids=sorted({old.incident_id, "alert-" + box.event_id}),
            )
            db.add(duty)
        duty.pending = True
        count += 1
    return count
