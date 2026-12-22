"""本机运维工具。仅追加安全工作快照和审计记录，保留原始证据、旧版本及处置历史。"""

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import pwd

import orjson
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

from app.core.probe_access import PROBE_PRODUCTS, policy_version, probe_access_policy
from app.db import models as orm
from app.db.session import dispose_session_provider, get_session_factory
from app.services import parameter_view
from app.services.context_service import append_context_journal_in_session
from app.services.event_service import _source_snapshot_from_row


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant: str = Field(min_length=1, max_length=128)
    device: str = Field(min_length=1, max_length=128)
    since: AwareDatetime
    until: AwareDatetime
    after: str = Field(default="", max_length=128)


def _digest(value):
    return hashlib.sha256(orjson.dumps(value, option=orjson.OPT_SORT_KEYS)).hexdigest()


def _authorize(scope):
    operator = pwd.getpwuid(os.geteuid()).pw_name
    version = policy_version()
    policy = probe_access_policy()
    grant = policy.subjects.get(operator) if policy else None
    if (
        not grant
        or not grant.ops
        or scope.tenant != policy.tenant_id
        or scope.device not in grant.read
        or version != policy_version()
    ):
        raise PermissionError("缺少本机运维账号对指定组织和设备的授权")
    return operator, version


async def repair(factory, scope: Scope, confirmation: str | None = None):
    operator, policy = _authorize(scope)
    if scope.since >= scope.until:
        raise ValueError("时间范围无效")
    event, version, journal = (
        orm.SecurityEvent,
        orm.EventContextFieldVersion,
        orm.EventContextJournal,
    )
    ref = event.creation_source_ref
    norm = event.raw_alert_snapshot["normalized"]
    query = (
        select(event)
        .where(
            ref["source_product"].astext.in_(PROBE_PRODUCTS),
            ref["source_tenant_id"].astext == scope.tenant,
            ref["connector_id"].astext == scope.device,
            event.created_at >= scope.since,
            event.created_at < scope.until,
            event.event_id > scope.after,
            or_(
                norm["source_event_name"].astext == parameter_view.PARAMETER,
                norm["agg_key"].astext.like("A5:PARAM:%"),
                norm["action"].astext == "parameter_change",
                event.raw_alert_snapshot["aggKey"].astext.like("A5:PARAM:%"),
                event.raw_alert_snapshot[("source", "eventName")].astext
                == parameter_view.PARAMETER,
            ),
        )
        .order_by(event.event_id)
        .limit(64)
    )
    apply = confirmation is not None
    async with factory() as db, db.begin():
        rows = (await db.scalars(query.with_for_update() if apply else query)).all()
        plan, manifest = [], []
        for row in rows:
            stmt = (
                select(version.current_version, journal.value)
                .join(
                    journal,
                    (journal.event_id == version.event_id)
                    & (journal.field_name == version.field_name)
                    & (journal.version == version.current_version),
                )
                .where(version.event_id == row.event_id, version.field_name == "source_snapshot")
            )
            result = (
                await db.execute(stmt.with_for_update(of=version) if apply else stmt)
            ).one_or_none()
            number, old = result or (0, None)
            current = _source_snapshot_from_row(row)
            if old is not None:
                if (
                    not isinstance(old, dict)
                    or old.get("creation_source_ref", row.creation_source_ref)
                    != row.creation_source_ref
                ):
                    raise ValueError("工作快照与事件来源冲突")
                # 旧版可能缺标记。仅从已确认的参数来源重建，保留当前工作快照中的原判字段。
                if parameter_view.is_parameter(old):
                    current = parameter_view.safe_snapshot(old)
            entry = [
                row.event_id,
                row.row_version,
                number,
                _digest(row.raw_alert_snapshot),
                _digest(old),
                _digest(current),
            ]
            manifest.append(entry)
            if old != current:
                plan.append((entry, current))
        token = _digest([operator, policy, scope.model_dump(mode="json"), manifest])
        if apply:
            if not hmac.compare_digest(confirmation, token):
                raise ValueError("预览已失效，请重新核对范围和版本")
            for entry, safe in plan:
                event_id, _, previous, frozen_hash, before, after = entry
                fresh = await append_context_journal_in_session(
                    db, event_id, "source_snapshot", safe
                )
                if fresh != previous + 1:
                    raise ValueError("快照版本并发变化")
                db.add(
                    orm.EventAuditLog(
                        event_id=event_id,
                        operator=operator,
                        reason=(
                            f"parameter_projection v{fresh} preview={token} "
                            f"frozen={frozen_hash} before={before} after={after}"
                        ),
                    )
                )
        if _authorize(scope) != (operator, policy):
            raise PermissionError("授权已变化")
        return {
            "examined": len(rows),
            "changes": len(plan),
            "applied": apply,
            "digest": token,
            "next_after": rows[-1].event_id if len(rows) == 64 else None,
        }


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("tenant", "device", "since", "until"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--after", default="")
    parser.add_argument("--apply")
    args = vars(parser.parse_args())
    token = args.pop("apply")
    try:
        print(json.dumps(await repair(get_session_factory(), Scope(**args), token)))
    finally:
        await dispose_session_provider()


if __name__ == "__main__":
    asyncio.run(main())
