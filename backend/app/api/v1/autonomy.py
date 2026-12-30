"""按租户、事件和设备校验补偿权限。"""

from typing import Annotated, Any

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.core.auth import ROLE_ADMIN, ROLE_APPROVER, Principal, require_roles
from app.core.probe_access import event_is_in_scope, probe_access_policy
from app.db import models as orm
from app.db.session import get_session_factory

Operator = Annotated[Principal, require_roles(ROLE_APPROVER, ROLE_ADMIN)]
Admin = Annotated[Principal, require_roles(ROLE_ADMIN)]


class Reason(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=1, max_length=256)


def admin_scope(actor: Principal) -> str:
    policy = probe_access_policy()
    if not policy or not policy.grants_for(actor).ops:
        raise HTTPException(403, "无车队管理权限")
    return policy.tenant_id


async def scope(
    actor: Principal, *, event_id: str = "", action_id: str = "", write: bool = True
) -> str:
    policy = probe_access_policy()
    if not policy:
        raise HTTPException(403, "未配置设备授权")
    grants = policy.grants_for(actor)
    async with get_session_factory()() as db:
        if action_id:
            action = await db.get(orm.Action, action_id)
            if not action or action.action_category != "response":
                raise HTTPException(404, "未找到可访问的动作")
            event_id = action.event_id
        event = await db.get(orm.SecurityEvent, event_id)
        if not event or not event_is_in_scope(
            event.creation_source_ref, policy, grants.respond if write else grants.read
        ):
            raise HTTPException(403, "无设备权限")
    return event_id


async def breaker(actor: Principal, reason: Reason | None = None) -> dict[str, Any]:
    from app.services import fleet_circuit_breaker as fleet

    tenant = admin_scope(actor)
    async with get_session_factory()() as db, db.begin():
        if reason:
            state = await fleet.reset(db, tenant, actor.subject, reason.reason)
        else:
            state = await fleet.locked(db, tenant)
            await fleet.audit(db, state, "query", actor.subject, "state")
        return {
            "tenant": tenant,
            "generation": state.generation,
            "tripped": bool(state.reason),
            "reason": state.reason,
            "changed_at": state.changed_at,
        }
