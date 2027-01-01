"""Manual action drafts for approved response tools."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as orm
from app.models.disposition import SourceObjectLocator
from app.services.event_evidence import IDENTITY, response_source
from app.tools.specs import baseline_tool_index

logger = logging.getLogger(__name__)


class DraftRejectedError(Exception):
    """Draft rejected with a stable reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DraftValidationError(Exception):
    """Draft parameters failed allowlist validation."""


def _hash(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def source_revision_digest(source: Any) -> str:
    # 并发令牌只参加摘要，不出现在预览、审批明细或审计信息中。
    return _hash(
        [
            source.source_record_id,
            source.current_state_version,
            source.current_concurrency_token,
            source.source_object_type,
        ]
    )


_TARGET_FIELDS = {
    "account": ("accounts", "username"),
    "host": ("hosts", "hostname"),
    "domain": ("domains", "fqdn"),
    "ip": ("ips", "address"),
    "file": ("files", "path"),
    "process": ("processes", "name"),
}


def _target_linked(event: orm.SecurityEvent, kind: str, target: str) -> bool:
    from pydantic import ValidationError

    from app.models.entities import EntitySet
    from app.models.source import SourceReference
    from app.services.event_evidence import current_reference
    from app.services.response_targets import response_entities

    # 仅在资产或日志出现的实体仍可手填，但须单独说明业务依据。
    if kind not in _TARGET_FIELDS or not isinstance(event.entities, dict):
        return False
    ref = current_reference(event)
    if not ref:
        return False
    try:
        eligible = response_entities(
            EntitySet.model_validate(event.entities),
            locator=SourceObjectLocator.model_validate(
                {key: ref.get(key) for key in (*IDENTITY, "source_object_type")}
            ),
            snapshots=[SourceReference.model_validate(s) for s in event.source_reference_snapshots],
        )
    except ValidationError:
        return False
    group, field = _TARGET_FIELDS[kind]
    fields = {
        "host": ("hostname", "ip"),
        "file": ("path", "name", "hash"),
        "process": ("name", "hash"),
    }.get(kind, (field,))
    return any(
        getattr(item, name) == target for item in getattr(eligible, group) for name in fields
    )


async def published_source(
    session: AsyncSession, event: orm.SecurityEvent
) -> tuple[orm.SourceObject, SourceObjectLocator] | None:
    """调用者持有事件锁。仅使用已发布到该事件的当前主来源。"""
    source = await response_source(session, event, lock=True)
    if source is None:
        return None
    locator = SourceObjectLocator.model_validate(
        {key: getattr(source, key) for key in (*IDENTITY, "source_object_type")}
    )
    return source, locator


def approval_evidence(event: orm.SecurityEvent, source: orm.SourceObject) -> dict[str, Any]:
    # 只冻结可比对的标识与版本，不把原始证据、令牌或现场敏感数据带入审批。
    return {
        "event_id": event.event_id,
        "investigation_version": event.investigation_version,
        "source_record_id": source.source_record_id,
        "source_revision": source_revision_digest(source),
    }


class ActionDraftService:
    """Create a human-reviewed response draft and send it through approval."""

    def __init__(self, session_factory: Any, approval_engine: Any) -> None:
        self._session_factory = session_factory
        self._approval_engine = approval_engine

    async def create_draft(
        self,
        *,
        event_id: str,
        device_id: str,
        operation_code: str,
        target_type: str,
        target: str,
        parameters: dict[str, Any],
        principal: Any,
        access_policy: Any = None,
        reason: str | None = None,
        preview_only: bool = False,
        preview_hash: str | None = None,
        request_id: str = "",
    ) -> dict[str, Any]:
        from app.adapters.factory import (
            adapter_binding,
            disposition_provider_name,
            supports_response,
        )
        from app.agents.response_agent import (
            compute_action_fingerprint,
            compute_normalized_params_hash,
            compute_source_locator_hash,
            derive_stable_action_id,
        )
        from app.core.config import get_settings
        from app.models.disposition import allowed_entity_target_types
        from app.models.enums import (
            ActionCategory,
            ActionExecutionPhase,
            ActionLevel,
            ActionStatus,
            ExecutionOwner,
            WritebackReadiness,
        )

        settings = get_settings()
        _ = access_policy
        tools = baseline_tool_index()
        meta = tools.get(operation_code)
        if meta is None or meta.tool_category.value != "response":
            raise DraftValidationError("operation_not_allowed")
        if not principal.has_any_role(["analyst", "approver", "disposition_operator", "admin"]):
            raise DraftRejectedError("no_permission")
        if not target.strip() or target != target.strip():
            raise DraftValidationError("target_required")
        if target_type not in allowed_entity_target_types(operation_code):
            raise DraftValidationError("invalid_target_type")
        registered = settings.disposition_adapter_kind.strip().lower() == "adapter"
        if registered and parameters:
            # 当前实体协议只携带规范化目标与操作，不能让用户审批出站协议不会传递的参数。
            raise DraftValidationError("parameters_not_supported")

        async with self._session_factory() as session, session.begin():
            event = await session.get(orm.SecurityEvent, event_id, with_for_update=True)
            if event is None or event.closed_at is not None:
                raise DraftRejectedError("no_evidence")
            from app.services.business_scope import may_read_event

            if not principal.tenant_id or not may_read_event(principal, settings, event):
                raise DraftRejectedError("no_permission")
            current = await published_source(session, event)
            if current is None:
                raise DraftRejectedError("no_evidence")
            source, locator = current
            ref = locator.model_dump(mode="json")
            if not device_id or device_id != locator.connector_id:
                raise DraftRejectedError("source_mismatch")
            if not supports_response(settings, ref, operation_code, target_type):
                raise DraftRejectedError("operation_not_supported")
            binding = adapter_binding(settings, ref)
            if not binding:
                raise DraftRejectedError("operation_not_supported")
            linked = _target_linked(event, target_type, target)
            evidence = approval_evidence(event, source)
            revision = int(
                await session.scalar(
                    select(func.max(orm.Action.plan_revision)).where(
                        orm.Action.event_id == event_id
                    )
                )
                or 1
            )
            preview = {
                "device_id": device_id or locator.connector_id,
                "requester": principal.subject,
                "parameters": parameters,
                "operation_code": operation_code,
                "target_type": target_type,
                "target": target,
                "target_evidence": "entity_match" if linked else "manual_unlinked",
                "investigation_version": event.investigation_version,
                "impact_users": [],
                "validity_seconds": int(get_settings().approval_timeout_minutes) * 60,
                "current_readback": {"status": "not_queried"},
                "expected_outcome": meta.description or operation_code,
                "reversibility": "approval_required_restore"
                if meta.rollback_supported
                else "irreversible",
                "recovery_plan": (
                    f"Rollback with {meta.rollback_tool_name}."
                    if meta.rollback_tool_name
                    else "Manual recovery required."
                ),
            }
            if registered and meta.rollback_supported:
                preview["reversibility"] = "manual_recovery"
                preview["recovery_plan"] = "当前适配器未声明自动回滚，请先确认人工恢复流程。"
            preview["preview_hash"] = _hash(
                [
                    event_id,
                    revision,
                    evidence,
                    binding,
                    locator.model_dump(mode="json"),
                    request_id,
                    reason,
                    preview,
                ]
            )
            fingerprint = compute_action_fingerprint(
                event_id=event_id,
                plan_revision=revision,
                tool_name=operation_code,
                target_type=target_type,
                canonical_target=target,
                normalized_params_hash=compute_normalized_params_hash(parameters),
                execution_owner=ExecutionOwner.XDR_MANAGED,
                source_locator_hash=compute_source_locator_hash(locator),
                execution_phase=ActionExecutionPhase.IMMEDIATE,
                approved_template_hash=preview["preview_hash"],
            )
            action_id = derive_stable_action_id(fingerprint)
            key = "draft-" + _hash([event_id, principal.subject, request_id])
            existing = await session.scalar(
                select(orm.Action).where(orm.Action.idempotency_key == key)
            )
            if existing is not None:
                if existing.action_fingerprint != fingerprint:
                    raise DraftRejectedError("request_id_conflict")
                action_id = existing.action_id
            if preview_only:
                return {"action_id": action_id, "preview": preview, "idempotent": False}
            if not request_id or preview_hash != preview["preview_hash"]:
                raise DraftRejectedError("preview_changed")
            if existing is not None:
                return {"action_id": action_id, "preview": preview, "idempotent": True}
            if not linked and not (reason or "").strip():
                raise DraftValidationError("unlinked_target_reason_required")
            row = orm.Action(
                action_id=action_id,
                event_id=event_id,
                plan_revision=revision,
                action_fingerprint=fingerprint,
                action_category=ActionCategory.RESPONSE.value,
                action_name=meta.description or operation_code,
                tool_name=operation_code,
                action_level=(
                    meta.action_level.value
                    if hasattr(meta.action_level, "value")
                    else ActionLevel.L3.value
                ),
                execution_phase=ActionExecutionPhase.IMMEDIATE.value,
                approved_terminal_dispositions=[],
                target_type=target_type,
                target=target,
                parameters=parameters,
                status=ActionStatus.PENDING.value,
                auto_execute=False,
                reason=(reason or "人工处置申请")
                if linked
                else f"手填目标，尚无本案实体关联。业务依据为 {reason}",
                provider_name=disposition_provider_name(settings),
                execution_owner=ExecutionOwner.XDR_MANAGED.value,
                idempotency_key=key,
                writeback_required=True,
                writeback_applicable=True,
                writeback_readiness=WritebackReadiness.READY.value,
                disposition_source_ref=locator.model_dump(mode="json"),
            )
            session.add(row)
            await session.flush()
            action = await self._approval_engine.stage_manual_draft(
                session, row, preview, evidence=evidence, binding=binding
            )
        await self._approval_engine.publish_manual_draft(action)
        return {"action_id": action_id, "preview": preview, "idempotent": False}
