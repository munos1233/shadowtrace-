"""Manual action drafts for approved response tools."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from sqlalchemy import func, select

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
        from app.agents.response_agent import (
            compute_action_fingerprint,
            compute_normalized_params_hash,
            compute_source_locator_hash,
            derive_stable_action_id,
        )
        from app.core.config import get_settings
        from app.db import models as orm
        from app.models.disposition import SourceObjectLocator
        from app.models.enums import (
            ActionCategory,
            ActionExecutionPhase,
            ActionLevel,
            ActionStatus,
            ExecutionOwner,
            WritebackReadiness,
        )

        _ = access_policy
        tools = baseline_tool_index()
        meta = tools.get(operation_code)
        if meta is None or meta.tool_category.value != "response":
            raise DraftValidationError("operation_not_allowed")
        if not principal.has_any_role(["analyst", "approver", "disposition_operator", "admin"]):
            raise DraftRejectedError("no_permission")
        if not target.strip():
            raise DraftValidationError("target_required")

        async with self._session_factory() as session, session.begin():
            event = await session.get(orm.SecurityEvent, event_id, with_for_update=True)
            if event is None or event.closed_at is not None:
                raise DraftRejectedError("no_evidence")
            ref = event.creation_source_ref if isinstance(event.creation_source_ref, dict) else {}
            source_id = event.current_primary_source_record_id
            source = await session.get(orm.SourceObject, source_id) if source_id else None
            keys = (
                "source_product",
                "source_tenant_id",
                "connector_id",
                "source_kind",
                "source_object_id",
            )
            if source is None or any(getattr(source, k) != ref.get(k) for k in keys):
                raise DraftRejectedError("no_evidence")
            locator = SourceObjectLocator.model_validate(
                {k: ref.get(k) for k in (*keys, "source_object_type")}
            )
            revision = int(
                await session.scalar(
                    select(func.max(orm.Action.plan_revision)).where(orm.Action.event_id == event_id)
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
                "impact_users": [],
                "validity_seconds": int(get_settings().approval_timeout_minutes) * 60,
                "current_readback": {},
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
            preview["preview_hash"] = _hash(
                [event_id, revision, source_id, request_id, reason, preview]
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
                approved_template_hash=_hash(["manual", principal.subject, request_id]),
            )
            action_id = derive_stable_action_id(fingerprint)
            key = "draft-" + _hash([event_id, principal.subject, request_id])
            existing = await session.scalar(
                select(orm.Action).where(orm.Action.idempotency_key == key)
            )
            if existing is not None and existing.action_fingerprint == fingerprint:
                action_id = existing.action_id
            if preview_only:
                return {"action_id": action_id, "preview": preview, "idempotent": False}
            if not request_id or preview_hash != preview["preview_hash"]:
                raise DraftRejectedError("preview_changed")
            if existing is not None:
                return {"action_id": action_id, "preview": preview, "idempotent": True}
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
                reason=reason or "人工处置申请",
                provider_name="mock_xdr",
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
                session, row, preview, source_id
            )
        await self._approval_engine.publish_manual_draft(action)
        return {"action_id": action_id, "preview": preview, "idempotent": False}
