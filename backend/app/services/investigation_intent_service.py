"""PostgreSQL durable auto-investigate intent dispatcher (ISSUE-108 / #612)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import NamedTuple, cast

from sqlalchemy import and_, func, or_, select, true, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.auth import ROLE_ANALYST, Principal
from app.core.config import Settings, TaskMode, get_settings
from app.core.db_retry import run_with_db_retry
from app.core.errors import (
    DependencyUnavailableError,
    IdempotencyKeyReuseError,
    InvalidStateTransitionError,
    InvestigationInProgressError,
    ValidationError,
)
from app.core.metrics import record_dispatch_schedule, record_investigation_intent_enqueue
from app.db import models as orm
from app.models.enums import EventStatus, InvestigationIntentStatus, WritebackStatus
from app.models.investigation_intent import (
    INTENT_KIND_AUTO_INVESTIGATE,
    INTENT_KIND_HTTP_INVESTIGATE,
    INTENT_VERSION_ISSUE108_V1,
    INTENT_VERSION_ISSUE276_V1,
    PRIMARY_LINK_ROLE,
    PROVISIONAL_LINK_ROLE,
    TERMINAL_INTENT_STATUSES,
    UNKNOWN_LINK_ROLE,
    IntentDeliveryAdmission,
    validate_intent_transition,
)
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.auto_response_policy import (
    AutoResponsePolicyService,
    format_auto_response_audit_reason,
)
from app.services.business_scope import Scope, event_filter
from app.services.cmu_scheduler import priority_order_columns
from app.services.degraded_flag_service import DegradedFlagService
from app.services.investigation_capability import (
    InvestigationCapability,
    check_versions,
    published_capability,
)

logger = logging.getLogger(__name__)

_DISPATCH_WORKER_ID = "intent-dispatcher-1"
_AUTO_OPERATOR = "AutoInvestigatePolicyService"

# ISSUE-324: one bounded in-process fallback when Celery enqueue fails after
# SoftTimeLimit RECOVERED. Conditions: pure investigation phase, no response
# execution, no UNKNOWN outbox. Other triggers rely on beat reconcile.
# Fallback publish failure must return RETRY without burning attempt/DEAD —
# SoftTimeLimit already counted this recovery.
_DISPATCH_IN_PROCESS_FALLBACK_TRIGGERS = frozenset({"soft_time_limit_recovered"})


def _safe_dispatch_error(exc: BaseException) -> str:
    """Broker/AMQP exceptions often embed credentials; persist the type only."""
    return type(exc).__name__


_PURE_INVESTIGATION_DISPATCH_STATUSES = frozenset(
    {
        EventStatus.TRIAGING.value,
        EventStatus.COLLECTING_EVIDENCE.value,
        EventStatus.ANALYZING.value,
        EventStatus.SCORING.value,
    }
)

# Event left NEW while intent is STARTED beyond this window → worker crash / retry.
_STARTED_STALE_MIN_S = 660

_EVENT_INVESTIGATION_RESUMABLE = frozenset(
    {
        EventStatus.TRIAGING.value,
        EventStatus.COLLECTING_EVIDENCE.value,
        EventStatus.ANALYZING.value,
        EventStatus.SCORING.value,
        EventStatus.PLANNING_RESPONSE.value,
        EventStatus.WAITING_APPROVAL.value,
        EventStatus.EXECUTING_RESPONSE.value,
        EventStatus.VERIFYING.value,
        EventStatus.REPLANNING.value,
    }
)

_EVENT_INVESTIGATION_COMPLETED = frozenset(
    {
        EventStatus.CONTAINED.value,
        EventStatus.REPORTING.value,
        EventStatus.CLOSED.value,
    }
)


def new_intent_id() -> str:
    return f"iin-{secrets.token_hex(8)}"


def deterministic_investigation_task_id(intent_id: str, revision: int) -> str:
    """Stable Celery task id derived from intent identity (#612)."""
    return hashlib.sha256(f"{intent_id}:{revision}".encode()).hexdigest()


async def resolve_response_link_role(
    session: AsyncSession,
    event_id: str,
) -> str:
    """旧晋升记录可能保留 provisional 关系，只有当前主指针可以决定角色。"""
    link, event = orm.SourceEventLink, orm.SecurityEvent
    role = await session.scalar(
        select(link.role)
        .join(event, event.event_id == link.event_id)
        .where(
            link.event_id == event_id,
            event.primary_conflict.is_(False),
            link.source_record_id == event.current_primary_source_record_id,
            link.role.in_((PROVISIONAL_LINK_ROLE, PRIMARY_LINK_ROLE)),
        )
    )
    return role or UNKNOWN_LINK_ROLE


def _source_product(event: orm.SecurityEvent) -> str | None:
    ref = event.creation_source_ref
    product = ref.get("source_product") if isinstance(ref, dict) else None
    return product if isinstance(product, str) else None


async def _audit_auto_decision(
    session: AsyncSession,
    event: orm.SecurityEvent,
    reason: str,
    *,
    deduplicate: bool = False,
) -> None:
    if deduplicate:
        # 轮询拒绝也要可见，但固定不变的原因不能每轮都落一条。
        previous = await session.scalar(
            select(orm.EventAuditLog.reason)
            .where(
                orm.EventAuditLog.event_id == event.event_id,
                orm.EventAuditLog.operator == _AUTO_OPERATOR,
            )
            .order_by(orm.EventAuditLog.id.desc())
            .limit(1)
        )
        if previous == reason:
            return
    session.add(
        orm.EventAuditLog(
            event_id=event.event_id,
            from_status=event.status,
            to_status=event.status,
            operator=_AUTO_OPERATOR,
            reason=reason,
        )
    )


class _EnqueuedPublishTarget(NamedTuple):
    event_id: str
    task_id: str
    intent_id: str
    include_response_execution: bool
    generate_report: bool
    orchestration_mode: str
    resume_from_checkpoint: bool


class HttpInvestigationIntentResult(NamedTuple):
    intent_id: str
    event_id: str
    task_id: str
    revision: int
    status: InvestigationIntentStatus
    created: bool
    task_mode: str | None = None


class InlineRecovery(NamedTuple):
    event_id: str
    intent_id: str
    task_id: str
    updated_at: datetime
    include_response_execution: bool
    generate_report: bool


def http_investigation_payload_sha256(
    *,
    event_id: str,
    force_replan: bool,
    include_response_execution: bool,
    generate_report: bool,
    orchestration_mode: str,
) -> str:
    """Hash the complete semantic HTTP investigation request deterministically."""
    payload = {
        "event_id": event_id,
        "force_replan": bool(force_replan),
        "generate_report": bool(generate_report),
        "include_response_execution": bool(include_response_execution),
        "orchestration_mode": orchestration_mode,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


class InvestigationIntentService:
    """Owns investigation_intent rows and broker dispatch bookkeeping."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        policy: AutoInvestigatePolicyService | None = None,
        auto_response_policy: AutoResponsePolicyService | None = None,
        degraded_flags: DegradedFlagService | None = None,
        settings: Settings | None = None,
        worker_id: str = _DISPATCH_WORKER_ID,
    ) -> None:
        self._session_factory = session_factory
        self._policy = policy or AutoInvestigatePolicyService(settings)
        self._auto_response = auto_response_policy or AutoResponsePolicyService(settings)
        self._degraded = degraded_flags
        self._settings = settings or get_settings()
        self._worker_id = worker_id
        # 每个服务实例仅需一次唤醒及一次追赶，任务本身完整保存在数据库中。
        self._dispatch_nudge: asyncio.Future[None] | None = None
        self._pending_nudge: tuple[str | None, str | None, str] | None = None
        self._inline_cursor: tuple[datetime, str] | None = None

    @property
    def policy(self) -> AutoInvestigatePolicyService:
        return self._policy

    @property
    def auto_response_policy(self) -> AutoResponsePolicyService:
        return self._auto_response

    async def create_or_replay_http_intent(
        self,
        event_id: str,
        *,
        requested_by: str,
        request_idempotency_key: str,
        request_payload_sha256: str,
        orchestration_mode: str,
        include_response_execution: bool,
        generate_report: bool,
        preview: InvestigationCapability,
        principal: Principal,
    ) -> HttpInvestigationIntentResult:
        """Commit or replay one durable HTTP intake intent before returning 202."""
        key = request_idempotency_key.strip()
        subject = requested_by.strip()
        if not key or len(key) > 200:
            raise ValidationError(
                "Idempotency-Key must contain 1 to 200 characters",
                details={"field": "Idempotency-Key"},
            )
        if not subject:
            raise ValidationError("authenticated principal subject is required")

        async def _commit_once(
            *, collision: IntegrityError | None = None
        ) -> HttpInvestigationIntentResult:
            async with self._session_factory() as session, session.begin():
                event = await session.get(orm.SecurityEvent, event_id, with_for_update=True)
                if event is None:
                    raise ValidationError(
                        f"event {event_id} not found",
                        error_code="event_not_found",
                        details={"event_id": event_id},
                    )
                # 数据库唯一键冲突后也重走同一套授权和证据核对，不能在重试分支直接复活。
                current = await self._check_http_preview(
                    session,
                    event,
                    preview=preview,
                    principal=principal,
                    subject=subject,
                    orchestration_mode=orchestration_mode,
                    include_response_execution=include_response_execution,
                )
                existing = await session.scalar(
                    select(orm.InvestigationIntent)
                    .where(
                        orm.InvestigationIntent.requested_by == subject,
                        orm.InvestigationIntent.request_idempotency_key == key,
                    )
                    .with_for_update()
                )
                if existing is not None:
                    if (
                        existing.event_id != event_id
                        or existing.intent_kind != INTENT_KIND_HTTP_INVESTIGATE
                        or existing.request_payload_sha256 != request_payload_sha256
                        or (
                            existing.requested_tenant_id is not None
                            and principal.tenant_id != existing.requested_tenant_id
                        )
                    ):
                        raise IdempotencyKeyReuseError(
                            "Idempotency-Key already used for another investigation request",
                            details={"event_id": event_id},
                        )
                    if existing.status not in (
                        InvestigationIntentStatus.DEAD.value,
                        InvestigationIntentStatus.SKIPPED.value,
                    ):
                        return self._http_intent_result(existing, created=False)
                if event.status != EventStatus.NEW.value:
                    raise InvalidStateTransitionError(
                        "event must be in NEW status to start investigation, "
                        f"current: {event.status}",
                        current=EventStatus(event.status),
                        target=EventStatus.TRIAGING,
                        details={"event_id": event_id},
                    )
                if not current.can_analyze:
                    raise ValidationError("当前事件不能发起调查")
                active = existing or await session.scalar(
                    select(orm.InvestigationIntent)
                    .where(
                        orm.InvestigationIntent.event_id == event_id,
                        orm.InvestigationIntent.intent_kind == INTENT_KIND_HTTP_INVESTIGATE,
                        orm.InvestigationIntent.intent_version == INTENT_VERSION_ISSUE276_V1,
                    )
                    .with_for_update()
                )
                if active is not None:
                    if active.status not in (
                        InvestigationIntentStatus.DEAD.value,
                        InvestigationIntentStatus.SKIPPED.value,
                    ):
                        raise InvestigationInProgressError(
                            "investigation already accepted for this event",
                            details={"event_id": event_id, "intent_id": active.intent_id},
                        )
                elif collision is not None:
                    raise collision
                # worker 已领取、事件尚未切换状态时也不能由人工请求抢占。
                if await session.scalar(
                    select(orm.InvestigationIntent.intent_id).where(
                        orm.InvestigationIntent.event_id == event_id,
                        orm.InvestigationIntent.status == InvestigationIntentStatus.STARTED.value,
                    )
                ):
                    raise InvestigationInProgressError(
                        "investigation already started", details={"event_id": event_id}
                    )
                await self.skip_active_intents_for_event_in_session(
                    session, event_id, reason="superseded_by_http_investigate"
                )
                if active is None:
                    active = orm.InvestigationIntent(
                        intent_id=new_intent_id(),
                        event_id=event_id,
                        intent_kind=INTENT_KIND_HTTP_INVESTIGATE,
                        intent_version=INTENT_VERSION_ISSUE276_V1,
                        status=InvestigationIntentStatus.PENDING.value,
                        revision=1,
                    )
                    session.add(active)
                else:
                    validate_intent_transition(
                        InvestigationIntentStatus(active.status), InvestigationIntentStatus.RETRY
                    )
                    active.status = InvestigationIntentStatus.RETRY.value
                    active.revision += 1
                    active.claim_owner = None
                    active.claim_expires_at = None
                    active.skip_reason = None
                    active.last_error = None
                active.broker_task_id = deterministic_investigation_task_id(
                    active.intent_id, active.revision
                )
                active.request_idempotency_key = key
                active.request_payload_sha256 = request_payload_sha256
                active.requested_by = subject
                active.requested_tenant_id = principal.tenant_id
                active.orchestration_mode = orchestration_mode
                active.task_mode = self._settings.task_mode.value
                active.attempt = 0
                active.include_response_execution = include_response_execution
                active.generate_report = generate_report
                active.admission_fingerprint = self._http_fingerprint(active, current, event)
                active.admission_version = event.investigation_version
                await session.flush()
                return self._http_intent_result(active, created=True)

        async def _commit() -> HttpInvestigationIntentResult:
            try:
                return await _commit_once()
            except IntegrityError as exc:
                return await _commit_once(collision=exc)

        return await run_with_db_retry(_commit, operation="create_or_replay_http_intent")

    async def _check_http_preview(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        *,
        preview: InvestigationCapability,
        principal: Principal,
        subject: str,
        orchestration_mode: str,
        include_response_execution: bool,
    ) -> InvestigationCapability:
        if (
            not preview
            or not principal
            or principal.subject != subject
            or not principal.has_any_role([ROLE_ANALYST])
            or preview.event_id != event.event_id
        ):
            raise ValidationError("调查人或预览事件不一致")
        current = await published_capability(session, event, principal, self._settings, lock=True)
        check_versions(current, preview.evidence_version, preview.policy_version)
        if (
            not current.can_review_evidence
            or current.orchestration_mode != orchestration_mode
            or (include_response_execution and current.analysis_mode != "full_loop")
        ):
            raise ValidationError("当前事件不允许该调查模式")
        return current

    @staticmethod
    def _http_fingerprint(
        row: orm.InvestigationIntent, view: InvestigationCapability, event: orm.SecurityEvent
    ) -> str:
        # 绑定发布对象与业务内容。只推进同步水位且重投影已完成时，不取消合法调查。
        payload = [
            row.event_id,
            row.requested_by,
            row.requested_tenant_id,
            row.request_payload_sha256,
            row.orchestration_mode,
            row.task_mode,
            row.include_response_execution,
            row.generate_report,
            view.evidence_version,
            view.policy_version,
            event.current_primary_source_record_id,
            event.evidence_digest,
        ]
        return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()

    async def _http_still_eligible(
        self,
        session: AsyncSession,
        row: orm.InvestigationIntent,
        event: orm.SecurityEvent,
        *,
        resume: bool = False,
    ) -> bool:
        if row.intent_kind != INTENT_KIND_HTTP_INVESTIGATE or row.event_id != event.event_id:
            return False
        if not row.admission_fingerprint:
            # 旧消息没有主体范围及发布摘要。生产、外部适配或设备授权场景必须重新申请。
            return (
                row.task_mode is None
                and self._settings.soc_device_grants is None
                and not self._settings.is_production()
                and self._settings.source_mode.strip().lower() != "adapter"
            )
        if not row.requested_by or (event.status != EventStatus.NEW.value and not resume):
            return False
        # 只对比已授权请求的范围与站点策略，不给 worker 生成新的请求授权。
        actor = Principal(
            subject=row.requested_by, tenant_id=row.requested_tenant_id, roles=[ROLE_ANALYST]
        )
        current = await published_capability(session, event, actor, self._settings, lock=True)
        return (
            current.can_review_evidence
            and (current.can_analyze or resume)
            and (not row.include_response_execution or current.analysis_mode == "full_loop")
            and self._http_fingerprint(row, current, event) == row.admission_fingerprint
        )

    async def inline_recovery_candidates(self, *, limit: int = 10) -> list[InlineRecovery]:
        """只读过期的后台人工任务。游标避免长期持租的前几行饿死后续任务。"""
        if limit < 1:
            return []
        limit = min(limit, 10)
        now = datetime.now(UTC)
        lease = int(self._settings.auto_investigate_claim_lease_s)
        stale = now - timedelta(seconds=max(lease * 4, _STARTED_STALE_MIN_S))
        pending = (
            now - timedelta(seconds=lease)
            if self._settings.task_mode is TaskMode.BACKGROUND
            else stale
        )
        row = orm.InvestigationIntent
        query = select(
            row.event_id,
            row.intent_id,
            row.revision,
            row.updated_at,
            row.include_response_execution,
            row.generate_report,
        ).where(
            row.task_mode == TaskMode.BACKGROUND.value,
            row.intent_kind == INTENT_KIND_HTTP_INVESTIGATE,
            or_(
                and_(
                    row.status.in_(
                        (
                            InvestigationIntentStatus.PENDING.value,
                            InvestigationIntentStatus.RETRY.value,
                        )
                    ),
                    row.updated_at < pending,
                ),
                and_(row.status == InvestigationIntentStatus.STARTED.value, row.updated_at < stale),
            ),
        )
        if self._inline_cursor:
            query = query.where(tuple_(row.updated_at, row.intent_id) > self._inline_cursor)
        async with self._session_factory() as session:
            items = (
                await session.execute(query.order_by(row.updated_at, row.intent_id).limit(limit))
            ).all()
        self._inline_cursor = (
            (items[-1].updated_at, items[-1].intent_id) if len(items) == limit else None
        )
        return [
            InlineRecovery(
                item.event_id,
                item.intent_id,
                deterministic_investigation_task_id(item.intent_id, item.revision),
                item.updated_at,
                item.include_response_execution,
                item.generate_report,
            )
            for item in items
        ]

    async def mark_inline_started(
        self,
        intent_id: str,
        *,
        expected_task_id: str | None = None,
        recovery: InlineRecovery | None = None,
    ) -> str | None:
        """Fence a dev/test inline worker using the durable status/revision ledger."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                event = await session.scalar(
                    select(orm.SecurityEvent)
                    .join(orm.InvestigationIntent)
                    .where(orm.InvestigationIntent.intent_id == intent_id)
                    .with_for_update(of=orm.SecurityEvent)
                )
                row = await session.scalar(
                    select(orm.InvestigationIntent)
                    .where(orm.InvestigationIntent.intent_id == intent_id)
                    .with_for_update()
                )
                if (
                    not row
                    or not event
                    or row.event_id != event.event_id
                    or row.intent_kind != INTENT_KIND_HTTP_INVESTIGATE
                ):
                    raise ValidationError(
                        "investigation intent not found",
                        details={"intent_id": intent_id},
                    )
                current = InvestigationIntentStatus(row.status)
                task_id = deterministic_investigation_task_id(row.intent_id, row.revision)
                if recovery is not None:
                    # 拿到同一事件的 Redis 租约后才核对快照。先前读到的任务可能已完成或换轮。
                    if (
                        row.task_mode != TaskMode.BACKGROUND.value
                        or row.updated_at != recovery.updated_at
                        or row.event_id != recovery.event_id
                        or task_id != recovery.task_id
                        or row.broker_task_id != task_id
                        or row.include_response_execution != recovery.include_response_execution
                        or row.generate_report != recovery.generate_report
                        or current in TERMINAL_INTENT_STATUSES
                    ):
                        return None
                    if current is InvestigationIntentStatus.STARTED:
                        # 无法证明上次调用未产生副作用，不能自动再执行或按事件终态猜测成功。
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.DEAD,
                            last_error="inline_execution_outcome_unknown",
                        )
                        return None
                    if self._settings.task_mode is not TaskMode.BACKGROUND:
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.SKIPPED,
                            skip_reason="inline_mode_changed",
                        )
                        return None
                if (
                    self._settings.task_mode != TaskMode.BACKGROUND
                    or row.task_mode not in (None, TaskMode.BACKGROUND.value)
                    or (expected_task_id is not None and expected_task_id != task_id)
                    or (row.broker_task_id is not None and row.broker_task_id != task_id)
                    or current
                    not in {
                        InvestigationIntentStatus.PENDING,
                        InvestigationIntentStatus.RETRY,
                    }
                ):
                    raise InvestigationInProgressError(
                        "investigation intent is not available for inline claim",
                        details={"intent_id": intent_id, "status": current.value},
                    )
                if current is InvestigationIntentStatus.RETRY and (
                    row.attempt >= self._settings.auto_investigate_max_attempts
                    or row.last_error == "investigation_lease_lost"
                ):
                    await self._set_status_in_session(
                        row,
                        InvestigationIntentStatus.DEAD,
                        last_error=row.last_error or "inline_retry_exhausted",
                    )
                    return None
                if not await self._http_still_eligible(session, row, event):
                    await self._set_status_in_session(
                        row,
                        InvestigationIntentStatus.SKIPPED,
                        skip_reason="investigation_preview_changed",
                    )
                else:
                    validate_intent_transition(current, InvestigationIntentStatus.CLAIMED)
                    row.status = InvestigationIntentStatus.CLAIMED.value
                    row.claim_owner = f"http-inline-{secrets.token_hex(8)}"
                    row.claim_expires_at = now + timedelta(
                        seconds=int(self._settings.auto_investigate_claim_lease_s)
                    )
                    validate_intent_transition(
                        InvestigationIntentStatus.CLAIMED,
                        InvestigationIntentStatus.ENQUEUED,
                    )
                    row.status = InvestigationIntentStatus.ENQUEUED.value
                    row.broker_task_id = task_id
                    validate_intent_transition(
                        InvestigationIntentStatus.ENQUEUED,
                        InvestigationIntentStatus.STARTED,
                    )
                    row.status = InvestigationIntentStatus.STARTED.value
                    row.claim_owner = None
                    row.claim_expires_at = None
                    return task_id

        raise InvestigationInProgressError(
            "调查预览已过期", error_code="investigation_preview_changed"
        )

    @staticmethod
    def _http_intent_result(
        row: orm.InvestigationIntent,
        *,
        created: bool,
    ) -> HttpInvestigationIntentResult:
        revision = int(row.revision or 1)
        return HttpInvestigationIntentResult(
            intent_id=row.intent_id,
            event_id=row.event_id,
            task_id=deterministic_investigation_task_id(row.intent_id, revision),
            revision=revision,
            status=InvestigationIntentStatus(row.status),
            created=created,
            task_mode=row.task_mode,
        )

    async def admit_publication(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
    ) -> str | None:
        """调用方持有事件锁且已读回触发器生成的证据版本。"""
        role = await session.scalar(
            select(orm.SourceEventLink.role).where(
                orm.SourceEventLink.event_id == event.event_id,
                orm.SourceEventLink.source_record_id == event.current_primary_source_record_id,
            )
        )
        return await self.maybe_create_pending_in_session(
            session,
            event,
            link_role=role or UNKNOWN_LINK_ROLE,
            source_product=_source_product(event),
            created_or_promoted=True,
        )

    async def maybe_create_pending_in_session(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        *,
        link_role: str,
        source_product: str | None,
        created_or_promoted: bool,
    ) -> str | None:
        """Insert a pending intent in the same transaction as event create/promote."""
        if not created_or_promoted:
            return None
        expired = link_role == PROVISIONAL_LINK_ROLE and await self._expired_provisional(
            session, event
        )
        decision = await self._policy.evaluate_current(
            session,
            event,
            link_role=link_role,
            source_product=source_product,
            allow_expired_provisional=expired,
        )
        # 按事件锁 → 申请锁顺序与派送、人工接管互斥。旧消息即使已入 broker 也不能再开始。
        intent = orm.InvestigationIntent
        active = await session.scalar(
            select(intent)
            .where(
                intent.event_id == event.event_id,
                intent.intent_kind == INTENT_KIND_AUTO_INVESTIGATE,
                intent.status.not_in(tuple(state.value for state in TERMINAL_INTENT_STATUSES)),
            )
            .with_for_update()
        )
        version = int(event.investigation_version)
        manual = await session.scalar(
            select(intent)
            .where(
                intent.event_id == event.event_id,
                intent.intent_kind == INTENT_KIND_HTTP_INVESTIGATE,
                intent.status.not_in(tuple(state.value for state in TERMINAL_INTENT_STATUSES)),
            )
            .with_for_update()
        )
        for running in (active, manual):
            if running is None or running.status != InvestigationIntentStatus.STARTED.value:
                continue
            # 接手后不并派。只有实时发布、仍合格的纯调查可在旧任务交还后重判。
            reason = "auto_investigate:skipped_already_started"
            if (
                decision.eligible
                and not running.include_response_execution
                and not self._auto_response.enabled
                and running.admission_version is not None
                and running.admission_version < version
            ):
                reason = self._deferred_reason(running, event)
            await _audit_auto_decision(session, event, reason, deduplicate=True)
            return None
        # 旧人工意图需在同一事务释放，不能让派发时必然过期的预览挡住新版准入。
        if manual is not None and (
            not manual.admission_fingerprint
            or not await self._http_still_eligible(
                session,
                manual,
                event,
                resume=manual.revision > 1 and event.status in _EVENT_INVESTIGATION_RESUMABLE,
            )
        ):
            await self._set_status_in_session(
                manual,
                InvestigationIntentStatus.SKIPPED,
                skip_reason="investigation_preview_changed",
            )
            await _audit_auto_decision(session, event, "auto_investigate:expired_manual_preview")
            manual = None
        if not decision.eligible or not decision.fingerprint:
            reason = decision.reason if not decision.eligible else "missing_fingerprint"
            if active is not None:
                await self._set_status_in_session(
                    active, InvestigationIntentStatus.SKIPPED, skip_reason=reason
                )
            await _audit_auto_decision(
                session, event, f"auto_investigate:skipped_{reason}", deduplicate=True
            )
            return None
        if active is not None and (
            active.admission_fingerprint == decision.fingerprint
            or active.admission_version is not None
            and active.admission_version >= version
        ):
            return None
        # 创建和提升均已持有事件锁。人工任务优先，即使告警刚刚过窗也不并派。
        if manual is not None:
            await _audit_auto_decision(
                session, event, "auto_investigate:skipped_manual_active", deduplicate=True
            )
            return None
        intent_id = new_intent_id()
        orchestration_mode = (
            str(getattr(self._settings, "orchestration_mode", None) or "graph").strip().lower()
            or "graph"
        )
        created_id: str | None
        # 保留晋升时原意图 ID 的兼容性，切换 broker 轮次以隔离迟到投递。
        if (
            active is not None
            and link_role == PRIMARY_LINK_ROLE
            and await session.scalar(
                select(orm.SourceEventLink.id).where(
                    orm.SourceEventLink.event_id == event.event_id,
                    orm.SourceEventLink.source_record_id == event.current_primary_source_record_id,
                    orm.SourceEventLink.role == PRIMARY_LINK_ROLE,
                    orm.SourceEventLink.promotion_status == "promoted",
                )
            )
        ):
            if active.status in {
                InvestigationIntentStatus.CLAIMED.value,
                InvestigationIntentStatus.ENQUEUED.value,
            }:
                await self._set_status_in_session(active, InvestigationIntentStatus.RETRY)
            active.revision += 1
            active.attempt = 0
            active.broker_task_id = None
            active.admission_fingerprint = decision.fingerprint
            active.admission_version = version
            active.intent_version = f"{INTENT_VERSION_ISSUE108_V1}:{version}"
            active.task_mode = TaskMode.CELERY.value
            active.orchestration_mode = orchestration_mode
            active.include_response_execution = False
            active.generate_report = False
            active.last_error = None
            created_id = active.intent_id
        else:
            if active is not None:
                await self._set_status_in_session(
                    active, InvestigationIntentStatus.SKIPPED, skip_reason="evidence_superseded"
                )
                await _audit_auto_decision(
                    session, event, "auto_investigate:skipped_evidence_superseded"
                )
                await session.flush()
            # 同版不可复活已结束、已拒绝的任务。不同证据版使用独立幂等键，保留历史。
            key = INTENT_VERSION_ISSUE108_V1
            if version > 1:
                key = f"{key}:{version}"
            created_id = await session.scalar(
                insert(intent)
                .values(
                    intent_id=intent_id,
                    event_id=event.event_id,
                    intent_kind=INTENT_KIND_AUTO_INVESTIGATE,
                    intent_version=key,
                    admission_version=version,
                    status=InvestigationIntentStatus.PENDING.value,
                    revision=1,
                    attempt=0,
                    admission_fingerprint=decision.fingerprint,
                    task_mode=TaskMode.CELERY.value,
                    include_response_execution=False,
                    generate_report=False,
                    orchestration_mode=orchestration_mode,
                )
                .on_conflict_do_nothing(constraint="uq_investigation_intent_event_kind_version")
                .returning(intent.intent_id)
            )
            if created_id is None:
                return None
        await _audit_auto_decision(session, event, decision.reason)
        return created_id

    def _provisional_cutoff(self) -> datetime:
        return datetime.now(UTC) - timedelta(
            seconds=int(self._settings.auto_investigate_provisional_window_s)
        )

    async def _expired_provisional(self, session: AsyncSession, event: orm.SecurityEvent) -> bool:
        return await self._policy.expired_provisional(session, event, self._provisional_cutoff())

    @staticmethod
    def _deferred_reason(row: orm.InvestigationIntent, event: orm.SecurityEvent) -> str:
        return (
            f"auto_investigate:deferred_after_start:{row.intent_id}:{event.investigation_version}"
        )

    async def _recover_deferred(
        self, session: AsyncSession, row: orm.InvestigationIntent, event: orm.SecurityEvent
    ) -> None:
        """旧轮重投或续跑已被拒绝时恢复实时发布的新版。历史修复没有该标记。"""
        if (
            event.status != EventStatus.NEW.value
            or row.include_response_execution
            or self._auto_response.enabled
            or row.admission_version is None
            or row.admission_version >= event.investigation_version
        ):
            return
        await session.flush()
        if await session.scalar(
            select(orm.EventAuditLog.id)
            .where(
                orm.EventAuditLog.event_id == event.event_id,
                orm.EventAuditLog.operator == _AUTO_OPERATOR,
                orm.EventAuditLog.reason == self._deferred_reason(row, event),
            )
            .limit(1)
        ):
            await self.admit_publication(session, event)

    async def _probe_intent_still_eligible(
        self,
        session: AsyncSession,
        row: orm.InvestigationIntent,
        event: orm.SecurityEvent | None,
        *,
        stage: str,
        resume: bool,
    ) -> bool:
        if event is None:
            reason = "event_missing"
        elif not row.admission_fingerprint:
            reason = "missing_fingerprint"
        elif row.orchestration_mode != self._settings.orchestration_mode.strip().lower():
            reason = "orchestration_mode_changed"
        elif event.status != EventStatus.NEW.value and not resume:
            reason = "event_not_new"
        else:
            current = await self._policy.evaluate_current(
                session,
                event,
                resume=resume,
                allow_expired_provisional=await self._expired_provisional(session, event),
            )
            if current.eligible and current.fingerprint == row.admission_fingerprint:
                return True
            reason = current.reason if not current.eligible else "admission_fingerprint_mismatch"
        await self._set_status_in_session(
            row, InvestigationIntentStatus.SKIPPED, skip_reason=reason
        )
        if event is not None:
            await _audit_auto_decision(session, event, f"auto_investigate:{stage}:skipped_{reason}")
            if reason == "admission_fingerprint_mismatch":
                await self._recover_deferred(session, row, event)
        return False

    def schedule_dispatch(
        self,
        *,
        event_id: str | None = None,
        intent_id: str | None = None,
        trigger: str = "unspecified",
    ) -> None:
        """Best-effort trigger for any committed pending intent; never raises.

        SoftTimeLimit RECOVERED callers should prefer
        :meth:`schedule_dispatch_async` so the bounded in-process fallback is
        awaited before ``asyncio.run`` tears down the loop (ISSUE-324).
        """
        if self._settings.task_mode is not TaskMode.CELERY:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop:
            if (
                trigger not in _DISPATCH_IN_PROCESS_FALLBACK_TRIGGERS
                and self._dispatch_nudge is not None
                and not self._dispatch_nudge.done()
            ):
                self._pending_nudge = (event_id, intent_id, trigger)
                return
            try:
                # 直接提交线程，短生命周期事件循环退出时也已把唤醒交给执行器。
                job = loop.run_in_executor(None, self._enqueue_celery_dispatch)
            except Exception as exc:
                self._dispatch_failed(exc, event_id, intent_id, trigger)
                return
            if trigger not in _DISPATCH_IN_PROCESS_FALLBACK_TRIGGERS:
                self._dispatch_nudge = job

            def finish(done: asyncio.Future[None]) -> None:
                if not done.cancelled():
                    try:
                        done.result()
                    except Exception as exc:
                        self._dispatch_failed(exc, event_id, intent_id, trigger)
                    else:
                        record_investigation_intent_enqueue(result="success")
                if self._dispatch_nudge is done:
                    self._dispatch_nudge = None
                    next_nudge, self._pending_nudge = self._pending_nudge, None
                    if next_nudge:
                        self.schedule_dispatch(
                            event_id=next_nudge[0], intent_id=next_nudge[1], trigger=next_nudge[2]
                        )

            job.add_done_callback(finish)
            return
        try:
            self._enqueue_celery_dispatch()
        except Exception as exc:
            self._dispatch_failed(exc, event_id, intent_id, trigger)
        else:
            record_investigation_intent_enqueue(result="success")

    def _dispatch_failed(
        self, exc: Exception, event_id: str | None, intent_id: str | None, trigger: str
    ) -> None:
        self._record_dispatch_enqueue_failure(
            exc, event_id=event_id, intent_id=intent_id, trigger=trigger
        )
        if event_id is not None:
            self._schedule_dispatch_degraded_flag(event_id)
        self._maybe_schedule_in_process_fallback(
            event_id=event_id,
            intent_id=intent_id,
            trigger=trigger,
        )

    async def schedule_dispatch_async(
        self,
        *,
        event_id: str | None = None,
        intent_id: str | None = None,
        trigger: str = "unspecified",
    ) -> None:
        """Async dispatch trigger that awaits the SoftTimeLimit in-process fallback."""
        if self._settings.task_mode is not TaskMode.CELERY:
            return
        try:
            await asyncio.to_thread(self._enqueue_celery_dispatch)
        except Exception as exc:
            self._record_dispatch_enqueue_failure(
                exc,
                event_id=event_id,
                intent_id=intent_id,
                trigger=trigger,
            )
            if event_id is not None:
                await self._set_dispatch_degraded_flag(event_id)
            await self._run_in_process_dispatch_fallback(
                event_id=event_id,
                intent_id=intent_id,
                trigger=trigger,
            )
            return
        record_investigation_intent_enqueue(result="success")
        logger.debug(
            "investigation intent dispatch enqueued trigger=%s intent_id=%s event_id=%s",
            trigger,
            intent_id or "-",
            event_id or "-",
        )

    def _enqueue_celery_dispatch(self) -> None:
        from app.tasks.investigation_intent_tasks import dispatch_pending_investigation_intents

        dispatch_pending_investigation_intents.delay()

    def _record_dispatch_enqueue_failure(
        self,
        exc: Exception,
        *,
        event_id: str | None,
        intent_id: str | None,
        trigger: str,
    ) -> None:
        record_investigation_intent_enqueue(result="failure")
        logger.error(
            "investigation intent dispatch enqueue failed trigger=%s intent_id=%s "
            "event_id=%s error=%s",
            trigger,
            intent_id or "-",
            event_id or "-",
            type(exc).__name__,
        )

    def _maybe_schedule_in_process_fallback(
        self,
        *,
        event_id: str | None,
        intent_id: str | None,
        trigger: str,
    ) -> None:
        if trigger not in _DISPATCH_IN_PROCESS_FALLBACK_TRIGGERS:
            return
        if event_id is None or intent_id is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Sync Celery/context without a loop: run the bounded fallback to
            # completion so SoftTimeLimit recovery does not depend on beat.
            try:
                asyncio.run(
                    self._run_in_process_dispatch_fallback(
                        event_id=event_id,
                        intent_id=intent_id,
                        trigger=trigger,
                    )
                )
            except Exception as exc:
                logger.warning(
                    "investigation intent in-process dispatch fallback failed "
                    "trigger=%s intent_id=%s event_id=%s error=%s",
                    trigger,
                    intent_id,
                    event_id,
                    _safe_dispatch_error(exc),
                )
            return
        loop.create_task(
            self._run_in_process_dispatch_fallback(
                event_id=event_id,
                intent_id=intent_id,
                trigger=trigger,
            )
        )

    async def _run_in_process_dispatch_fallback(
        self,
        *,
        event_id: str | None,
        intent_id: str | None,
        trigger: str,
    ) -> int:
        if trigger not in _DISPATCH_IN_PROCESS_FALLBACK_TRIGGERS:
            return 0
        if event_id is None or intent_id is None:
            return 0
        try:
            if not await self._is_safe_for_in_process_dispatch_fallback(
                event_id=event_id,
                intent_id=intent_id,
            ):
                return 0
            # Bind to the recovered intent — never steal an older global backlog row.
            published = await self.claim_and_publish_intent(
                intent_id,
                conserve_retry_budget=True,
            )
            if published:
                record_dispatch_schedule(
                    domain="investigation_intent",
                    outcome="dispatch_fallback_started",
                )
            logger.info(
                "investigation intent in-process dispatch fallback trigger=%s "
                "intent_id=%s event_id=%s published=%s",
                trigger,
                intent_id,
                event_id,
                int(published),
            )
            return int(published)
        except Exception as exc:
            logger.warning(
                "investigation intent in-process dispatch fallback failed "
                "trigger=%s intent_id=%s event_id=%s error=%s",
                trigger,
                intent_id,
                event_id,
                _safe_dispatch_error(exc),
            )
            return 0

    async def _is_safe_for_in_process_dispatch_fallback(
        self,
        *,
        event_id: str,
        intent_id: str,
    ) -> bool:
        async with self._session_factory() as session:
            intent_row = await session.get(orm.InvestigationIntent, intent_id)
            event_row = await session.get(orm.SecurityEvent, event_id)
            if intent_row is None or event_row is None:
                return False
            if intent_row.event_id != event_id:
                return False
            status = InvestigationIntentStatus(intent_row.status)
            if status not in {
                InvestigationIntentStatus.PENDING,
                InvestigationIntentStatus.RETRY,
            }:
                return False
            if bool(intent_row.include_response_execution):
                return False
            if event_row.status not in _PURE_INVESTIGATION_DISPATCH_STATUSES:
                return False
            unknown_rows = (
                await session.scalars(
                    select(orm.DispositionOutbox.latest_writeback_status).where(
                        orm.DispositionOutbox.event_id == event_id,
                        orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
                    )
                )
            ).all()
            if any(status == WritebackStatus.UNKNOWN.value for status in unknown_rows):
                return False
        return True

    async def claim_and_publish_intent(
        self,
        intent_id: str,
        *,
        conserve_retry_budget: bool = False,
    ) -> bool:
        """Claim and publish one specific intent (ISSUE-324 SoftTimeLimit fallback)."""
        owner = self._claim_owner()
        claimed = await self._claim_intent(intent_id, owner=owner)
        if claimed is None:
            return False
        return await self._publish_claimed_intent(
            claimed,
            owner=owner,
            conserve_retry_budget=conserve_retry_budget,
        )

    def _claim_owner(self) -> str:
        # 相同 worker 可能同时处理多个批次，超时重领后旧领取者不得发布。
        return f"{self._worker_id}-{secrets.token_hex(12)}"

    async def _claim_intent(self, intent_id: str, *, owner: str | None = None) -> str | None:
        """Claim a single PENDING/RETRY (or expired CLAIMED) intent by id."""
        now = datetime.now(UTC)
        lease = timedelta(seconds=int(self._settings.auto_investigate_claim_lease_s))
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(
                    orm.InvestigationIntent,
                    intent_id,
                    with_for_update=True,
                )
                if row is None or row.task_mode not in (None, TaskMode.CELERY.value):
                    return None
                current = InvestigationIntentStatus(row.status)
                if (
                    current is InvestigationIntentStatus.CLAIMED
                    and row.claim_expires_at is not None
                    and row.claim_expires_at < now
                ):
                    validate_intent_transition(current, InvestigationIntentStatus.RETRY)
                    row.status = InvestigationIntentStatus.RETRY.value
                    row.attempt = int(row.attempt or 0) + 1
                    current = InvestigationIntentStatus.RETRY
                if current not in {
                    InvestigationIntentStatus.PENDING,
                    InvestigationIntentStatus.RETRY,
                }:
                    return None
                validate_intent_transition(current, InvestigationIntentStatus.CLAIMED)
                row.status = InvestigationIntentStatus.CLAIMED.value
                row.claim_owner = owner or self._worker_id
                row.claim_expires_at = now + lease
                return row.intent_id

    async def _set_dispatch_degraded_flag(self, event_id: str) -> None:
        degraded = self._degraded
        if degraded is None:
            return
        try:
            await degraded.set_flag(
                event_id,
                "auto_investigate_dispatch_unavailable",
                True,
                writer="InvestigationIntentService",
            )
        except Exception:
            logger.warning(
                "failed to set auto_investigate_dispatch_unavailable event=%s",
                event_id,
                exc_info=True,
            )

    def _schedule_dispatch_degraded_flag(self, event_id: str) -> None:
        """Best-effort event degraded flag when the dispatch trigger cannot enqueue."""
        degraded = self._degraded
        if degraded is None:
            return

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            try:
                asyncio.run(self._set_dispatch_degraded_flag(event_id))
            except Exception:
                logger.warning(
                    "failed to set auto_investigate_dispatch_unavailable event=%s",
                    event_id,
                    exc_info=True,
                )
            return
        loop.create_task(self._set_dispatch_degraded_flag(event_id))

    async def pending_dispatch_stats(self, *, scope: Scope) -> dict[str, int | float | None]:
        """同一快照计算授权范围内的待派发量和最老积压时长。"""
        now = datetime.now(UTC)
        pending_statuses = (
            InvestigationIntentStatus.PENDING.value,
            InvestigationIntentStatus.RETRY.value,
        )
        intent = orm.InvestigationIntent
        query = (
            select(func.count(), func.min(intent.created_at))
            .select_from(intent)
            .join(orm.SecurityEvent, orm.SecurityEvent.event_id == intent.event_id)
            .where(intent.status.in_(pending_statuses), event_filter(scope))
        )
        if scope is not None:
            query = query.where(
                or_(intent.requested_tenant_id.is_(None), intent.requested_tenant_id == scope[0])
            )
        async with self._session_factory() as session:
            pending_count, oldest_created = (await session.execute(query)).one()
        oldest_pending_age_s: float | None = None
        if oldest_created is not None:
            oldest_pending_age_s = max(0.0, (now - oldest_created).total_seconds())
        return {
            "pending_count": pending_count,
            "oldest_pending_age_s": oldest_pending_age_s,
        }

    async def dispatch_sync_batch(self, *, limit: int = 10, scope: Scope = None) -> dict[str, int]:
        """Synchronously claim and publish pending intents (#612 management API).

        Raises ``DependencyUnavailableError`` when broker/metadata is unavailable
        and no investigation task was accepted by the broker in this batch.
        """
        owner = self._claim_owner()
        claimed = await self._claim_batch(limit=limit, owner=owner, scope=scope)
        published = 0
        transient_failure = False
        for intent_id in claimed:
            try:
                if await self._publish_claimed_intent(intent_id, strict=True, owner=owner):
                    published += 1
            except DependencyUnavailableError:
                transient_failure = True
        if transient_failure and published == 0:
            raise DependencyUnavailableError(
                message="celery broker unavailable",
                error_code="dependency_unavailable",
                details={"dependency": "celery_broker", "claimed": len(claimed)},
            )
        return {"claimed": len(claimed), "published": published}

    async def skip_active_intents_for_event_in_session(
        self,
        session: AsyncSession,
        event_id: str,
        *,
        reason: str,
    ) -> int:
        """Mark non-terminal auto-investigate intents skipped (e.g. event merged away)."""
        rows = (
            await session.scalars(
                select(orm.InvestigationIntent)
                .where(
                    orm.InvestigationIntent.event_id == event_id,
                    orm.InvestigationIntent.intent_kind == INTENT_KIND_AUTO_INVESTIGATE,
                    orm.InvestigationIntent.status.not_in(
                        tuple(status.value for status in TERMINAL_INTENT_STATUSES)
                    ),
                )
                .with_for_update()
            )
        ).all()
        skipped = 0
        for row in rows:
            current = InvestigationIntentStatus(row.status)
            validate_intent_transition(current, InvestigationIntentStatus.SKIPPED)
            row.status = InvestigationIntentStatus.SKIPPED.value
            row.skip_reason = reason
            row.broker_task_id = None
            row.claim_owner = None
            row.claim_expires_at = None
            skipped += 1
        return skipped

    async def claim_and_publish_batch(self, *, limit: int = 10) -> int:
        owner = self._claim_owner()
        claimed = await self._claim_batch(limit=limit, owner=owner)
        published = 0
        for intent_id in claimed:
            if await self._publish_claimed_intent(intent_id, owner=owner):
                published += 1
        return published

    async def mark_started(
        self,
        intent_id: str,
        *,
        broker_task_id: str,
        event_id: str | None = None,
        include_response_execution: bool | None = None,
        generate_report: bool | None = None,
        orchestration_mode: str | None = None,
        allow_redelivery: bool = False,
    ) -> IntentDeliveryAdmission:
        """Admit or reject a Celery delivery against the durable intent ledger."""
        async with self._session_factory() as session:
            async with session.begin():
                # 与人工接管、派发保持相同的事件→意图锁序。
                expected_event = await session.scalar(
                    select(orm.InvestigationIntent.event_id).where(
                        orm.InvestigationIntent.intent_id == intent_id
                    )
                )
                if expected_event is None:
                    return IntentDeliveryAdmission.MISSING
                if event_id is not None and expected_event != event_id:
                    return IntentDeliveryAdmission.STALE_SUPERSEDED
                event = await session.get(orm.SecurityEvent, expected_event, with_for_update=True)
                row = await session.get(
                    orm.InvestigationIntent,
                    intent_id,
                    with_for_update=True,
                )
                if row is None or event is None:
                    return IntentDeliveryAdmission.MISSING
                current = InvestigationIntentStatus(row.status)
                if current in TERMINAL_INTENT_STATUSES:
                    return IntentDeliveryAdmission.ALREADY_TERMINAL
                retrying = current is InvestigationIntentStatus.STARTED and allow_redelivery
                # 重复消息、旧轮次、篡改参数均不能开始执行，也不应取消合法消息。
                if (
                    (current is not InvestigationIntentStatus.ENQUEUED and not retrying)
                    or row.event_id != expected_event
                    or row.task_mode not in (None, TaskMode.CELERY.value)
                    or row.intent_kind
                    not in (INTENT_KIND_AUTO_INVESTIGATE, INTENT_KIND_HTTP_INVESTIGATE)
                    or row.broker_task_id != broker_task_id
                    or broker_task_id
                    != deterministic_investigation_task_id(row.intent_id, row.revision)
                    or (
                        include_response_execution is not None
                        and row.include_response_execution is not include_response_execution
                    )
                    or (generate_report is not None and row.generate_report is not generate_report)
                    or (
                        orchestration_mode is not None
                        and row.orchestration_mode != orchestration_mode
                    )
                ):
                    return IntentDeliveryAdmission.STALE_SUPERSEDED
                resume = (
                    retrying or row.revision > 1
                ) and event.status in _EVENT_INVESTIGATION_RESUMABLE
                if (
                    row.intent_kind == INTENT_KIND_HTTP_INVESTIGATE
                    and not await self._http_still_eligible(session, row, event, resume=resume)
                ):
                    await self._set_status_in_session(
                        row,
                        InvestigationIntentStatus.SKIPPED,
                        skip_reason="investigation_preview_changed",
                    )
                    await self._recover_deferred(session, row, event)
                    return IntentDeliveryAdmission.ALREADY_TERMINAL
                if row.intent_kind == INTENT_KIND_AUTO_INVESTIGATE:
                    if not await self._probe_intent_still_eligible(
                        session, row, event, stage="worker", resume=resume
                    ):
                        return IntentDeliveryAdmission.ALREADY_TERMINAL
                    if row.include_response_execution:
                        # 自动研判并不授权处置。撤权时废止旧消息，下一轮只按当前策略派发。
                        response = self._auto_response.evaluate(
                            event,
                            link_role=await resolve_response_link_role(session, event.event_id),
                            source_product=_source_product(event),
                        )
                        if not response.eligible:
                            row.include_response_execution = False
                            await self._set_status_in_session(
                                row,
                                InvestigationIntentStatus.RETRY,
                                last_error="auto_response_revoked",
                                increment_attempt=True,
                            )
                            session.add(
                                orm.EventAuditLog(
                                    event_id=event.event_id,
                                    from_status=event.status,
                                    to_status=event.status,
                                    operator="AutoResponsePolicyService",
                                    reason=format_auto_response_audit_reason(response),
                                )
                            )
                            return IntentDeliveryAdmission.STALE_SUPERSEDED
                if retrying:
                    # 真实重投已通过本轮准入，避免陈旧任务回收器误收正在执行的任务。
                    row.updated_at = datetime.now(UTC)
                    return IntentDeliveryAdmission.ACCEPTED
                validate_intent_transition(current, InvestigationIntentStatus.STARTED)
                row.status = InvestigationIntentStatus.STARTED.value
                row.broker_task_id = broker_task_id
                row.claim_owner = None
                row.claim_expires_at = None
                return IntentDeliveryAdmission.ACCEPTED

    async def mark_terminal(
        self,
        intent_id: str,
        *,
        broker_task_id: str | None = None,
    ) -> bool:
        return await self._transition(
            intent_id,
            InvestigationIntentStatus.TERMINAL,
            clear_claim=True,
            expected_broker_task_id=broker_task_id,
        )

    async def mark_skipped(
        self,
        intent_id: str,
        *,
        reason: str,
        broker_task_id: str | None = None,
    ) -> bool:
        return await self._transition(
            intent_id,
            InvestigationIntentStatus.SKIPPED,
            skip_reason=reason,
            clear_claim=True,
            expected_broker_task_id=broker_task_id,
        )

    async def mark_retry(
        self,
        intent_id: str,
        *,
        error: str,
        broker_task_id: str | None = None,
    ) -> bool:
        return await self._transition(
            intent_id,
            InvestigationIntentStatus.RETRY,
            last_error=error,
            increment_attempt=True,
            clear_claim=True,
            expected_broker_task_id=broker_task_id,
        )

    async def mark_dead(
        self,
        intent_id: str,
        *,
        error: str,
        broker_task_id: str | None = None,
    ) -> bool:
        return await self._transition(
            intent_id,
            InvestigationIntentStatus.DEAD,
            last_error=error,
            clear_claim=True,
            expected_broker_task_id=broker_task_id,
        )

    async def reconcile_stale(self, *, limit: int = 20) -> int:
        now = datetime.now(UTC)
        lease_seconds = int(self._settings.auto_investigate_claim_lease_s)
        max_attempts = int(self._settings.auto_investigate_max_attempts)
        started_stale_s = max(lease_seconds * 4, _STARTED_STALE_MIN_S)
        enqueued_before = now - timedelta(seconds=max(lease_seconds * 4, 30))
        started_before = now - timedelta(seconds=started_stale_s)
        reconciled = 0
        abandoned_task_ids: list[str] = []
        async with self._session_factory() as session:
            async with session.begin():
                rows = (
                    await session.scalars(
                        select(orm.InvestigationIntent)
                        .where(
                            orm.InvestigationIntent.task_mode.is_distinct_from(
                                TaskMode.BACKGROUND.value
                            ),
                            orm.InvestigationIntent.status.in_(
                                (
                                    InvestigationIntentStatus.CLAIMED.value,
                                    InvestigationIntentStatus.ENQUEUED.value,
                                    InvestigationIntentStatus.STARTED.value,
                                )
                            ),
                            # 先过滤再截取，否则未超时的 STARTED 会遮住已超时的 ENQUEUED。
                            or_(
                                orm.InvestigationIntent.claim_expires_at < now,
                                and_(
                                    orm.InvestigationIntent.status
                                    == InvestigationIntentStatus.ENQUEUED.value,
                                    orm.InvestigationIntent.updated_at < enqueued_before,
                                ),
                                and_(
                                    orm.InvestigationIntent.status
                                    == InvestigationIntentStatus.STARTED.value,
                                    orm.InvestigationIntent.updated_at < started_before,
                                ),
                            ),
                        )
                        .order_by(orm.InvestigationIntent.updated_at.asc())
                        .limit(limit)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
                for row in rows:
                    status = InvestigationIntentStatus(row.status)
                    if not self._is_stale_intent_row(
                        row,
                        status=status,
                        now=now,
                        started_stale_s=started_stale_s,
                        lease_seconds=lease_seconds,
                    ):
                        continue
                    event = await session.get(orm.SecurityEvent, row.event_id)
                    previous_task_id = row.broker_task_id
                    if await self._reconcile_stale_row(
                        row,
                        status=status,
                        event=event,
                        max_attempts=max_attempts,
                    ):
                        reconciled += 1
                        if previous_task_id and row.broker_task_id != previous_task_id:
                            abandoned_task_ids.append(previous_task_id)
        if abandoned_task_ids:
            from app.tasks.investigation_tasks import delete_task_metadata

            for task_id in abandoned_task_ids:
                try:
                    await delete_task_metadata(task_id)
                except Exception:
                    logger.warning(
                        "failed to delete stale investigation task metadata task=%s",
                        task_id,
                        exc_info=True,
                    )
        if reconciled:
            self.schedule_dispatch(trigger="reconcile_stale")
        provisional_created = await self._materialize_provisional_intents(
            limit=int(self._settings.auto_investigate_materialize_batch_size)
        )
        return reconciled + provisional_created

    def _is_stale_intent_row(
        self,
        row: orm.InvestigationIntent,
        *,
        status: InvestigationIntentStatus,
        now: datetime,
        started_stale_s: int,
        lease_seconds: int,
    ) -> bool:
        if row.claim_expires_at is not None and row.claim_expires_at < now:
            return True
        if status is InvestigationIntentStatus.ENQUEUED:
            # Broker enqueue can stall well before the STARTED crash window.
            # Use the claim lease (floored at 30s), not the 11-minute STARTED floor.
            enqueued_stale_s = max(lease_seconds * 4, 30)
            return (now - row.updated_at) > timedelta(seconds=enqueued_stale_s)
        if status is InvestigationIntentStatus.STARTED:
            return (now - row.updated_at) > timedelta(seconds=started_stale_s)
        return False

    async def _reconcile_stale_row(
        self,
        row: orm.InvestigationIntent,
        *,
        status: InvestigationIntentStatus,
        event: orm.SecurityEvent | None,
        max_attempts: int,
    ) -> bool:
        if status is InvestigationIntentStatus.STARTED and event is not None:
            if event.status in _EVENT_INVESTIGATION_COMPLETED:
                validate_intent_transition(status, InvestigationIntentStatus.TERMINAL)
                row.status = InvestigationIntentStatus.TERMINAL.value
                row.claim_owner = None
                row.claim_expires_at = None
                return True
            if event.status == EventStatus.FAILED.value:
                validate_intent_transition(status, InvestigationIntentStatus.SKIPPED)
                row.status = InvestigationIntentStatus.SKIPPED.value
                row.skip_reason = "event_failed"
                row.claim_owner = None
                row.claim_expires_at = None
                return True

        next_attempt = int(row.attempt or 0) + 1
        if next_attempt >= max_attempts:
            validate_intent_transition(status, InvestigationIntentStatus.DEAD)
            row.status = InvestigationIntentStatus.DEAD.value
            row.last_error = row.last_error or "max_attempts_exceeded"
        else:
            validate_intent_transition(status, InvestigationIntentStatus.RETRY)
            row.status = InvestigationIntentStatus.RETRY.value
            row.attempt = next_attempt
            row.last_error = row.last_error or "stale_intent_reconciled"
        row.claim_owner = None
        row.claim_expires_at = None
        row.revision = int(row.revision or 1) + 1
        row.broker_task_id = (
            deterministic_investigation_task_id(row.intent_id, int(row.revision))
            if row.status == InvestigationIntentStatus.RETRY.value
            else None
        )
        return True

    async def lookup_by_broker_task_id(self, broker_task_id: str) -> orm.InvestigationIntent | None:
        async with self._session_factory() as session:
            return cast(
                orm.InvestigationIntent | None,
                await session.scalar(
                    select(orm.InvestigationIntent).where(
                        orm.InvestigationIntent.broker_task_id == broker_task_id
                    )
                ),
            )

    async def lookup_active_for_event(self, event_id: str) -> orm.InvestigationIntent | None:
        """Return the latest published auto-investigation for an event."""
        async with self._session_factory() as session:
            return cast(
                orm.InvestigationIntent | None,
                await session.scalar(
                    select(orm.InvestigationIntent)
                    .where(
                        orm.InvestigationIntent.event_id == event_id,
                        orm.InvestigationIntent.intent_kind == INTENT_KIND_AUTO_INVESTIGATE,
                    )
                    .order_by(orm.InvestigationIntent.created_at.desc())
                    .limit(1)
                ),
            )

    async def _claim_batch(
        self, *, limit: int, owner: str | None = None, scope: Scope = None
    ) -> list[str]:
        now = datetime.now(UTC)
        lease = timedelta(seconds=int(self._settings.auto_investigate_claim_lease_s))
        claimed: list[str] = []
        async with self._session_factory() as session:
            async with session.begin():
                rows = (
                    await session.scalars(
                        select(orm.InvestigationIntent)
                        .outerjoin(
                            orm.SecurityEvent,
                            orm.SecurityEvent.event_id == orm.InvestigationIntent.event_id,
                        )
                        .where(
                            event_filter(scope),
                            or_(
                                orm.InvestigationIntent.requested_tenant_id.is_(None),
                                orm.InvestigationIntent.requested_tenant_id == scope[0],
                            )
                            if scope is not None
                            else true(),
                            or_(
                                orm.InvestigationIntent.task_mode.is_(None),
                                orm.InvestigationIntent.task_mode == TaskMode.CELERY.value,
                            ),
                            or_(
                                orm.InvestigationIntent.status.in_(
                                    (
                                        InvestigationIntentStatus.PENDING.value,
                                        InvestigationIntentStatus.RETRY.value,
                                    )
                                ),
                                and_(
                                    orm.InvestigationIntent.status
                                    == InvestigationIntentStatus.CLAIMED.value,
                                    orm.InvestigationIntent.claim_expires_at.is_not(None),
                                    orm.InvestigationIntent.claim_expires_at < now,
                                ),
                            ),
                        )
                        .order_by(*priority_order_columns(now))
                        .limit(limit)
                        .with_for_update(of=orm.InvestigationIntent, skip_locked=True)
                    )
                ).all()
                for row in rows:
                    current = InvestigationIntentStatus(row.status)
                    if (
                        current is InvestigationIntentStatus.CLAIMED
                        and row.claim_expires_at is not None
                        and row.claim_expires_at < now
                    ):
                        validate_intent_transition(current, InvestigationIntentStatus.RETRY)
                        row.status = InvestigationIntentStatus.RETRY.value
                        row.attempt = int(row.attempt or 0) + 1
                        current = InvestigationIntentStatus.RETRY
                    validate_intent_transition(current, InvestigationIntentStatus.CLAIMED)
                    row.status = InvestigationIntentStatus.CLAIMED.value
                    row.claim_owner = owner or self._worker_id
                    row.claim_expires_at = now + lease
                    claimed.append(row.intent_id)
        return claimed

    async def _set_auto_response_dispatch_degraded(self, event_id: str) -> None:
        if self._degraded is not None:
            await self._degraded.set_flag(
                event_id,
                "auto_response_dispatch_unavailable",
                True,
                writer="InvestigationIntentService",
            )

    async def _commit_enqueued_publish_target(
        self,
        intent_id: str,
        *,
        owner: str | None = None,
    ) -> _EnqueuedPublishTarget | None:
        """Persist ENQUEUED before broker publish so workers never see pre-commit rows."""

        async def _commit() -> _EnqueuedPublishTarget | None:
            async with self._session_factory() as session:
                async with session.begin():
                    event_id = await session.scalar(
                        select(orm.InvestigationIntent.event_id).where(
                            orm.InvestigationIntent.intent_id == intent_id
                        )
                    )
                    if event_id is None:
                        return None

                    event = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    row = await session.get(
                        orm.InvestigationIntent,
                        intent_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return None
                    claimed_status = InvestigationIntentStatus(row.status)
                    if (
                        claimed_status is not InvestigationIntentStatus.CLAIMED
                        or row.task_mode not in (None, TaskMode.CELERY.value)
                        or row.claim_owner != (owner or self._worker_id)
                        or row.claim_expires_at is None
                        or row.claim_expires_at <= datetime.now(UTC)
                    ):
                        return None
                    if event is None:
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.SKIPPED,
                            skip_reason="event_missing",
                        )
                        return None
                    resume_from_checkpoint = (
                        int(row.revision or 1) > 1
                        and event.status in _EVENT_INVESTIGATION_RESUMABLE
                    )
                    if (
                        row.intent_kind == INTENT_KIND_AUTO_INVESTIGATE
                        and not await self._probe_intent_still_eligible(
                            session,
                            row,
                            event,
                            stage="dispatch",
                            resume=resume_from_checkpoint,
                        )
                    ):
                        return None
                    if event.status != EventStatus.NEW.value and not resume_from_checkpoint:
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.SKIPPED,
                            skip_reason="event_not_new",
                        )
                        return None
                    if (
                        row.intent_kind == INTENT_KIND_HTTP_INVESTIGATE
                        and not await self._http_still_eligible(
                            session, row, event, resume=resume_from_checkpoint
                        )
                    ):
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.SKIPPED,
                            skip_reason="investigation_preview_changed",
                        )
                        await self._recover_deferred(session, row, event)
                        return None
                    sibling_blocking = await session.scalar(
                        select(orm.InvestigationIntent.intent_id).where(
                            orm.InvestigationIntent.event_id == row.event_id,
                            orm.InvestigationIntent.intent_id != row.intent_id,
                            orm.InvestigationIntent.status.in_(
                                (
                                    InvestigationIntentStatus.CLAIMED.value,
                                    InvestigationIntentStatus.ENQUEUED.value,
                                    InvestigationIntentStatus.STARTED.value,
                                )
                            ),
                        )
                    )
                    if sibling_blocking is not None:
                        await self._set_status_in_session(
                            row,
                            InvestigationIntentStatus.RETRY,
                            last_error="sibling_intent_active",
                            increment_attempt=True,
                        )
                        return None
                    include_response = bool(row.include_response_execution)
                    if row.intent_kind == INTENT_KIND_AUTO_INVESTIGATE:
                        link_role = await resolve_response_link_role(session, event.event_id)
                        response_decision = self._auto_response.evaluate(
                            event,
                            link_role=link_role,
                            source_product=_source_product(event),
                        )
                        include_response = response_decision.eligible
                        row.include_response_execution = include_response
                        if self._auto_response.enabled:
                            session.add(
                                orm.EventAuditLog(
                                    event_id=event.event_id,
                                    from_status=event.status,
                                    to_status=event.status,
                                    operator="AutoResponsePolicyService",
                                    reason=format_auto_response_audit_reason(response_decision),
                                )
                            )
                    task_id = deterministic_investigation_task_id(row.intent_id, int(row.revision))
                    validate_intent_transition(
                        InvestigationIntentStatus.CLAIMED,
                        InvestigationIntentStatus.ENQUEUED,
                    )
                    row.status = InvestigationIntentStatus.ENQUEUED.value
                    row.broker_task_id = task_id
                    row.claim_owner = None
                    row.claim_expires_at = None
                    row.last_error = None
                    return _EnqueuedPublishTarget(
                        row.event_id,
                        task_id,
                        row.intent_id,
                        include_response,
                        bool(row.generate_report),
                        str(row.orchestration_mode or "graph"),
                        resume_from_checkpoint,
                    )

        return await run_with_db_retry(
            _commit,
            operation="commit_enqueued_publish_target",
        )

    async def _revert_enqueued_after_publish_failure(
        self,
        target: _EnqueuedPublishTarget,
        exc: Exception,
        *,
        conserve_retry_budget: bool = False,
        unexpected: bool = False,
    ) -> None:
        from app.tasks.investigation_tasks import delete_task_metadata

        async with self._session_factory() as session:
            async with session.begin():
                # 迟到的发布异常不能回退已经启动的任务或后续轮次。
                row = await session.get(
                    orm.InvestigationIntent, target.intent_id, with_for_update=True
                )
                if (
                    row is None
                    or row.broker_task_id != target.task_id
                    or row.status != InvestigationIntentStatus.ENQUEUED.value
                ):
                    return
                retry = conserve_retry_budget or (
                    not unexpected
                    and row.attempt + 1 < self._settings.auto_investigate_max_attempts
                )
                await self._set_status_in_session(
                    row,
                    InvestigationIntentStatus.RETRY if retry else InvestigationIntentStatus.DEAD,
                    last_error=_safe_dispatch_error(exc),
                    increment_attempt=retry and not conserve_retry_budget,
                )
                if conserve_retry_budget:
                    # 不重复扣减重试预算，仍要隔离不确定是否已入队的旧消息。
                    row.revision += 1
                    row.broker_task_id = None
                elif unexpected:
                    row.broker_task_id = None
        try:
            await delete_task_metadata(target.task_id)
        except Exception as cleanup:
            logger.warning("task metadata cleanup failed error=%s", _safe_dispatch_error(cleanup))
        await self._set_dispatch_degraded_flag(target.event_id)
        if target.include_response_execution:
            await self._set_auto_response_dispatch_degraded(target.event_id)

    async def _publish_claimed_intent(
        self,
        intent_id: str,
        *,
        strict: bool = False,
        owner: str | None = None,
        conserve_retry_budget: bool = False,
    ) -> bool:
        target = await self._commit_enqueued_publish_target(intent_id, owner=owner)
        if target is None:
            return False

        from kombu.exceptions import OperationalError

        from app.tasks.investigation_tasks import (
            publish_analysis_only_investigation_for_intent,
            publish_investigation_for_intent,
            register_task_metadata,
        )

        try:
            await register_task_metadata(target.task_id, target.event_id)
            if target.orchestration_mode == "analysis_only":
                await asyncio.to_thread(
                    publish_analysis_only_investigation_for_intent,
                    event_id=target.event_id,
                    task_id=target.task_id,
                    intent_id=target.intent_id,
                    generate_report=target.generate_report,
                    resume_from_checkpoint=target.resume_from_checkpoint,
                )
            else:
                await asyncio.to_thread(
                    publish_investigation_for_intent,
                    event_id=target.event_id,
                    task_id=target.task_id,
                    intent_id=target.intent_id,
                    include_response_execution=target.include_response_execution,
                    generate_report=target.generate_report,
                    resume_from_checkpoint=target.resume_from_checkpoint,
                )
        except (DependencyUnavailableError, OperationalError, OSError, ConnectionError) as exc:
            logger.warning(
                "broker publish failed intent=%s event=%s err=%s",
                target.intent_id,
                target.event_id,
                _safe_dispatch_error(exc),
            )
            await self._revert_enqueued_after_publish_failure(
                target,
                exc,
                conserve_retry_budget=conserve_retry_budget,
            )
            if strict:
                if isinstance(exc, DependencyUnavailableError):
                    raise
                raise DependencyUnavailableError(
                    message="celery broker unavailable",
                    error_code="dependency_unavailable",
                    details={
                        "dependency": "celery_broker",
                        "event_id": target.event_id,
                        "intent_id": target.intent_id,
                    },
                ) from exc
            return False
        except Exception as exc:
            logger.error(
                "unexpected publish failure intent=%s event=%s error=%s",
                target.intent_id,
                target.event_id,
                _safe_dispatch_error(exc),
            )
            await self._revert_enqueued_after_publish_failure(
                target,
                exc,
                conserve_retry_budget=conserve_retry_budget,
                unexpected=True,
            )
            return False
        return True

    async def _transition(
        self,
        intent_id: str,
        target: InvestigationIntentStatus,
        *,
        broker_task_id: str | None = None,
        skip_reason: str | None = None,
        last_error: str | None = None,
        increment_attempt: bool = False,
        clear_claim: bool = False,
        expected_broker_task_id: str | None = None,
    ) -> bool:
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(
                    orm.InvestigationIntent,
                    intent_id,
                    with_for_update=True,
                )
                if row is None:
                    return False
                current = InvestigationIntentStatus(row.status)
                if expected_broker_task_id is not None and (
                    current is not InvestigationIntentStatus.STARTED
                    or row.broker_task_id != expected_broker_task_id
                ):
                    logger.info(
                        "stale intent completion ignored intent=%s current=%s "
                        "expected_task=%s actual_task=%s",
                        intent_id,
                        current.value,
                        expected_broker_task_id,
                        row.broker_task_id,
                    )
                    return False
                if current in TERMINAL_INTENT_STATUSES:
                    return False
                validate_intent_transition(current, target)
                row.status = target.value
                if broker_task_id is not None:
                    row.broker_task_id = broker_task_id
                if skip_reason is not None:
                    row.skip_reason = skip_reason
                if last_error is not None:
                    row.last_error = last_error
                if increment_attempt:
                    row.attempt = int(row.attempt or 0) + 1
                    row.revision = int(row.revision or 1) + 1
                    row.broker_task_id = (
                        deterministic_investigation_task_id(
                            row.intent_id,
                            int(row.revision),
                        )
                        if target is InvestigationIntentStatus.RETRY
                        else None
                    )
                if clear_claim:
                    row.claim_owner = None
                    row.claim_expires_at = None
                return True

    async def _set_status_in_session(
        self,
        row: orm.InvestigationIntent,
        target: InvestigationIntentStatus,
        *,
        skip_reason: str | None = None,
        last_error: str | None = None,
        increment_attempt: bool = False,
    ) -> None:
        current = InvestigationIntentStatus(row.status)
        validate_intent_transition(current, target)
        row.status = target.value
        if skip_reason is not None:
            row.skip_reason = skip_reason
        if last_error is not None:
            row.last_error = last_error
        if increment_attempt:
            row.attempt = int(row.attempt or 0) + 1
            row.revision = int(row.revision or 1) + 1
            row.broker_task_id = (
                deterministic_investigation_task_id(
                    row.intent_id,
                    int(row.revision),
                )
                if target is InvestigationIntentStatus.RETRY
                else None
            )
        row.claim_owner = None
        row.claim_expires_at = None

    async def _materialize_provisional_intents(self, *, limit: int) -> int:
        if not self._policy.enabled or limit < 1:
            return 0
        cutoff = self._provisional_cutoff()
        retry_before = datetime.now(UTC) - timedelta(
            seconds=int(self._settings.auto_investigate_reconcile_interval_s)
        )
        intent_exists = (
            select(orm.InvestigationIntent.intent_id)
            .where(
                orm.InvestigationIntent.event_id == orm.SecurityEvent.event_id,
                or_(
                    and_(
                        orm.InvestigationIntent.intent_kind == INTENT_KIND_AUTO_INVESTIGATE,
                        or_(
                            orm.InvestigationIntent.admission_version.is_(None),
                            orm.InvestigationIntent.admission_version
                            == orm.SecurityEvent.investigation_version,
                        ),
                    ),
                    orm.InvestigationIntent.status.not_in(
                        tuple(status.value for status in TERMINAL_INTENT_STATUSES)
                    ),
                ),
            )
            .exists()
        )
        created = 0
        async with self._session_factory() as session:
            async with session.begin():
                candidates = (
                    await session.execute(
                        select(orm.SourceEventLink.id, orm.SecurityEvent)
                        .select_from(orm.SourceEventLink)
                        .join(
                            orm.SecurityEvent,
                            orm.SecurityEvent.event_id == orm.SourceEventLink.event_id,
                        )
                        .where(
                            orm.SourceEventLink.role == PROVISIONAL_LINK_ROLE,
                            orm.SourceEventLink.promotion_status == "none",
                            orm.SourceEventLink.source_record_id
                            == orm.SecurityEvent.current_primary_source_record_id,
                            orm.SourceEventLink.created_at <= cutoff,
                            or_(
                                orm.SourceEventLink.auto_checked_at.is_(None),
                                orm.SourceEventLink.auto_checked_at <= retry_before,
                            ),
                            orm.SecurityEvent.status == EventStatus.NEW.value,
                            orm.SecurityEvent.created_at <= cutoff,
                            ~intent_exists,
                        )
                        .order_by(
                            orm.SourceEventLink.auto_checked_at.asc().nulls_first(),
                            orm.SourceEventLink.created_at,
                            orm.SourceEventLink.id,
                        )
                        .limit(limit)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
                if candidates:
                    # 独立记录扫描进度，保留原链接的业务更新时间。重启后从未查项继续。
                    await session.execute(
                        update(orm.SourceEventLink)
                        .where(orm.SourceEventLink.id.in_([link_id for link_id, _ in candidates]))
                        .values(
                            auto_checked_at=datetime.now(UTC),
                            updated_at=orm.SourceEventLink.updated_at,
                        )
                    )
                for _, event in candidates:
                    intent_id = await self.maybe_create_pending_in_session(
                        session,
                        event,
                        link_role=PROVISIONAL_LINK_ROLE,
                        source_product=_source_product(event),
                        created_or_promoted=True,
                    )
                    if intent_id is not None:
                        created += 1
        if created:
            self.schedule_dispatch(trigger="materialize_provisional")
        return created


__all__ = [
    "InvestigationIntentService",
    "deterministic_investigation_task_id",
    "new_intent_id",
]
