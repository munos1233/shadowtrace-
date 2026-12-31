"""Celery investigation task (ISSUE-056)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any, NoReturn

from celery.exceptions import SoftTimeLimitExceeded
from kombu.exceptions import OperationalError

from app.core.celery_app import celery_app
from app.core.celery_delivery import (
    CELERY_REDELIVERY_MAX_RETRIES,
    DEFER_RETRY_HEADER,
    DEFER_RETRY_MAX_ATTEMPTS,
    LOOKUP_RETRY_HEADER,
    LOOKUP_RETRY_MAX_ATTEMPTS,
    REDELIVERY_RESUME_STATUSES,
    RedeliveryDecision,
    RedeliveryDeferRetry,
    RedeliveryHandoffAction,
    RedeliveryLookupRetry,
    celery_task_owner_id,
    defer_retry_count,
    defer_retry_countdown,
    evaluate_redelivered_investigation_decision,
    evaluate_redelivery_handoff,
    lookup_retry_count,
    lookup_retry_countdown,
    normalize_public_task_state,
    record_redelivery_recovery_needed,
)
from app.core.errors import (
    DependencyUnavailableError,
    InvestigationInProgressError,
    InvestigationLeaseLostError,
)
from app.core.redis_client import RedisClient
from app.models.enums import EventStatus, InvestigationIntentStatus
from app.models.investigation_intent import (
    INTENT_KIND_AUTO_INVESTIGATE,
    INTENT_KIND_HTTP_INVESTIGATE,
    IntentDeliveryAdmission,
)
from app.tasks.investigation_task_contract import (
    build_analysis_only_dispatch_kwargs,
    build_investigation_dispatch_kwargs,
)

logger = logging.getLogger(__name__)

TASK_NAME = "shadowtrace.run_investigation"
TASK_QUEUE = "investigation"
TASK_META_PREFIX = "shadowtrace:celery:task:"
TASK_META_TTL_SECONDS = 86_400


def _release_celery_task_loop_resources() -> None:
    """Strategy B (#623 / ISSUE-252): drop loop-bound clients after each asyncio.run task.

    Must discard redis.asyncio clients (and redis-backed singletons) — not only the
    investigation stack — otherwise the next task hits ``Event loop is closed`` on
    checkpoint persist/load and sticks in memory_fallback.
    """
    from app.api.v1.deps import (
        reset_investigation_stack_cache,
        reset_loop_bound_redis_resources,
    )
    from app.core.embedding.factory import reset_embedding_client
    from app.playbook.resources import reset_playbook_resources_cache
    from app.rag.resources import reset_loaded_retrieval_resources

    reset_investigation_stack_cache()
    reset_loop_bound_redis_resources()
    reset_loaded_retrieval_resources()
    reset_playbook_resources_cache()
    reset_embedding_client()


def _task_meta_key(task_id: str) -> str:
    return f"{TASK_META_PREFIX}{task_id}"


async def register_task_metadata(
    task_id: str,
    event_id: str,
    *,
    redis_url: str | None = None,
) -> None:
    """Persist ``task_id → event_id`` so status queries can resolve unknown tasks."""
    from app.core.config import get_settings

    url = redis_url or get_settings().redis_url
    client = RedisClient(url=url)
    try:
        if not await client.ping():
            raise DependencyUnavailableError(
                message="task metadata store unavailable",
                error_code="dependency_unavailable",
                details={"dependency": "redis"},
            )
        redis = client.get_client()
        await redis.set(_task_meta_key(task_id), event_id, ex=TASK_META_TTL_SECONDS)
    finally:
        await client.aclose()


async def delete_task_metadata(task_id: str, *, redis_url: str | None = None) -> None:
    """Best-effort cleanup when Celery dispatch fails after metadata registration."""
    from app.core.config import get_settings

    url = redis_url or get_settings().redis_url
    client = RedisClient(url=url)
    try:
        if await client.ping():
            redis = client.get_client()
            await redis.delete(_task_meta_key(task_id))
    finally:
        await client.aclose()


async def lookup_task_event_id(task_id: str) -> str | None:
    from app.core.config import get_settings

    client = RedisClient(url=get_settings().redis_url)
    try:
        if not await client.ping():
            return None
        redis = client.get_client()
        value = await redis.get(_task_meta_key(task_id))
        if value is None:
            return None
        return value.decode() if isinstance(value, bytes) else str(value)
    finally:
        await client.aclose()


async def execute_investigation(
    event_id: str,
    *,
    include_response_execution: bool = False,
    generate_report: bool = True,
    owner_id: str | None = None,
    lease_acquired: bool = False,
) -> dict[str, str]:
    """Run SuperAgent investigation (called from Celery worker via ``asyncio.run``).

    When *lease_acquired* is True the HTTP layer already holds the lease for
    *event_id* with *owner_id*; SuperAgent will skip its own acquire and only
    start renewal (ISSUE-186).
    """
    from app.api.v1.deps import _get_session_factory, get_super_agent
    from app.services.evidence_projection import EvidenceProjection, bind_evidence_projection
    from app.services.investigation_guidance import record_investigation_workflow_path

    session_factory = _get_session_factory()
    if include_response_execution:
        await record_investigation_workflow_path(
            session_factory,
            event_id,
            workflow_path="full_loop",
            include_response_execution=True,
        )

    try:
        agent = await get_super_agent()
        projection = EvidenceProjection(session_factory)
        with bind_evidence_projection(projection):
            await agent.investigate(
                event_id,
                owner_id=owner_id,
                lease_acquired=lease_acquired,
                include_response_execution=include_response_execution,
                generate_report=generate_report,
            )
        return {"status": "completed", "event_id": event_id}
    except InvestigationInProgressError:
        logger.info(
            "run_investigation skipped for event=%s — lease already held",
            event_id,
        )
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "investigation_in_progress",
        }
    except InvestigationLeaseLostError:
        logger.info(
            "run_investigation stopped for event=%s — lease lost mid-run",
            event_id,
        )
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "investigation_lease_lost",
        }


async def _dispatch_existing_intent(
    event_id: str,
    *,
    intent_id: str | None,
    revision: int | None,
    mode: str,
    include_response_execution: bool,
    generate_report: bool,
    owner_id: str | None,
    lease_acquired: bool,
) -> str:
    """仅补发当前轮已冻结的消息，禁止按事件猜测意图或从调用方继承租约。"""
    from sqlalchemy import select

    from app.db import models as orm
    from app.db.session import get_session_factory
    from app.services.investigation_intent_service import (
        _EVENT_INVESTIGATION_RESUMABLE,
        deterministic_investigation_task_id,
    )

    if (
        not isinstance(intent_id, str)
        or not intent_id.strip()
        or type(revision) is not int
        or revision < 1
        or owner_id is not None
        or lease_acquired is not False
    ):
        raise ValueError("dispatch requires an existing intent revision without an inherited lease")
    task_id = deterministic_investigation_task_id(intent_id, revision)
    factory = get_session_factory()
    async with factory() as session:
        row = await session.get(orm.InvestigationIntent, intent_id)
        if (
            row is None
            or row.intent_kind not in (INTENT_KIND_AUTO_INVESTIGATE, INTENT_KIND_HTTP_INVESTIGATE)
            or row.status != InvestigationIntentStatus.ENQUEUED.value
            or row.task_mode == "background"
            or row.broker_task_id != task_id
            or row.revision != revision
            or row.event_id != event_id
            or row.orchestration_mode != mode
            or row.include_response_execution is not include_response_execution
            or row.generate_report is not generate_report
        ):
            raise ValueError("dispatch does not match the enqueued investigation intent")
        status = await session.scalar(
            select(orm.SecurityEvent.status).where(orm.SecurityEvent.event_id == event_id)
        )
        resume = revision > 1 and status in _EVENT_INVESTIGATION_RESUMABLE
        if status != EventStatus.NEW.value and not resume:
            raise ValueError("event is no longer eligible for investigation dispatch")

    # 不跨网络持有数据库事务。消费端持锁复核同一轮，拒绝期间已失效的消息。
    await register_task_metadata(task_id, event_id)
    try:
        if mode == "analysis_only":
            await asyncio.to_thread(
                publish_analysis_only_investigation_for_intent,
                event_id=event_id,
                task_id=task_id,
                intent_id=intent_id,
                generate_report=generate_report,
                resume_from_checkpoint=resume,
            )
        else:
            await asyncio.to_thread(
                publish_investigation_for_intent,
                event_id=event_id,
                task_id=task_id,
                intent_id=intent_id,
                include_response_execution=include_response_execution,
                generate_report=generate_report,
                resume_from_checkpoint=resume,
            )
    except (OperationalError, OSError, ConnectionError) as exc:
        await delete_task_metadata(task_id)
        raise DependencyUnavailableError(
            message="celery broker unavailable",
            error_code="task_unavailable",
            details={"dependency": "celery_broker", "event_id": event_id},
        ) from exc
    return task_id


async def dispatch_investigation(
    event_id: str,
    *,
    intent_id: str | None = None,
    revision: int | None = None,
    include_response_execution: bool = False,
    generate_report: bool = True,
    owner_id: str | None = None,
    lease_acquired: bool = False,
) -> str:
    """补发账本中已获准的 graph 调查。"""
    return await _dispatch_existing_intent(
        event_id,
        intent_id=intent_id,
        revision=revision,
        mode="graph",
        include_response_execution=include_response_execution,
        generate_report=generate_report,
        owner_id=owner_id,
        lease_acquired=lease_acquired,
    )


def publish_investigation_for_intent(
    *,
    event_id: str,
    task_id: str,
    intent_id: str,
    include_response_execution: bool = False,
    generate_report: bool = True,
    resume_from_checkpoint: bool = False,
) -> None:
    """Publish a deterministic Celery task for a claimed investigation intent.

    ``include_response_execution`` is resolved by AutoResponsePolicyService at
    ENQUEUED commit time (#613); auto-investigate intent creation never sets it.

    ``generate_report`` is stored on the intent row (ISSUE-204); auto paths
    default False at intent creation.

    Raises broker connectivity errors to the caller; ingest paths must catch.
    """
    kwargs = build_investigation_dispatch_kwargs(
        include_response_execution=include_response_execution,
        generate_report=generate_report,
        intent_id=intent_id,
        resume_from_checkpoint=resume_from_checkpoint,
    )
    run_investigation.apply_async(
        args=[event_id],
        kwargs=kwargs,
        task_id=task_id,
        queue=TASK_QUEUE,
    )


def publish_analysis_only_investigation_for_intent(
    *,
    event_id: str,
    task_id: str,
    intent_id: str,
    generate_report: bool = True,
    resume_from_checkpoint: bool = False,
) -> None:
    """Publish an analysis-only worker delivery fenced by a durable intent."""
    kwargs = build_analysis_only_dispatch_kwargs(
        generate_report=generate_report,
        intent_id=intent_id,
        resume_from_checkpoint=resume_from_checkpoint,
    )
    run_analysis_only_investigation.apply_async(
        args=[event_id],
        kwargs=kwargs,
        task_id=task_id,
        queue=ANALYSIS_ONLY_TASK_QUEUE,
    )


async def _admit_intent_delivery(
    intent_id: str | None,
    broker_task_id: str,
    *,
    event_id: str,
    include_response_execution: bool,
    generate_report: bool,
    orchestration_mode: str,
    allow_redelivery: bool,
    resume_from_checkpoint: bool,
    owner_id: str | None,
    lease_acquired: bool,
) -> IntentDeliveryAdmission:
    """只执行账本已冻结的派发意图，消息不能自行声明已持有租约。"""
    from app.db.session import get_session_factory
    from app.services.investigation_intent_service import InvestigationIntentService

    if not isinstance(intent_id, str) or not intent_id.strip():
        return IntentDeliveryAdmission.MISSING
    if (
        not isinstance(event_id, str)
        or not event_id.strip()
        or not isinstance(broker_task_id, str)
        or not broker_task_id.strip()
        or not isinstance(include_response_execution, bool)
        or not isinstance(generate_report, bool)
        or not isinstance(resume_from_checkpoint, bool)
        or owner_id is not None
        or lease_acquired is not False
    ):
        return IntentDeliveryAdmission.STALE_SUPERSEDED

    if allow_redelivery:
        logger.info(
            "investigation redelivery event=%s task=%s mode=%s",
            event_id,
            broker_task_id,
            orchestration_mode,
        )
    service = InvestigationIntentService(get_session_factory())
    return await service.mark_started(
        intent_id,
        broker_task_id=broker_task_id,
        event_id=event_id,
        include_response_execution=include_response_execution,
        generate_report=generate_report,
        orchestration_mode=orchestration_mode,
        allow_redelivery=allow_redelivery,
    )


def _rejected_delivery(event_id: str, admission: IntentDeliveryAdmission) -> dict[str, str]:
    logger.info("delivery rejected event=%.128r admission=%s", event_id, admission.value)
    reason = {
        IntentDeliveryAdmission.STALE_SUPERSEDED: "stale_broker_task",
        IntentDeliveryAdmission.ALREADY_TERMINAL: "intent_already_terminal",
        IntentDeliveryAdmission.MISSING: "intent_missing",
    }[admission]
    return _skipped_delivery_result(event_id, reason=reason)


def _skipped_delivery_result(
    event_id: str,
    *,
    reason: str,
) -> dict[str, str]:
    return {
        "status": "skipped",
        "event_id": event_id,
        "reason": reason,
    }


def _redelivery_retry_headers(
    request_headers: dict[str, object] | None,
    *,
    lookup_attempt: int | None = None,
    defer_attempt: int | None = None,
) -> dict[str, object]:
    headers = dict(request_headers or {})
    if lookup_attempt is not None:
        headers[LOOKUP_RETRY_HEADER] = lookup_attempt
    if defer_attempt is not None:
        headers[DEFER_RETRY_HEADER] = defer_attempt
    return headers


def _raise_lookup_retry(
    event_id: str,
    *,
    attempt: int,
    cause: BaseException | None = None,
) -> NoReturn:
    raise RedeliveryLookupRetry(event_id, attempt=attempt, cause=cause)


def _raise_defer_retry(event_id: str, *, reason: str, attempt: int) -> NoReturn:
    raise RedeliveryDeferRetry(event_id, reason=reason, attempt=attempt)


def _celery_redelivery_retry(
    task: Any,
    exc: RedeliveryLookupRetry | RedeliveryDeferRetry,
    *,
    request_headers: dict[str, object] | None,
) -> NoReturn:
    """Retry broker redelivery without ack; propagate typed retry counters via headers."""
    if isinstance(exc, RedeliveryLookupRetry):
        countdown = lookup_retry_countdown(exc.attempt)
        headers = _redelivery_retry_headers(
            request_headers,
            lookup_attempt=exc.attempt,
        )
    else:
        countdown = defer_retry_countdown(exc.attempt)
        headers = _redelivery_retry_headers(
            request_headers,
            defer_attempt=exc.attempt,
        )
    logger.info(
        "run_investigation redelivery retry event=%s countdown=%.2fs attempt=%s",
        exc.event_id,
        countdown,
        exc.attempt,
    )
    raise task.retry(
        exc=exc,
        countdown=countdown,
        headers=headers,
        max_retries=CELERY_REDELIVERY_MAX_RETRIES,
    ) from exc


async def _release_inherited_lease(
    event_id: str,
    owner_id: str,
    *,
    lease_acquired: bool,
) -> None:
    """Release a lease this delivery inherited, including early redelivery exits."""
    if not lease_acquired:
        return
    from app.api.v1.deps import get_event_lease

    try:
        await get_event_lease().release(event_id, owner_id)
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        logger.warning(
            "redelivery resume lease release failed event=%s owner=%s",
            event_id,
            owner_id,
            exc_info=True,
        )


async def execute_redelivery_resume(
    event_id: str,
    *,
    owner_id: str,
    event_status: EventStatus | None,
    lease_acquired: bool = False,
    include_response_execution: bool = False,
    analysis_only: bool = False,
    generate_report: bool = True,
) -> dict[str, str]:
    """Resume investigation from checkpoint when broker redelivery proves handoff."""
    from app.api.v1.deps import (
        _get_degraded_flags,
        _get_session_factory,
        get_super_agent,
        get_workflow_runtime,
    )
    from app.orchestration.graph_resume_observability import execute_graph_resume_with_retry

    if event_status is EventStatus.WAITING_APPROVAL:
        await _release_inherited_lease(event_id, owner_id, lease_acquired=lease_acquired)
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "waiting_approval",
        }
    if event_status in {EventStatus.CLOSED, EventStatus.FAILED}:
        await _release_inherited_lease(event_id, owner_id, lease_acquired=lease_acquired)
        return _skipped_delivery_result(event_id, reason="terminal_event")

    if analysis_only:
        return await execute_analysis_only_investigation(
            event_id,
            generate_report=generate_report,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
            allow_resume=event_status is not None and event_status is not EventStatus.NEW,
        )
    if event_status not in REDELIVERY_RESUME_STATUSES:
        return await execute_investigation(
            event_id,
            include_response_execution=include_response_execution,
            generate_report=generate_report,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
        )

    outcome = await execute_graph_resume_with_retry(
        event_id,
        session_factory=_get_session_factory(),
        get_super_agent=get_super_agent,
        get_workflow_runtime=get_workflow_runtime,
        degraded_flags=_get_degraded_flags(),
        lease_acquired=lease_acquired,
        owner_id=owner_id,
    )
    if outcome == "deferred":
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "lease_deferred",
        }
    if outcome == "skipped":
        return _skipped_delivery_result(event_id, reason="resume_skipped")
    await _release_inherited_lease(event_id, owner_id, lease_acquired=lease_acquired)
    return {"status": "completed", "event_id": event_id}


async def _handle_redelivered_investigation(
    event_id: str,
    *,
    task_id: str,
    owner_id: str,
    request_headers: dict[str, object] | None,
    lease_acquired: bool,
    include_response_execution: bool = False,
    analysis_only: bool = False,
    generate_report: bool = True,
) -> dict[str, str] | None:
    """Return a terminal skip payload or resume result for broker redelivery."""
    decision, event_status = await evaluate_redelivered_investigation_decision(event_id)

    if decision is RedeliveryDecision.RETRY_LOOKUP:
        attempt = lookup_retry_count(request_headers) + 1
        if attempt >= LOOKUP_RETRY_MAX_ATTEMPTS:
            await record_redelivery_recovery_needed(
                event_id,
                task_id=task_id,
                reason="lookup_retry_exhausted",
            )
            # Durable recovery recorded — stop retrying (ack this delivery).
            return _skipped_delivery_result(event_id, reason="lookup_retry_exhausted")
        _raise_lookup_retry(event_id, attempt=attempt)

    if decision is RedeliveryDecision.ACK_TERMINAL:
        logger.info(
            "run_investigation redelivery ack_terminal event=%s status=%s",
            event_id,
            event_status.value if event_status is not None else None,
        )
        return _skipped_delivery_result(event_id, reason="terminal_event")

    handoff = await evaluate_redelivery_handoff(
        event_id,
        task_id=task_id,
        owner_id=owner_id,
        event_status=event_status,
    )
    if handoff.action is RedeliveryHandoffAction.RETRY_DEFER:
        attempt = defer_retry_count(request_headers) + 1
        if attempt >= DEFER_RETRY_MAX_ATTEMPTS:
            await record_redelivery_recovery_needed(
                event_id,
                task_id=task_id,
                reason=handoff.reason or "defer_retry_exhausted",
            )
            return _skipped_delivery_result(
                event_id,
                reason=handoff.reason or "defer_retry_exhausted",
            )
        _raise_defer_retry(
            event_id,
            reason=handoff.reason or "defer",
            attempt=attempt,
        )

    logger.info(
        "run_investigation redelivery resume event=%s reason=%s status=%s",
        event_id,
        handoff.reason,
        event_status.value if event_status is not None else None,
    )
    return await execute_redelivery_resume(
        event_id,
        owner_id=owner_id,
        event_status=event_status,
        lease_acquired=lease_acquired
        or handoff.reason in {"lease_acquired", "lease_owned_by_delivery"},
        include_response_execution=include_response_execution,
        analysis_only=analysis_only,
        generate_report=generate_report,
    )


async def _finalize_intent_from_result(
    intent_id: str,
    result: dict[str, str],
    *,
    broker_task_id: str,
) -> None:
    from app.db.session import get_session_factory
    from app.services.investigation_intent_service import InvestigationIntentService

    service = InvestigationIntentService(get_session_factory())
    status = str(result.get("status") or "")
    if status == "skipped":
        reason = str(result.get("reason") or "investigation_skipped")
        if reason in {
            "investigation_in_progress",
            "investigation_lease_lost",
            "waiting_approval",
            "lease_deferred",
        }:
            # Lease contention / loss before this delivery owns execution — keep
            # the durable intent recoverable instead of a terminal SKIPPED hole.
            await service.mark_retry(
                intent_id,
                error=reason,
                broker_task_id=broker_task_id,
            )
            return
        await service.mark_skipped(
            intent_id,
            reason=reason,
            broker_task_id=broker_task_id,
        )
    else:
        await service.mark_terminal(
            intent_id,
            broker_task_id=broker_task_id,
        )


async def resolve_task_state(task_id: str) -> tuple[str, str | None]:
    """Return Celery state and optional event_id for a dispatched task."""
    from celery.result import AsyncResult

    # 旧内部诊断兼容入口，仅供非授权判断的诊断。读结果后端不能占住事件循环。
    def snapshot() -> str:
        return normalize_public_task_state(AsyncResult(task_id, app=celery_app).state)

    event_id = await lookup_task_event_id(task_id)
    if event_id is None:
        from app.db.session import get_session_factory
        from app.services.investigation_intent_service import InvestigationIntentService

        intent = await InvestigationIntentService(get_session_factory()).lookup_by_broker_task_id(
            task_id
        )
        if intent is not None:
            event_id = intent.event_id
    return await asyncio.to_thread(snapshot), event_id


async def _run_investigation_body(
    event_id: str,
    *,
    include_response_execution: bool,
    generate_report: bool = True,
    owner_id: str,
    task_id: str,
    redelivered: bool,
    lease_acquired: bool = False,
    request_headers: dict[str, object] | None = None,
) -> dict[str, str]:
    from app.services.memory_after_close import drain_memory_after_close_tasks

    try:
        if redelivered:
            redelivery_result = await _handle_redelivered_investigation(
                event_id,
                include_response_execution=include_response_execution,
                generate_report=generate_report,
                task_id=task_id,
                owner_id=owner_id,
                request_headers=request_headers,
                lease_acquired=lease_acquired,
            )
            if redelivery_result is not None:
                return redelivery_result
        return await execute_investigation(
            event_id,
            include_response_execution=include_response_execution,
            generate_report=generate_report,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
        )
    finally:
        await drain_memory_after_close_tasks()


async def _handle_soft_time_limit_exceeded(
    event_id: str,
    *,
    resolved_owner: str,
    intent_id: str | None,
    broker_task_id: str,
) -> None:
    """Apply atomic soft-limit outcome while still holding lease, then release."""
    from app.api.v1.deps import _get_degraded_flags, _get_session_factory, get_event_lease
    from app.db.session import get_session_factory
    from app.services.investigation_intent_service import InvestigationIntentService
    from app.services.soft_time_limit_outcome import apply_soft_time_limit_outcome

    session_factory = _get_session_factory()
    degraded_flags = _get_degraded_flags()
    intent_service = InvestigationIntentService(
        get_session_factory(),
        degraded_flags=degraded_flags,
    )
    try:
        await apply_soft_time_limit_outcome(
            event_id,
            session_factory=session_factory,
            intent_id=intent_id,
            broker_task_id=broker_task_id,
            intent_service=intent_service,
            degraded_flags=degraded_flags,
        )
    finally:
        # Release only after durable outcome commit so a concurrent delivery cannot
        # rotate broker ownership and force this soft-limit into a stale no-op.
        # Full-loop SuperAgent and analysis_only both defer release until here.
        try:
            lease = get_event_lease()
            await lease.release(event_id, resolved_owner)
        except SoftTimeLimitExceeded:
            raise
        except Exception:
            logger.warning(
                "run_investigation: best-effort lease release failed after soft limit "
                "event=%s owner=%s",
                event_id,
                resolved_owner,
                exc_info=True,
            )


@celery_app.task(  # type: ignore[untyped-decorator]
    name=TASK_NAME,
    bind=True,
    acks_late=True,
    max_retries=CELERY_REDELIVERY_MAX_RETRIES,
    retry_backoff=True,
    soft_time_limit=600,
    queue=TASK_QUEUE,
)
def run_investigation(
    self: Any,
    event_id: str,
    include_response_execution: bool = False,
    generate_report: bool = True,
    intent_id: str | None = None,
    resume_from_checkpoint: bool = False,
    owner_id: str | None = None,
    lease_acquired: bool = False,
) -> dict[str, str]:
    """以冻结的 graph 意图执行调查，重投时沿用同一任务的租约身份。"""
    task_id = self.request.id
    request_headers = getattr(self.request, "headers", None)
    redelivered = (self.request.delivery_info or {}).get("redelivered") is True
    retries = self.request.retries
    admission = asyncio.run(
        _admit_intent_delivery(
            intent_id,
            task_id,
            event_id=event_id,
            include_response_execution=include_response_execution,
            generate_report=generate_report,
            orchestration_mode="graph",
            allow_redelivery=redelivered or (type(retries) is int and retries > 0),
            resume_from_checkpoint=resume_from_checkpoint,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
        )
    )
    if admission is not IntentDeliveryAdmission.ACCEPTED:
        return _rejected_delivery(event_id, admission)
    resolved_owner = celery_task_owner_id(task_id)
    try:
        try:
            result = asyncio.run(
                _run_investigation_body(
                    event_id,
                    include_response_execution=include_response_execution,
                    generate_report=generate_report,
                    owner_id=resolved_owner,
                    task_id=task_id,
                    redelivered=redelivered or resume_from_checkpoint,
                    lease_acquired=lease_acquired,
                    request_headers=request_headers,
                )
            )
            if intent_id:
                asyncio.run(
                    _finalize_intent_from_result(
                        intent_id,
                        result,
                        broker_task_id=task_id,
                    )
                )
            return result
        finally:
            _release_celery_task_loop_resources()
    except SoftTimeLimitExceeded:
        logger.warning("run_investigation soft time limit exceeded for event=%s", event_id)
        asyncio.run(
            _handle_soft_time_limit_exceeded(
                event_id,
                resolved_owner=resolved_owner,
                intent_id=intent_id,
                broker_task_id=task_id,
            )
        )
        raise
    except (RedeliveryLookupRetry, RedeliveryDeferRetry) as exc:
        _celery_redelivery_retry(self, exc, request_headers=request_headers)
    except (DependencyUnavailableError, OperationalError, OSError, ConnectionError) as exc:
        logger.warning(
            "run_investigation transient failure for event=%s; retry=%s",
            event_id,
            self.request.retries,
            exc_info=True,
        )
        if intent_id and self.request.retries >= self.max_retries:
            from app.db.session import get_session_factory
            from app.services.investigation_intent_service import InvestigationIntentService

            asyncio.run(
                InvestigationIntentService(get_session_factory()).mark_retry(
                    intent_id,
                    error=str(exc),
                    broker_task_id=task_id,
                )
            )
            raise
        # Keep intent in STARTED during Celery in-flight retries; dispatcher owns RETRY.
        raise self.retry(exc=exc) from exc
    except Exception as exc:
        logger.error(
            "run_investigation failed for event=%s intent=%s",
            event_id,
            intent_id,
            exc_info=True,
        )
        if intent_id:
            from app.db.session import get_session_factory
            from app.services.investigation_intent_service import InvestigationIntentService

            asyncio.run(
                InvestigationIntentService(get_session_factory()).mark_dead(
                    intent_id,
                    error=str(exc),
                    broker_task_id=task_id,
                )
            )
        raise


# --------------------------------------------------------------------------- #
# Analysis-only Celery task (ISSUE-225)
# --------------------------------------------------------------------------- #

ANALYSIS_ONLY_TASK_NAME = "shadowtrace.run_analysis_only_investigation"
ANALYSIS_ONLY_TASK_QUEUE = "investigation"


async def _run_analysis_only_body(
    event_id: str,
    *,
    generate_report: bool,
    owner_id: str,
    task_id: str,
    redelivered: bool,
    lease_acquired: bool = False,
    request_headers: dict[str, object] | None = None,
) -> dict[str, str]:
    from app.services.memory_after_close import drain_memory_after_close_tasks

    try:
        if redelivered:
            redelivery_result = await _handle_redelivered_investigation(
                event_id,
                task_id=task_id,
                owner_id=owner_id,
                request_headers=request_headers,
                lease_acquired=lease_acquired,
                analysis_only=True,
                generate_report=generate_report,
            )
            if redelivery_result is not None:
                return redelivery_result
        return await execute_analysis_only_investigation(
            event_id,
            generate_report=generate_report,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
        )
    finally:
        await drain_memory_after_close_tasks()


async def execute_analysis_only_investigation(
    event_id: str,
    *,
    generate_report: bool = True,
    owner_id: str,
    lease_acquired: bool = False,
    allow_resume: bool = False,
) -> dict[str, str]:
    """Run AnalysisOnlyPipeline (called from Celery worker via ``asyncio.run``).

    Lease semantics mirror ``execute_investigation``: when *lease_acquired* is
    True the HTTP layer already holds the lease; the pipeline skips its own
    acquire and starts renewal (ISSUE-186 / ISSUE-225).

    ISSUE-225: a background renewal loop keeps the lease alive while the
    pipeline runs.  When renewal fails (stolen or consecutive Redis errors)
    the orchestration is cancelled and ``InvestigationLeaseLostError`` is
    raised, matching the SuperAgent behaviour.
    """
    from app.agents.super_agent import _run_orchestration_with_renewal_watch
    from app.api.v1.deps import (
        _get_session_factory,
        get_event_lease,
        get_pipeline,
        get_state_machine,
    )
    from app.core.errors import (
        InvalidStateTransitionError,
        InvestigationInProgressError,
        InvestigationLeaseLostError,
    )
    from app.models.enums import EventStatus
    from app.services.evidence_projection import EvidenceProjection, bind_evidence_projection
    from app.services.investigation_guidance import record_investigation_workflow_path

    lease = get_event_lease()
    renewal_failed: asyncio.Event | None = None
    renewal_task: asyncio.Task[None] | None = None
    owns_lease = bool(lease_acquired)
    soft_limited = False
    try:
        if not lease_acquired:
            acquired = await lease.acquire(event_id, owner_id)
            if not acquired:
                raise InvestigationInProgressError(
                    message="investigation already in progress for this event",
                    error_code="investigation_in_progress",
                    details={"event_id": event_id},
                )
            owns_lease = True

        # Start background renewal so the lease does not expire during a long
        # pipeline run (ISSUE-225).  Mirrors SuperAgent.investigate().
        if lease is not None:
            renewal_failed = asyncio.Event()
            renewal_task = await lease.start_renewal(
                event_id,
                owner_id,
                on_renewal_failed=renewal_failed,
            )

        pipeline = await get_pipeline()
        projection = EvidenceProjection(_get_session_factory())
        with bind_evidence_projection(projection):
            await _run_orchestration_with_renewal_watch(
                pipeline.run(
                    event_id,
                    generate_report=generate_report,
                    allow_resume=allow_resume,
                ),
                renewal_failed,
                event_id=event_id,
            )
        # Record workflow path for investigation guidance (ISSUE-225).
        await record_investigation_workflow_path(
            _get_session_factory(),
            event_id,
            workflow_path="analysis_only",
            include_response_execution=False,
        )
        return {"status": "completed", "event_id": event_id}
    except InvalidStateTransitionError as exc:
        logger.warning(
            "AnalysisOnlyPipeline skipped for event=%s (stale transition): %s",
            event_id,
            exc,
        )
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "invalid_state_transition",
        }
    except InvestigationLeaseLostError:
        logger.info(
            "run_analysis_only stopped for event=%s — lease lost mid-run",
            event_id,
        )
        return {
            "status": "skipped",
            "event_id": event_id,
            "reason": "investigation_lease_lost",
        }
    except SoftTimeLimitExceeded:
        # ISSUE-314: task/intent layer owns soft-limit terminal vs recovery.
        # Defer lease release to `_handle_soft_time_limit_exceeded` so outcome
        # is applied before another delivery can reclaim the lease.
        soft_limited = True
        raise
    except Exception as exc:
        logger.error(
            "AnalysisOnlyPipeline failed for event=%s: %s",
            event_id,
            exc,
        )
        try:
            state_machine = await get_state_machine()
            await state_machine.transition(
                event_id,
                EventStatus.FAILED,
                operator="AnalysisOnlyPipeline",
                reason=f"pipeline_failed: {exc}",
            )
        except Exception:
            logger.exception("Failed to mark event as FAILED: %s", event_id)
        raise
    finally:
        if renewal_task is not None:
            renewal_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await renewal_task
        if owns_lease and not soft_limited:
            try:
                await lease.release(event_id, owner_id)
            except SoftTimeLimitExceeded:
                raise
            except Exception:
                logger.warning(
                    "analysis_only best-effort lease release failed event=%s owner=%s",
                    event_id,
                    owner_id,
                    exc_info=True,
                )


async def dispatch_analysis_only_investigation(
    event_id: str,
    *,
    intent_id: str | None = None,
    revision: int | None = None,
    generate_report: bool = True,
    owner_id: str | None = None,
    lease_acquired: bool = False,
) -> str:
    """补发账本中已获准的 analysis_only 调查。"""
    return await _dispatch_existing_intent(
        event_id,
        intent_id=intent_id,
        revision=revision,
        mode="analysis_only",
        include_response_execution=False,
        generate_report=generate_report,
        owner_id=owner_id,
        lease_acquired=lease_acquired,
    )


@celery_app.task(  # type: ignore[untyped-decorator]
    name=ANALYSIS_ONLY_TASK_NAME,
    bind=True,
    acks_late=True,
    max_retries=CELERY_REDELIVERY_MAX_RETRIES,
    retry_backoff=True,
    soft_time_limit=600,
    queue=ANALYSIS_ONLY_TASK_QUEUE,
)
def run_analysis_only_investigation(
    self: Any,
    event_id: str,
    generate_report: bool = True,
    intent_id: str | None = None,
    resume_from_checkpoint: bool = False,
    owner_id: str | None = None,
    lease_acquired: bool = False,
) -> dict[str, str]:
    """以冻结的 analysis_only 意图执行调查，重投时沿用同一任务的租约身份。"""
    task_id = self.request.id
    request_headers = getattr(self.request, "headers", None)
    redelivered = (self.request.delivery_info or {}).get("redelivered") is True
    retries = self.request.retries
    admission = asyncio.run(
        _admit_intent_delivery(
            intent_id,
            task_id,
            event_id=event_id,
            include_response_execution=False,
            generate_report=generate_report,
            orchestration_mode="analysis_only",
            allow_redelivery=redelivered or (type(retries) is int and retries > 0),
            resume_from_checkpoint=resume_from_checkpoint,
            owner_id=owner_id,
            lease_acquired=lease_acquired,
        )
    )
    if admission is not IntentDeliveryAdmission.ACCEPTED:
        return _rejected_delivery(event_id, admission)
    resolved_owner = celery_task_owner_id(task_id)
    try:
        try:
            result = asyncio.run(
                _run_analysis_only_body(
                    event_id,
                    generate_report=generate_report,
                    owner_id=resolved_owner,
                    task_id=task_id,
                    redelivered=redelivered or resume_from_checkpoint,
                    lease_acquired=lease_acquired,
                    request_headers=request_headers,
                )
            )
            if intent_id:
                asyncio.run(
                    _finalize_intent_from_result(
                        intent_id,
                        result,
                        broker_task_id=task_id,
                    )
                )
            return result
        finally:
            _release_celery_task_loop_resources()
    except SoftTimeLimitExceeded:
        logger.warning("run_analysis_only soft time limit exceeded for event=%s", event_id)
        asyncio.run(
            _handle_soft_time_limit_exceeded(
                event_id,
                resolved_owner=resolved_owner,
                intent_id=intent_id,
                broker_task_id=task_id,
            )
        )
        raise
    except (RedeliveryLookupRetry, RedeliveryDeferRetry) as exc:
        _celery_redelivery_retry(self, exc, request_headers=request_headers)
    except InvestigationInProgressError:
        logger.info(
            "run_analysis_only skipped for event=%s — lease already held",
            event_id,
        )
        return _skipped_delivery_result(event_id, reason="investigation_in_progress")
    except (DependencyUnavailableError, OperationalError, OSError, ConnectionError) as exc:
        logger.warning(
            "run_analysis_only transient failure for event=%s; retry=%s",
            event_id,
            self.request.retries,
            exc_info=True,
        )
        if intent_id and self.request.retries >= self.max_retries:
            from app.db.session import get_session_factory
            from app.services.investigation_intent_service import InvestigationIntentService

            asyncio.run(
                InvestigationIntentService(get_session_factory()).mark_retry(
                    intent_id,
                    error=str(exc),
                    broker_task_id=task_id,
                )
            )
            raise
        raise self.retry(exc=exc) from exc
    except Exception as exc:
        logger.error(
            "run_analysis_only failed for event=%s intent=%s",
            event_id,
            intent_id,
            exc_info=True,
        )
        if intent_id:
            from app.db.session import get_session_factory
            from app.services.investigation_intent_service import InvestigationIntentService

            asyncio.run(
                InvestigationIntentService(get_session_factory()).mark_dead(
                    intent_id,
                    error=str(exc),
                    broker_task_id=task_id,
                )
            )
        raise


__all__ = [
    "ANALYSIS_ONLY_TASK_NAME",
    "ANALYSIS_ONLY_TASK_QUEUE",
    "TASK_NAME",
    "TASK_QUEUE",
    "delete_task_metadata",
    "dispatch_analysis_only_investigation",
    "dispatch_investigation",
    "execute_analysis_only_investigation",
    "execute_investigation",
    "lookup_task_event_id",
    "publish_analysis_only_investigation_for_intent",
    "publish_investigation_for_intent",
    "register_task_metadata",
    "resolve_task_state",
    "run_analysis_only_investigation",
    "run_investigation",
]
