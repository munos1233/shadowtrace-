"""Celery application factory (ISSUE-056).

Broker and result backend default to ``CELERY_BROKER_URL`` (falling back to
``REDIS_URL``). Investigation tasks route to the ``investigation`` queue.
"""

from __future__ import annotations

import asyncio
import logging

from celery import Celery
from celery.signals import worker_process_init, worker_process_shutdown

from app.core.config import TaskMode, get_settings

logger = logging.getLogger(__name__)


def _resolve_broker_url() -> str:
    settings = get_settings()
    broker = (settings.celery_broker_url or "").strip()
    return broker or settings.redis_url


def init_worker_telemetry(**kwargs: object) -> None:
    """Bootstrap SessionProvider + OpenTelemetry in each Celery child (ISSUE-118/092)."""
    del kwargs
    from app.core.celery_health import check_investigation_intent_beat_schedule
    from app.core.logging_setup import configure_logging
    from app.core.telemetry import setup_telemetry
    from app.db.session_provider import init_worker_session_provider

    configure_logging()
    provider = init_worker_session_provider()
    setup_telemetry(engine=provider.engine())
    settings = get_settings()
    beat = check_investigation_intent_beat_schedule(task_mode=settings.task_mode)
    if settings.task_mode is TaskMode.CELERY and beat.get("reason") == "schedule_incomplete":
        logger.warning(
            "investigation intent beat schedule incomplete in worker process: %s",
            beat,
        )
    logger.debug("Celery worker session provider + telemetry initialized")


def shutdown_worker_resources(**kwargs: object) -> None:
    """Dispose loop-bound worker resources on process shutdown (ISSUE-118/138)."""
    del kwargs
    from app.core.embedding.factory import close_embedding_client
    from app.db.session_provider import dispose_session_provider
    from app.playbook.resources import reset_playbook_resources_cache
    from app.rag.resources import reset_loaded_retrieval_resources

    asyncio.run(dispose_session_provider())
    asyncio.run(close_embedding_client())
    reset_loaded_retrieval_resources()
    reset_playbook_resources_cache()
    logger.debug("Celery worker session provider + retrieval resources disposed")


def shutdown_worker_session_provider(**kwargs: object) -> None:
    """Backward-compatible alias for worker shutdown hook."""
    shutdown_worker_resources(**kwargs)


worker_process_init.connect(init_worker_telemetry, weak=False)
worker_process_shutdown.connect(shutdown_worker_resources, weak=False)

celery_app = Celery("shadowtrace")


def _build_beat_schedule(*, task_mode: TaskMode | None = None) -> dict[str, dict[str, object]]:
    settings = get_settings()
    effective_task_mode = task_mode if task_mode is not None else settings.task_mode
    schedule: dict[str, dict[str, object]] = {}
    if settings.ingestion_scheduler_enabled:
        schedule["shadowtrace-poll-sources"] = {
            "task": "shadowtrace.poll_sources",
            "schedule": float(settings.ingestion_poll_interval_s),
            "options": {"queue": "ingestion"},
        }
    if effective_task_mode is TaskMode.CELERY:
        schedule["shadowtrace-dispatch-investigation-intents"] = {
            "task": "shadowtrace.dispatch_investigation_intents",
            "schedule": float(settings.auto_investigate_dispatch_interval_s),
            "options": {"queue": "investigation"},
        }
        schedule["shadowtrace-reconcile-investigation-intents"] = {
            "task": "shadowtrace.reconcile_investigation_intents",
            "schedule": float(settings.auto_investigate_reconcile_interval_s),
            "options": {"queue": "investigation"},
        }
        schedule["shadowtrace-consume-readonly-reviews"] = {
            "task": "shadowtrace.consume_readonly_reviews",
            "schedule": float(settings.auto_investigate_dispatch_interval_s),
            "options": {"queue": "investigation"},
        }
        schedule["shadowtrace-dispatch-graph-resume-intents"] = {
            "task": "shadowtrace.dispatch_graph_resume_intents",
            "schedule": float(settings.graph_resume_intent_dispatch_interval_s),
            "options": {"queue": "investigation"},
        }
        schedule["shadowtrace-reconcile-graph-resume-intents"] = {
            "task": "shadowtrace.reconcile_graph_resume_intents",
            "schedule": float(settings.graph_resume_intent_reconcile_interval_s),
            "options": {"queue": "investigation"},
        }
        if settings.outbox_delivery_reconcile_enabled:
            schedule["shadowtrace-process-disposition-outboxes"] = {
                "task": "shadowtrace.process_disposition_outboxes",
                "schedule": float(settings.outbox_delivery_reconcile_interval_s),
                "options": {"queue": "investigation"},
            }
    if settings.behavior_observation_retry_enabled:
        schedule["shadowtrace-behavior-observation-retry-pending"] = {
            "task": "shadowtrace.behavior_observation.retry_pending",
            "schedule": float(settings.behavior_observation_retry_interval_s),
            "options": {"queue": "ingestion"},
        }
    schedule["shadowtrace-refresh-telemetry-board"] = {
        "task": "shadowtrace.refresh_telemetry_board",
        "schedule": 5.0,
        "options": {"queue": "ingestion"},
    }
    if settings.detection_governance_expire_enabled:
        schedule["shadowtrace-detection-governance-expire"] = {
            "task": "shadowtrace.detection_governance.expire_active_approvals",
            "schedule": float(settings.detection_governance_expire_interval_s),
            "options": {"queue": "investigation"},
        }
    if settings.action_execution_reconcile_enabled:
        schedule["shadowtrace-reconcile-stale-executions"] = {
            "task": "shadowtrace.reconcile_stale_executions",
            "schedule": float(settings.action_execution_reconcile_interval_s),
            "options": {"queue": "investigation"},
        }
        # ISSUE-285: bounded repair of committed-but-degraded context projections.
        schedule["shadowtrace-repair-state-transition-projections"] = {
            "task": "shadowtrace.repair_state_transition_projections",
            "schedule": float(settings.action_execution_reconcile_interval_s),
            "options": {"queue": "investigation"},
        }
    return schedule


celery_app.conf.update(
    broker_url=_resolve_broker_url(),
    result_backend=_resolve_broker_url(),
    task_default_queue="investigation",
    task_routes={
        "shadowtrace.run_investigation": {"queue": "investigation"},
        "shadowtrace.worker_ping": {"queue": "investigation"},
        "shadowtrace.poll_sources": {"queue": "ingestion"},
        "shadowtrace.dispatch_investigation_intents": {"queue": "investigation"},
        "shadowtrace.reconcile_investigation_intents": {"queue": "investigation"},
        "shadowtrace.consume_readonly_reviews": {"queue": "investigation"},
        "shadowtrace.recheck_late_evidence": {"queue": "investigation"},
        "shadowtrace.dispatch_graph_resume_intents": {"queue": "investigation"},
        "shadowtrace.reconcile_graph_resume_intents": {"queue": "investigation"},
        "shadowtrace.process_disposition_outboxes": {"queue": "investigation"},
        "shadowtrace.behavior_observation.retry_pending": {"queue": "ingestion"},
        "shadowtrace.detection_governance.expire_active_approvals": {"queue": "investigation"},
        "shadowtrace.reconcile_stale_executions": {"queue": "investigation"},
        "shadowtrace.repair_state_transition_projections": {"queue": "investigation"},
        "shadowtrace.refresh_telemetry_board": {"queue": "ingestion"},
        "shadowtrace.refine_storyline": {"queue": "investigation"},
    },
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_soft_time_limit=600,
    worker_prefetch_multiplier=1,
    broker_transport_options={
        "visibility_timeout": 900,
    },
    beat_schedule=_build_beat_schedule(),
    imports=(
        "app.tasks.investigation_tasks",
        "app.tasks.investigation_intent_tasks",
        "app.tasks.graph_resume_intent_tasks",
        "app.tasks.worker_tasks",
        "app.tasks.ingestion_tasks",
        "app.tasks.behavior_observation_tasks",
        "app.tasks.detection_governance_tasks",
        "app.tasks.action_execution_tasks",
        "app.tasks.outbox_tasks",
        "app.tasks.state_projection_tasks",
        "app.tasks.storyline_tasks",
    ),
)

__all__ = [
    "celery_app",
    "init_worker_telemetry",
    "shutdown_worker_resources",
    "shutdown_worker_session_provider",
]
