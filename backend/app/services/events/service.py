"""Unified ``EventService`` composed from focused domain mixins."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.event_bus import EventBus
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.events.classification_ops import EventClassificationOpsMixin
from app.services.events.ingest import EventIngestMixin
from app.services.events.queries import EventQueryMixin
from app.services.events.reports import EventReportMixin
from app.services.events.serializers import StateMachinePort
from app.services.events.source_links import EventSourceLinkMixin
from app.services.source_policy_resolver import SourcePolicyResolver


class EventService(
    EventIngestMixin,
    EventSourceLinkMixin,
    EventQueryMixin,
    EventClassificationOpsMixin,
    EventReportMixin,
):
    """Unified internal event creation, correlation, and query service."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        store: EventContextStore,
        *,
        degraded_flags: DegradedFlagService,
        event_bus: EventBus | None = None,
        policy_resolver: SourcePolicyResolver | None = None,
        state_machine: StateMachinePort | None = None,
        investigation_intent: Any | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = store
        self._bus = event_bus
        self._degraded = degraded_flags
        self._policy = policy_resolver or SourcePolicyResolver()
        self._state_machine = state_machine
        self._investigation_intent = investigation_intent


    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        """Expose the service's DB boundary to co-located read projections.

        API dependency overrides may provide an EventService backed by an
        isolated database. Read-model helpers must use that same boundary
        instead of reaching into the process-global session provider.
        """
        return self._session_factory

