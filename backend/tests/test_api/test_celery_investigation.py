"""Celery-mode API tests (ISSUE-056)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api.v1 import deps
from app.api.v1.deps import _get_session_factory
from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.db import models as orm
from app.main import app
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    EventType,
    InvestigationIntentStatus,
    Severity,
    SourceObjectKind,
)
from app.models.security_event import SecurityEvent
from app.models.source import SourceReference
from app.services.event_service import EventService
from app.services.investigation_intent_service import (
    InvestigationIntentService,
    deterministic_investigation_task_id,
)
from app.tasks.investigation_tasks import register_task_metadata, resolve_task_state
from tests.support.fake_redis import InMemoryFakeRedis, patch_redis_client

_DEV_TOKENS = json.dumps(
    {
        "analyst-token": {"subject": "analyst-1", "roles": ["analyst"]},
        "lab-token": {"subject": "lab-analyst", "roles": ["analyst"], "tenant_id": "lab"},
        "external-token": {"subject": "external", "roles": ["analyst"], "tenant_id": "other"},
    }
)


@pytest.fixture(autouse=True)
def _celery_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DEV_AUTH_TOKENS", _DEV_TOKENS)
    monkeypatch.setenv("TASK_MODE", "celery")
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()
    # 保留真实的逐事件授权和能力判断，仅替换本测试的事件存储。
    session = MagicMock()
    session.__aenter__.return_value = session

    async def _get(_model: object, event_id: str) -> object:
        from app.api.v1.deps import get_event_service

        event = await app.dependency_overrides[get_event_service]().get_event(event_id)
        # 只替代数据库 I/O。手工事件缺少有效主来源，可以只读调查，不能获得处置目录。
        return orm.SecurityEvent(
            event_id=event.event_id,
            creation_source_ref=event.creation_source_ref.model_dump(mode="json"),
            source_reference_snapshots=[
                ref.model_dump(mode="json") for ref in event.source_reference_snapshots
            ],
            current_primary_source_record_id=event.current_primary_source_record_id,
            primary_conflict=False,
            status=event.status.value,
            closed_at=event.closed_at,
            investigation_version=1,
        )

    session.get = AsyncMock(side_effect=_get)
    monkeypatch.setattr("app.api.v1.events._get_session_factory", lambda: lambda: session)
    yield
    app.dependency_overrides.clear()
    get_settings.cache_clear()


@pytest.fixture
def fake_redis_store(monkeypatch: pytest.MonkeyPatch) -> InMemoryFakeRedis:
    fake = patch_redis_client(monkeypatch)
    celery_app.conf.result_backend = "cache+memory://"
    celery_app.conf.broker_url = "memory://"
    return fake


def _hdr() -> dict[str, str]:
    return {"Authorization": "Bearer analyst-token"}


def _durable_intent_double(
    event_id: str,
    *,
    on_schedule_dispatch: Any | None = None,
) -> object:
    class _IntentService:
        def __init__(self) -> None:
            self.schedule_calls = 0

        async def create_or_replay_http_intent(
            self,
            _event_id: str,
            **_kwargs: object,
        ) -> SimpleNamespace:
            return SimpleNamespace(
                intent_id=f"iin-{event_id}",
                event_id=event_id,
                task_id=f"task-{event_id}",
                revision=1,
                task_mode="celery",
                status=InvestigationIntentStatus.PENDING,
                created=True,
            )

        def schedule_dispatch(
            self,
            *,
            event_id: str | None = None,
            intent_id: str | None = None,
            trigger: str = "unspecified",
        ) -> None:
            """Mirror production: trigger dispatch best-effort and never raise."""
            del event_id, intent_id, trigger
            self.schedule_calls += 1
            if on_schedule_dispatch is None:
                return
            try:
                on_schedule_dispatch()
            except Exception:
                return

    return _IntentService()


@pytest.fixture
def task_store(audit_db, monkeypatch):
    monkeypatch.setitem(app.dependency_overrides, _get_session_factory, lambda: audit_db)
    return audit_db


async def _committed_task(factory, eid, status):
    intent_id = "iin-" + eid
    tid = deterministic_investigation_task_id(intent_id, 1)
    async with factory() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=eid,
                title="task",
                status="new",
                event_type="account_anomaly",
                creation_source_ref={"source_tenant_id": "lab", "source_product": "mock_xdr"},
            )
        )
        await db.flush()
        db.add(
            orm.InvestigationIntent(
                intent_id=intent_id,
                broker_task_id=tid,
                revision=1,
                event_id=eid,
                task_mode="celery",
                status=status,
                intent_kind="http_investigate",
                intent_version="issue276_v1",
            )
        )
    return tid


@pytest.mark.asyncio
async def test_get_task_returns_celery_state_without_resolve_mock(
    fake_redis_store: InMemoryFakeRedis,
    task_store: Any,
) -> None:
    """Regression: GET /tasks must not call asyncio.run inside async handler."""
    task_id = await _committed_task(task_store, "evt-celery-api", "started")
    await register_task_metadata(task_id, "evt-celery-api")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.get(f"/api/v1/tasks/{task_id}", headers=_hdr())

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["task_id"] == task_id
    assert body["event_id"] == "evt-celery-api"
    assert body["state"] == "STARTED"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("broker_state", "expected"),
    [("RETRY", "UNKNOWN"), ("REVOKED", "UNKNOWN"), ("STARTED", "STARTED"), ("SUCCESS", "SUCCESS")],
)
async def test_internal_resolver_preserves_redis_binding_and_legacy_states(
    fake_redis_store: InMemoryFakeRedis, broker_state: str, expected: str
) -> None:
    # 内部诊断仍须兼容旧状态；消息参数不能替代 Redis 的任务归属。
    task_id = "diagnostic-" + broker_state
    await register_task_metadata(task_id, "evt-internal")
    result = SimpleNamespace(state=broker_state, info={"event_id": "unrelated"}, args=("foreign",))
    with patch("celery.result.AsyncResult", return_value=result) as broker:
        assert await resolve_task_state(task_id) == (expected, "evt-internal")
    broker.assert_called_once_with(task_id, app=celery_app)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "broker_state", "expected"),
    [
        ("retry", "RETRY", "RETRY"),
        ("skipped", "REVOKED", "SKIPPED"),
        ("dead", "SUCCESS", "FAILURE"),
        ("terminal", "FAILURE", "SUCCESS"),
    ],
)
async def test_http_progress_reads_ledger_without_redis_or_broker(
    fake_redis_store: InMemoryFakeRedis,
    task_store: Any,
    status: str,
    broker_state: str,
    expected: str,
) -> None:
    event_id = "evt-ledger-" + status
    intent_id = "iin-" + event_id
    task_id = await _committed_task(task_store, event_id, status)
    await register_task_metadata(task_id, "other-event")
    result = SimpleNamespace(state=broker_state, info={"event_id": "unrelated"}, args=("foreign",))
    with (
        patch("celery.result.AsyncResult", return_value=result) as broker,
        patch(
            "app.tasks.investigation_tasks.lookup_task_event_id", new_callable=AsyncMock
        ) as metadata,
    ):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            for path in (f"/api/v1/tasks/{task_id}", f"/api/v1/investigation-intents/{intent_id}"):
                response = await client.get(path, headers={"Authorization": "Bearer lab-token"})
                assert response.status_code == 200, response.text
                assert "no-store" in response.headers["cache-control"]
                assert response.json() == {
                    "task_id": task_id,
                    "event_id": event_id,
                    "intent_id": intent_id,
                    "task_mode": "celery",
                    "revision": 1,
                    "state": expected,
                    "intent_status": status,
                    "event_status": "new",
                }
                other = await client.get(path, headers={"Authorization": "Bearer external-token"})
                assert other.status_code == 404 and event_id not in other.text
        broker.assert_not_called()
        metadata.assert_not_called()


@pytest.mark.asyncio
async def test_get_task_unknown_id_returns_404(
    fake_redis_store: InMemoryFakeRedis,
    task_store: Any,
) -> None:
    # 仅有旧 Redis 条目不足以恢复绑定。
    await register_task_metadata("task-does-not-exist", "foreign-event")
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.get("/api/v1/tasks/task-does-not-exist", headers=_hdr())

    assert resp.status_code == 404, resp.text
    assert resp.json()["error_code"] == "not_found"


@pytest.mark.asyncio
async def test_investigate_celery_mode_returns_task_id(
    fake_redis_store: InMemoryFakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event_id = "evt-celery-dispatch"

    async def _fake_get_event(_event_id: str) -> SecurityEvent:
        return SecurityEvent(
            event_id=event_id,
            event_type=EventType.OTHER,
            title="celery",
            status=EventStatus.NEW,
            severity=Severity.LOW,
            creation_source_ref=SourceReference(
                source_kind=SourceObjectKind.INCIDENT,
                source_product="manual",
                source_tenant_id="tenant-test",
                connector_id="conn-test",
                source_object_id="manual-1",
                ingested_at=datetime.now(UTC),
            ),
            disposition_policy=DispositionPolicy.NOT_REQUIRED,
        )

    class _EventService:
        async def get_event(self, eid: str) -> SecurityEvent | None:
            return await _fake_get_event(eid)

    from app.api.v1.deps import get_event_service, get_investigation_intent_service

    app.dependency_overrides[get_event_service] = lambda: _EventService()
    app.dependency_overrides[get_investigation_intent_service] = lambda: _durable_intent_double(
        event_id
    )

    def _fake_apply_async(*_args: Any, **kwargs: Any) -> MagicMock:
        return MagicMock(id=kwargs["task_id"])

    monkeypatch.setattr(
        "app.tasks.investigation_tasks.run_investigation.apply_async",
        _fake_apply_async,
    )

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.post(f"/api/v1/events/{event_id}/investigate", headers=_hdr())

    app.dependency_overrides.clear()
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["task_id"] != event_id
    assert body["event_id"] == event_id


@pytest.mark.asyncio
async def test_investigate_celery_broker_unavailable_keeps_accepted_intent(
    fake_redis_store: InMemoryFakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from kombu.exceptions import OperationalError

    event_id = "evt-broker-down"
    del fake_redis_store  # fixture patches redis; unused body

    async def _fake_get_event(_event_id: str) -> SecurityEvent:
        return SecurityEvent(
            event_id=event_id,
            event_type=EventType.OTHER,
            title="celery",
            status=EventStatus.NEW,
            severity=Severity.LOW,
            creation_source_ref=SourceReference(
                source_kind=SourceObjectKind.INCIDENT,
                source_product="manual",
                source_tenant_id="tenant-test",
                connector_id="conn-test",
                source_object_id="manual-1",
                ingested_at=datetime.now(UTC),
            ),
            disposition_policy=DispositionPolicy.NOT_REQUIRED,
        )

    class _EventService:
        async def get_event(self, eid: str) -> SecurityEvent | None:
            return await _fake_get_event(eid)

    from app.api.v1.deps import get_event_service, get_investigation_intent_service

    def _boom() -> None:
        raise OperationalError("broker down")

    intent_double = _durable_intent_double(event_id, on_schedule_dispatch=_boom)
    app.dependency_overrides[get_event_service] = lambda: _EventService()
    app.dependency_overrides[get_investigation_intent_service] = lambda: intent_double

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.post(f"/api/v1/events/{event_id}/investigate", headers=_hdr())

    app.dependency_overrides.clear()
    assert resp.status_code == 202, resp.text
    assert resp.json()["intent_id"] == f"iin-{event_id}"
    assert intent_double.schedule_calls == 1


@pytest.mark.asyncio
async def test_investigate_celery_zero_workers_still_returns_202(
    fake_redis_store: InMemoryFakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dispatch must not inspect worker liveness before publish (#622)."""
    event_id = "evt-zero-workers"

    async def _fake_get_event(_event_id: str) -> SecurityEvent:
        return SecurityEvent(
            event_id=event_id,
            event_type=EventType.OTHER,
            title="celery",
            status=EventStatus.NEW,
            severity=Severity.LOW,
            creation_source_ref=SourceReference(
                source_kind=SourceObjectKind.INCIDENT,
                source_product="manual",
                source_tenant_id="tenant-test",
                connector_id="conn-test",
                source_object_id="manual-1",
                ingested_at=datetime.now(UTC),
            ),
            disposition_policy=DispositionPolicy.NOT_REQUIRED,
        )

    class _EventService:
        async def get_event(self, eid: str) -> SecurityEvent | None:
            return await _fake_get_event(eid)

    from app.api.v1.deps import get_event_service, get_investigation_intent_service

    app.dependency_overrides[get_event_service] = lambda: _EventService()
    app.dependency_overrides[get_investigation_intent_service] = lambda: _durable_intent_double(
        event_id
    )

    def _fake_apply_async(*_args: Any, **kwargs: Any) -> MagicMock:
        return MagicMock(id=kwargs["task_id"])

    monkeypatch.setattr(
        "app.tasks.investigation_tasks.run_investigation.apply_async",
        _fake_apply_async,
    )

    with patch("app.core.celery_health.probe_celery_workers") as probe_mock:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(f"/api/v1/events/{event_id}/investigate", headers=_hdr())

    app.dependency_overrides.clear()
    probe_mock.assert_not_called()
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["event_id"] == event_id
    assert body["task_id"] != event_id


@pytest.mark.asyncio
async def test_classification_scoped_write_and_real_intent_readback(
    task_store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 仅替换工作记忆与队列唤醒，分类、审计和调查意图保存在同一独立测试库。
    event_id = "evt-classification"
    async with task_store() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event_id,
                title="classification",
                event_type="account_anomaly",
                status="new",
                creation_source_ref={
                    "source_tenant_id": "lab",
                    "source_product": "account_audit",
                    "source_kind": "log",
                    "connector_id": "audit",
                    "source_object_id": event_id,
                },
            )
        )
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    events = EventService(task_store, store, degraded_flags=MagicMock())
    service = InvestigationIntentService(task_store, settings=get_settings())
    dispatch = MagicMock()
    monkeypatch.setattr(service, "schedule_dispatch", dispatch)
    monkeypatch.setattr("app.api.v1.events._get_session_factory", lambda: task_store)
    monkeypatch.setitem(app.dependency_overrides, deps.get_event_service, lambda: events)
    monkeypatch.setitem(
        app.dependency_overrides, deps.get_investigation_intent_service, lambda: service
    )
    monkeypatch.setitem(app.dependency_overrides, deps.get_state_machine, lambda: None)
    own = {"Authorization": "Bearer lab-token"}
    other = {"Authorization": "Bearer external-token"}
    data = {
        "event_type": "data_exfiltration",
        "reinvestigate": True,
        "reason": "核对来源记录后调整分类",
    }
    path = f"/api/v1/events/{event_id}/classification"
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        denied = await client.patch(path, json=data, headers=other)
        assert denied.status_code == 404, denied.text
        dispatch.assert_not_called()
        store.set.assert_not_awaited()
        async with task_store() as db:
            row = await db.get(orm.SecurityEvent, event_id)
            assert row.event_type == "account_anomaly" and row.row_version == 1
            assert not (row.event_context_snapshot or {}).get("classification_override")
            assert not await db.scalar(select(orm.EventAuditLog))
            assert not await db.scalar(select(orm.InvestigationIntent))

        response = await client.patch(path, json=data, headers=own)
        assert response.status_code == 200, response.text
        body = response.json()
        assert (
            body["classification_source"] == "human"
            and body["previous_event_type"] == "account_anomaly"
        )
        assert body["event_type"] == data["event_type"] and body["reinvestigate_started"] is True
        accepted = body["investigation"]
        assert accepted["event_id"] == event_id and accepted["task_mode"] == "celery"
        assert accepted["revision"] == 1 and accepted["include_response_execution"] is False
        assert accepted["generate_report"] is False
        intent_id = accepted["intent_id"]
        assert accepted["task_id"] == deterministic_investigation_task_id(intent_id, 1)
        dispatch.assert_called_once_with(
            event_id=event_id, intent_id=intent_id, trigger="http_investigate"
        )
        progress = await client.get(f"/api/v1/investigation-intents/{intent_id}", headers=own)
        assert progress.status_code == 200, progress.text
        assert (
            progress.json()["task_id"] == accepted["task_id"]
            and progress.json()["state"] == "PENDING"
        )
        preview = await client.get(
            f"/api/v1/events/{event_id}/investigation-capability", headers=own
        )
        assert (
            preview.json()["active_task"] == progress.json()
            and preview.json()["can_analyze"] is False
        )

    async with task_store() as db:
        row = await db.get(orm.SecurityEvent, event_id)
        assert row.event_type == data["event_type"] and row.row_version == 2
        assert row.event_context_snapshot["classification_override"]["operator"] == "lab-analyst"
        log = (
            await db.scalars(
                select(orm.EventAuditLog).where(
                    orm.EventAuditLog.reason.like("classification_override:%")
                )
            )
        ).one()
        assert log.operator == "lab-analyst" and data["reason"] in log.reason
        intent = (await db.scalars(select(orm.InvestigationIntent))).one()
        assert intent.intent_id == intent_id and intent.requested_by == "lab-analyst"
        assert intent.requested_tenant_id == "lab" and intent.event_id == event_id
        assert not intent.include_response_execution and not intent.generate_report
        assert not await db.scalar(select(orm.Action))
