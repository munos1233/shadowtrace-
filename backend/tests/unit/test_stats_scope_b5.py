"""B5。使用单独 PostgreSQL 模式、实际 Adapter 接入和 ASGI 验证统计与业务范围。"""

import json
import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1 import actions, deps, events, health
from app.core.auth import Principal, get_principal
from app.core.config import get_settings
from app.db import models as m
from app.ingestion.source_ingester import source_to_ingestable
from app.main import app
from tests.unit import test_auto_admission

pytestmark = pytest.mark.asyncio
desk = test_auto_admission.desk
sdk_package = test_auto_admission.sdk_package


async def _ingest(ctx, tenant, connector):
    async with ctx.db.begin() as db:
        db.add(
            m.SourceConnector(
                connector_id=connector,
                source_product="portlab",
                display_name=connector,
                disposition_policy_default="required",
                connector_metadata={"ingestion_adapter": "portlab", "source_tenant_id": tenant},
            )
        )
    ref = ctx.item.reference.model_copy(
        update={
            "source_tenant_id": tenant,
            "connector_id": connector,
            "source_object_id": f"id-{connector}",
        }
    )
    obj = ctx.item.model_copy(update={"reference": ref}, deep=True)
    result = await ctx.events.ingest_source_object(source_to_ingestable(obj, source_type="portlab"))
    async with ctx.db() as db:
        return await db.get(m.SecurityEvent, result.event_id)


@pytest.fixture
async def panel(desk, monkeypatch):
    actor = Principal(subject="analyst", roles=["analyst"], tenant_id="lab")
    monkeypatch.setitem(app.dependency_overrides, get_principal, lambda: actor)
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: desk.settings)
    monkeypatch.setitem(app.dependency_overrides, deps.get_event_service, lambda: desk.events)
    monkeypatch.setitem(app.dependency_overrides, deps._get_session_factory, lambda: desk.db)
    monkeypatch.setattr(events, "get_settings", lambda: desk.settings)
    for module in (events, deps, actions):
        monkeypatch.setattr(module, "_get_session_factory", lambda: desk.db)
    desk.actor = actor
    desk.a = await _ingest(desk, "lab", "lab-main")
    desk.b = await _ingest(desk, "org2", "org2-main")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test/api/v1/"
    ) as client:
        desk.client = client
        yield desk


async def _get(ctx, endpoint):
    response = await ctx.client.get(endpoint)
    assert response.status_code == 200, response.text
    if endpoint.startswith(("stats", "approvals/", "actions/", "ops/")):
        assert response.headers["cache-control"] == "private, no-store"
    return response.json()


def _rate(stats, key, num, den):
    assert stats[f"{key}_rate"] == {
        "numerator": num,
        "denominator": den,
        "rate": round(num / den, 6) if den else None,
    }


def _rates(stats, execution, effect, writeback):
    _rate(stats, "action_execution_success", *execution)
    _rate(stats, "effect_verification", *effect)
    _rate(stats, "writeback_confirmation", *writeback)


async def test_original_board_tenant_replay_and_unbound_actor(panel):
    for tenant, expected in (("lab", 1), ("org2", 1), ("empty", 0)):
        panel.actor.tenant_id = tenant
        listing = await _get(panel, "events")
        stats = await _get(panel, "stats")
        assert listing["total"] == stats["total_events"] == expected
        assert stats["by_severity"] == ({"high": 1} if expected else {})
        assert stats["by_event_type"] == ({"account_anomaly": 1} if expected else {})
        assert sum(row["count"] for row in stats["events_last_24h"]) == expected
        assert stats["avg_investigation_seconds"] is None
        _rates(stats, (0, 0), (0, 0), (0, 0))

    panel.actor.tenant_id = None
    for endpoint in ("events", "stats", "approvals/pending", "actions/effect-review"):
        assert (await panel.client.get(endpoint)).status_code == 403


def _action(event, name, status, wb=None, *, verified=False, source=None):
    ref = (source or event).creation_source_ref
    return m.Action(
        action_id=name,
        event_id=event.event_id,
        action_fingerprint=name,
        action_name="disable_account",
        tool_name="disable_account",
        action_category="response",
        execution_owner="xdr_managed",
        action_level="l2",
        status=status,
        effect_verification_status="verified" if verified else None,
        writeback_required=bool(wb),
        writeback_applicable=bool(wb),
        writeback_readiness="ready" if wb else "not_required",
        writeback_status=wb,
        disposition_source_ref={
            key: ref[key]
            for key in (
                "source_product",
                "source_tenant_id",
                "connector_id",
                "source_kind",
                "source_object_type",
                "source_object_id",
            )
        },
    )


async def test_scope_before_aggregating_paging_and_counting_decisions(panel):
    a, b = panel.a, panel.b
    a2 = await _ingest(panel, "lab", "lab-second")
    async with panel.db.begin() as db:
        for event, seconds, days in ((a, 12, 0), (b, 400, 2)):
            row = await db.get(m.SecurityEvent, event.event_id)
            row.created_at = datetime.now(UTC) - timedelta(days=days, hours=2)
            row.closed_at = row.created_at + timedelta(seconds=seconds)
            row.status = "closed"
            row.external_unsynced = True
        db.add_all(
            [
                _action(a, "ok", "success", "confirmed", verified=True),
                _action(a, "partial", "partial_success", "pending"),
                _action(a, "wait", "waiting_approval"),
                _action(a, "decided", "rejected"),
                _action(b, "error", "failed", "failed"),
                _action(b, "other-wait", "waiting_approval"),
                _action(a2, "unconfirmed", "success", "accepted"),
                _action(a2, "another-wait", "waiting_approval"),
                # 错绑组织的动作不属于任一方。反方向也不能让本组织动作暴露其他事件。
                _action(a, "mixed", "success", "confirmed", source=b, verified=True),
                _action(a, "mixed-wait", "waiting_approval", source=b),
                _action(a, "mixed-decided", "approved", source=b),
                _action(b, "mixed-reverse", "success", "accepted", source=a),
                # 同组织、另一台设备。组织管理员能看，受限账号不能看。
                _action(a, "another-device", "failed", "pending", source=a2),
                _action(a, "another-decision", "approved", source=a2),
            ]
        )

    actor = panel.actor
    actor.roles = ["admin"]
    full = await _get(panel, "stats")
    assert full["total_events"] == 2 and full["open_events"] == full["closed_events"] == 1
    assert full["pending_approvals"] == 2 and full["pending_writebacks"] == 3
    _rates(full, (2, 4), (1, 3), (1, 4))
    actor.device_ids = frozenset({"lab-main"})
    limited = await _get(panel, "stats")
    listing = await _get(panel, "events")
    assert listing["total"] == limited["total_events"] == limited["closed_events"] == 1
    assert listing["items"][0]["event_id"] == a.event_id
    assert limited["by_status"] == {"closed": 1} and limited["open_events"] == 0
    assert limited["external_unsynced_events"] == 1
    assert limited["avg_investigation_seconds"] == 12
    assert sum(row["count"] for row in limited["events_last_24h"]) == 1
    assert limited["pending_approvals"] == limited["pending_writebacks"] == 1
    _rates(limited, (1, 2), (1, 2), (1, 2))
    queue = await _get(panel, "approvals/pending?page_size=1")
    assert queue["total"] == 1
    (item,) = queue["items"]
    assert item["action_id"] == "wait"
    assert (item["revision_total"], item["revision_decided"]) == (2, 1)
    assert (await _get(panel, "approvals/pending?page_size=1&page=2"))["items"] == []
    assert (await _get(panel, f"approvals/pending?event_id={b.event_id}"))["total"] == 0
    actor.tenant_id, actor.device_ids = "org2", None
    other = await _get(panel, "stats")
    assert other["total_events"] == other["pending_approvals"] == 1
    assert other["pending_writebacks"] == 0
    assert other["avg_investigation_seconds"] == 400
    assert not any(row["count"] for row in other["events_last_24h"])
    _rates(other, (0, 1), (0, 0), (0, 1))

    for tenant, devices in (
        ("empty", None),
        ("lab", frozenset()),
        ("lab", frozenset({"org2-main"})),
    ):
        actor.tenant_id, actor.device_ids = tenant, devices
        stats = await _get(panel, "stats")
        assert (
            stats["total_events"] == stats["pending_approvals"] == stats["pending_writebacks"] == 0
        )
        assert (await _get(panel, "approvals/pending"))["total"] == 0
        _rates(stats, (0, 0), (0, 0), (0, 0))


async def test_effect_review_requires_visible_event_action_and_outbox_source(panel):
    a, b = panel.a, panel.b
    a2 = await _ingest(panel, "lab", "lab-second")
    async with panel.db.begin() as db:
        for index, (event, frozen, delivery) in enumerate(
            ((a, a, a), (a, a2, a), (a, b, a), (a, a, b), (a, a, a2), (b, a, a)), 1
        ):
            key = f"review-{index}"
            action = _action(event, key, "unknown", "accepted", source=frozen)
            action.execution_job_id = key
            db.add(action)
            await db.flush()
            db.add(
                m.ActionExecutionJob(
                    job_id=key,
                    action_id=key,
                    event_id=event.event_id,
                    provider_name="portlab",
                    status="unknown",
                    provider_code="effect_readback_timeout",
                    idempotency_key=key,
                    raw_result={"writeback_id": key},
                )
            )
            db.add(
                m.DispositionOutbox(
                    outbox_id=key,
                    writeback_id=key,
                    disposition_id=key,
                    action_id=key,
                    event_id=event.event_id,
                    closure_cycle=1,
                    source_record_id=delivery.current_primary_source_record_id,
                    source_sequence=index,
                    source_locator_hash=key,
                    logical_slot=key,
                    intent_kind="entity_action_submit",
                    idempotency_key=key,
                    command_payload={},
                    command_payload_sha256="a" * 64,
                    delivery_status="delivered",
                    latest_writeback_status="accepted",
                )
            )

    panel.actor.device_ids = frozenset({"lab-main"})
    queue = await _get(panel, "actions/effect-review")
    assert queue["total"] == 1 and queue["items"][0]["action_id"] == "review-1"
    assert (await _get(panel, "events"))["items"][0]["pending_writeback_count"] == 1
    assert (await _get(panel, "stats"))["pending_writebacks"] == 1
    assert (await _get(panel, "actions/effect-review?page=2"))["total"] == 1
    panel.actor.device_ids = None
    queue = await _get(panel, "actions/effect-review")
    assert {row["action_id"] for row in queue["items"]} == {"review-1", "review-2", "review-5"}
    assert (await _get(panel, "stats"))["pending_writebacks"] == 3
    panel.actor.tenant_id = "org2"
    assert (await _get(panel, "actions/effect-review"))["total"] == 0
    assert (await _get(panel, "stats"))["pending_writebacks"] == 0


async def test_scoped_health_keeps_instance_checks_and_limits_pending_queue(panel, monkeypatch):
    a, b = panel.a, panel.b
    a2 = await _ingest(panel, "lab", "lab-second")
    async with panel.db.begin() as db:
        await db.execute(update(m.InvestigationIntent).values(status="skipped"))
        for index, (event, actor_org, minutes) in enumerate(
            ((a, None, 1), (a, "org2", 20), (b, "org2", 30), (a2, "lab", 40))
        ):
            db.add(
                m.InvestigationIntent(
                    intent_id=f"dispatch-{index}",
                    event_id=event.event_id,
                    requested_tenant_id=actor_org,
                    intent_kind="http_investigate",
                    intent_version=f"v{index}",
                    created_at=datetime.now(UTC) - timedelta(minutes=minutes),
                    status="pending" if index == 0 else "retry",
                )
            )
    for name, value in (
        ("check_redis", "ok"),
        ("check_postgres", "ok"),
        ("check_embedding_provider", {"status": "ok"}),
        ("check_llm_provider", {"status": "ok"}),
        ("build_celery_health", {"task_mode": "celery", "broker": "ok"}),
        ("_check_loaded_resources", {"status": "ready"}),
        ("_check_playbook_resources", {"status": "ready"}),
        (
            "_check_change_window_baseline",
            {
                "status": "ready",
                "tenant_ids": ["lab", "org2"],
                "required_tenant_ids": ["lab", "org2"],
                "resolved_path": "/tmp/org2",
                "reasons": ["empty_change_windows:lab,org2", "missing_required_tenants:org2"],
            },
        ),
    ):
        monkeypatch.setattr(health, name, AsyncMock(return_value=value))
    monkeypatch.setattr(
        deps, "get_investigation_intent_service", AsyncMock(return_value=panel.intents)
    )
    assert (await panel.client.get("ops/health")).status_code == 403
    panel.actor.roles = ["admin"]
    panel.actor.device_ids = frozenset({"lab-main"})
    probe = await _get(panel, "ops/health")
    assert "org2" not in str(probe["change_window_baseline"])
    assert probe["change_window_baseline"]["tenant_ids"] == ["lab"]
    assert probe["change_window_baseline"]["reasons"] == ["empty_change_windows:lab"]
    info = probe["investigation"]["intent_dispatch"]
    assert info["pending_count"] == 1 and 60 <= info["oldest_pending_age_s"] < 1200
    panel.actor.device_ids = None
    info = (await _get(panel, "ops/health"))["investigation"]["intent_dispatch"]
    assert info["pending_count"] == 2 and info["oldest_pending_age_s"] >= 2400
    panel.actor.tenant_id = "empty"
    info = (await _get(panel, "ops/health"))["investigation"]["intent_dispatch"]
    assert info["pending_count"] == 0 and info["oldest_pending_age_s"] is None


async def test_concurrent_update_does_not_split_a_dashboard_snapshot(panel, monkeypatch):
    """首个聚合返回后，另一事务提交事件更正和审批。当前响应只能看到更正前的状态。"""
    committed = False

    class ConcurrentUpdate(AsyncSession):
        async def execute(self, statement, *args, **kwargs):
            nonlocal committed
            result = await super().execute(statement, *args, **kwargs)
            if not committed and statement.is_select:
                async with panel.db.begin() as writer:
                    event = await writer.get(m.SecurityEvent, panel.a.event_id)
                    event.created_at = datetime.now(UTC) - timedelta(days=2)
                    event.status = "closed"
                    writer.add(_action(event, "just-created", "waiting_approval"))
                committed = True
            return result

    factory = async_sessionmaker(panel.db.kw["bind"], class_=ConcurrentUpdate)
    monkeypatch.setattr(deps, "_get_session_factory", lambda: factory)
    first = await _get(panel, "stats")
    assert committed
    assert first["closed_events"] == first["pending_approvals"] == 0
    assert sum(row["count"] for row in first["events_last_24h"]) == 1
    second = await _get(panel, "stats")
    assert second["closed_events"] == second["pending_approvals"] == 1
    assert sum(row["count"] for row in second["events_last_24h"]) == 0


async def test_dashboard_scope_stamps_and_connector_health(panel, monkeypatch, tmp_path):
    registry = tmp_path / "authorities.json"
    registry.write_text(
        json.dumps(
            {
                key: dict(
                    key_hex=secrets.token_hex(32),
                    tenant_id="lab",
                    products=[product],
                    devices=[key],
                )
                for key, product in (("lab-main", "account_audit"), ("other", "business_audit"))
            }
        )
    )
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(registry))
    stamps = set()
    for devices, expected in (
        (None, {"portlab", "account_audit", "business_audit"}),
        (frozenset({"lab-main"}), {"portlab", "account_audit"}),
        (frozenset({"other"}), {"business_audit"}),
        (frozenset(), set()),
    ):
        panel.actor.device_ids = devices
        response = await panel.client.get("connectors")
        assert response.status_code == 200
        assert {x["source_product"] for x in response.json()["items"]} == expected
        stamp = response.headers["x-soc-scope"]
        assert stamp.startswith("v1.") and len(stamp) == 67
        assert stamp not in stamps and "lab" not in stamp and "analyst" not in stamp
        stamps.add(stamp)
        for path in ("events", "stats", "incidents/behavior-coverage", "incidents/audit-health"):
            other = await panel.client.get(path)
            assert other.status_code == 200, other.text
            assert other.headers["cache-control"] == "private, no-store"
            assert other.headers["x-soc-scope"] == stamp
    panel.actor.subject = "other"
    assert (await panel.client.get("stats")).headers["x-soc-scope"] not in stamps
