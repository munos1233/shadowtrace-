"""Batch 2B regression tests: response targets (1b876776), B1 approval evidence freezing,
and B6 effect readback timeout, review queue, late recovery, VerifyAgent CAS & backfill.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agents.response_agent import ResponsePolicyFilter, resolve_entity_targets
from app.agents.verify_agent import VerifyAgent
from app.api.v1 import actions as actions_api
from app.api.v1 import probe_scope
from app.core.auth import Principal, get_principal
from app.core.config import Settings, get_settings
from app.core.errors import ApprovalDecisionConflictError, ValidationError
from app.db import backfill_action_effects
from app.db import models as m
from app.models.agent_io import EffectStatus, VerificationActionResult, VerificationPhase
from app.models.disposition import (
    DispositionReceipt,
    EntityEffectCompletion,
    SourceObjectLocator,
)
from app.models.entities import EntitySet, HostEntity, IPEntity
from app.models.enums import (
    ActionCategory,
    ActionLevel,
    ActionStatus,
    DispositionIntentKind,
    DispositionPolicy,
    ExecutionJobStatus,
    ExecutionOwner,
    OutboxDeliveryStatus,
    SourceDisposition,
    SourceObjectKind,
    WritebackReadiness,
    WritebackStatus,
)
from app.models.source import SourceReference
from app.models.tool_meta import CapabilityManifest
from app.services.action_draft_service import approval_evidence
from app.services.action_execution_service import ActionExecutionService
from app.services.action_mapper import action_from_orm
from app.services.approval_engine import ApprovalEngine, _reason_digest
from app.services.disposition.dispatcher import _expire_undelivered_review
from app.services.disposition.entity_effects import EntityEffectReconcilerMixin
from app.services.disposition.outbox_store import _payload_sha256
from app.services.disposition_command_factory import DispositionCommandFactory
from app.services.effect_review import EFFECT_TIMEOUT, listed_acceptance, mark_overdue
from app.services.response_targets import response_entities
from app.services.source_entity_enricher import SourceEntityEnricher


@pytest_asyncio.fixture
async def b2b_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for Batch 2B PG tests")
    admin = create_async_engine(url)
    schema = f"b2b_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(m.Base.metadata.create_all)
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def _ref(
    object_id: str,
    *,
    kind: SourceObjectKind = SourceObjectKind.INCIDENT,
    tenant: str = "t1",
    connector: str = "conn-a",
    product: str = "mock_xdr",
    obj_type: str = "incident-v1",
) -> SourceReference:
    return SourceReference(
        source_product=product,
        source_tenant_id=tenant,
        connector_id=connector,
        source_kind=kind,
        source_object_type=obj_type,
        source_object_id=object_id,
    )


def _locator(ref: SourceReference) -> SourceObjectLocator:
    return SourceObjectLocator(
        source_product=ref.source_product,
        source_tenant_id=ref.source_tenant_id,
        connector_id=ref.connector_id,
        source_kind=ref.source_kind,
        source_object_type=ref.source_object_type,
        source_object_id=ref.source_object_id,
    )


# --------------------------------------------------------------------------- #
# 1. Response target separation (1b876776)
# --------------------------------------------------------------------------- #


def test_response_entities_and_enricher_order():
    primary = _ref("inc-1", kind=SourceObjectKind.INCIDENT)
    same_alert = _ref("al-1", kind=SourceObjectKind.ALERT, obj_type="alert-v1")
    other_conn_alert = _ref(
        "al-other", kind=SourceObjectKind.ALERT, connector="conn-b", obj_type="alert-v1"
    )
    asset = _ref("ast-1", kind=SourceObjectKind.ASSET, obj_type="asset-v1")

    # SourceEntityEnricher orders INCIDENT -> ALERT -> ASSET -> LOG.
    enriched = SourceEntityEnricher.enrich_from_sources(
        [
            (asset, {"hostname": "srv-1", "ip": "10.0.0.2"}),
            (same_alert, {"hostname": "srv-1", "ip": "203.0.113.9"}),
        ]
    )
    host = next(h for h in enriched.entity_set.hosts if h.hostname == "srv-1")
    assert host.attributes["source_kind"] == SourceObjectKind.ALERT.value

    entities = EntitySet(
        ips=[
            IPEntity(
                entity_id="ip-dst",
                address="203.0.113.10",
                scope="external",
                source_refs=[same_alert],
                attributes={
                    "provenance": "source",
                    "source_kind": "alert",
                    "normalized_field": "dst_ip",
                },
            ),
            IPEntity(
                entity_id="ip-src",
                address="198.51.100.7",
                scope="external",
                source_refs=[same_alert],
                attributes={
                    "provenance": "source",
                    "source_kind": "alert",
                    "normalized_field": "src_ip",
                },
            ),
            IPEntity(
                entity_id="ip-foreign",
                address="203.0.113.99",
                scope="external",
                source_refs=[other_conn_alert],
                attributes={
                    "provenance": "source",
                    "source_kind": "alert",
                    "normalized_field": "dst_ip",
                },
            ),
        ],
        hosts=[
            HostEntity(
                entity_id="host-asset",
                hostname="asset-only",
                source_refs=[asset],
                attributes={"provenance": "source", "source_kind": "asset"},
            ),
            HostEntity(
                entity_id="host-inc",
                hostname="inc-host",
                source_refs=[primary],
                attributes={"provenance": "source", "source_kind": "incident"},
            ),
        ],
    )
    filtered = response_entities(
        entities, locator=_locator(primary), snapshots=[primary, same_alert, other_conn_alert, asset]
    )
    assert [ip.address for ip in filtered.ips] == ["203.0.113.10"]
    assert [h.hostname for h in filtered.hosts] == ["inc-host"]

    assert resolve_entity_targets("UPDATE_IOC_RULES", entities) == [
        ("ip", "203.0.113.10"),
        ("ip", "203.0.113.99"),
        ("host", "inc-host"),
    ]
    policy_filter = ResponsePolicyFilter(
        manifest=CapabilityManifest(
            provider_name="mock_xdr", allowed_operations=["UPDATE_IOC_RULES"]
        ),
        entities=entities,
        disposition_policy=DispositionPolicy.REQUIRED,
        source_locator=_locator(primary),
    )
    assert [ip.address for ip in policy_filter.entities.ips] == ["203.0.113.10", "203.0.113.99"]
    assert [h.hostname for h in policy_filter.entities.hosts] == ["inc-host"]

    # Bare legacy entities without provenance/source_refs pass through unchanged.
    bare = EntitySet(ips=[IPEntity(entity_id="ip-1", address="192.0.2.5", scope="external")])
    assert response_entities(bare).ips[0].address == "192.0.2.5"


# --------------------------------------------------------------------------- #
# 2. B1 approval evidence freezing, claim expiry & undelivered outbox cancel
# --------------------------------------------------------------------------- #


async def _seed_published_event(
    session,
    *,
    event_id: str,
    source_id: str,
    tenant: str = "t1",
    connector: str = "conn-a",
    product: str = "mock_xdr",
    host: str = "host-1",
    investigation_version: int = 1,
):
    ref = _ref(source_id, tenant=tenant, connector=connector, product=product)
    ref_dict = ref.model_dump(mode="json")
    now = datetime.now(UTC)
    if await session.get(m.SourceConnector, connector) is None:
        session.add(
            m.SourceConnector(
                connector_id=connector,
                source_product=ref.source_product,
                display_name=connector,
            )
        )
        await session.flush()
    source = m.SourceObject(
        source_record_id=source_id,
        source_product=ref.source_product,
        source_tenant_id=ref.source_tenant_id,
        connector_id=ref.connector_id,
        source_kind=ref.source_kind.value,
        source_object_type=ref.source_object_type,
        source_object_id=ref.source_object_id,
        source_updated_at=now,
        ingested_at=now,
        current_state_version=1,
        current_concurrency_token="tok-1",
        current_source_disposition=SourceDisposition.PENDING.value,
        normalized={"hostname": host, "severity": "high"},
        raw_payload={"hostname": host},
    )
    entities = EntitySet(
        hosts=[
            HostEntity(
                entity_id="host-1",
                hostname=host,
                source_refs=[ref],
                attributes={"provenance": "source", "source_kind": ref.source_kind.value},
            )
        ]
    ).model_dump(mode="json")
    event = m.SecurityEvent(
        event_id=event_id,
        event_type="A1_PROCESS",
        title=f"evt-{event_id}",
        status="waiting_approval",
        severity="high",
        investigation_version=investigation_version,
        published_source_version=1,
        evidence_digest="dig-v1",
        primary_conflict=False,
        current_primary_source_record_id=source_id,
        creation_source_ref=ref_dict,
        disposition_source_ref=ref_dict,
        source_reference_snapshots=[ref_dict],
        entities=entities,
        raw_alert_snapshot={"normalized": {"hostname": host, "severity": "high"}},
        created_at=now,
        updated_at=now,
    )
    session.add_all([source, event])
    await session.flush()
    session.add(
        m.SourceEventLink(
            source_record_id=source_id,
            event_id=event_id,
            role="primary",
        )
    )
    await session.flush()
    return event, source, ref


@pytest.mark.asyncio
async def test_b1_approval_evidence_freeze_supersedes_and_denies_replay(b2b_db):
    from app.core.probe_access import probe_action_digest

    async with b2b_db() as session, session.begin():
        event, source, ref = await _seed_published_event(
            session, event_id="evt-b1-1", source_id="src-b1-1"
        )
        frozen = approval_evidence(event, source)
        action = m.Action(
            action_id="act-b1-1",
            event_id=event.event_id,
            plan_revision=1,
            action_fingerprint="fp-b1-1",
            action_category=ActionCategory.RESPONSE.value,
            action_name="isolate_host",
            tool_name="isolate_host",
            action_level=ActionLevel.L3.value,
            execution_phase="immediate",
            target_type="host",
            target="host-1",
            parameters={},
            status=ActionStatus.WAITING_APPROVAL.value,
            reason="contain host",
            execution_owner=ExecutionOwner.XDR_MANAGED.value,
            provider_name="mock_xdr",
            auto_execute=False,
            idempotency_key="draft-b1-1",
            writeback_required=True,
            writeback_applicable=True,
            writeback_readiness=WritebackReadiness.READY.value,
            disposition_source_ref=_locator(ref).model_dump(mode="json"),
        )
        session.add(action)
        await session.flush()
        preview = {
            "device_id": "conn-a",
            "requester": "alice",
            "preview_hash": "ph-1",
            "parameters": {},
            "operation_code": "isolate_host",
            "target_type": "host",
            "target": "host-1",
            "validity_seconds": 1800,
            "expected_outcome": "isolate",
            "reversibility": "approval_restore",
            "recovery_plan": "release",
            "target_evidence": "entity_match",
            "investigation_version": 1,
        }
        session.add(
            m.ApprovalRecordORM(
                approval_id="apr-b1-1",
                action_id=action.action_id,
                event_id=event.event_id,
                plan_revision=1,
                approval_cycle=1,
                required_level="l3",
                decision="require_approval",
                requested_at=datetime.now(UTC),
                timeout_at=datetime.now(UTC) + timedelta(minutes=30),
                detail={
                    "manual_draft": preview,
                    "source_record_id": source.source_record_id,
                    "source_revision": frozen["source_revision"],
                    "approval_evidence": frozen,
                    "probe_action_sha256": probe_action_digest(action),
                    "reason_sha256": _reason_digest(action),
                },
            )
        )
        # Advance investigation_version after review was staged.
        event.investigation_version = 2

    engine = ApprovalEngine(
        b2b_db,
        capability_manifest=CapabilityManifest(
            provider_name="mock_xdr", allowed_operations=["isolate_host"]
        ),
        event_bus=AsyncMock(),
    )
    approver = Principal(tenant_id="t1", subject="apr-user", roles=["approver"])
    with pytest.raises(ApprovalDecisionConflictError):
        await engine.approve(
            "act-b1-1",
            approver,
            comment="ok",
            decision_id="dec-b1-1",
            expected_approval_id="apr-b1-1",
        )

    async with b2b_db() as session:
        row = await session.get(m.Action, "act-b1-1")
        rec = await session.get(m.ApprovalRecordORM, "apr-b1-1")
        assert row.status == ActionStatus.SUPERSEDED.value
        assert row.writeback_block_reason == "approval_evidence_changed"
        assert (rec.detail or {}).get("expired_at")

    # Even if a decision_id was recorded on an expired approval, replay must be denied.
    async with b2b_db() as session, session.begin():
        rec = await session.get(m.ApprovalRecordORM, "apr-b1-1")
        rec.decision_id = "dec-expired"
        rec.decided_at = datetime.now(UTC)
        rec.detail = {
            **(rec.detail or {}),
            "idempotency": {"operation": "approve", "payload_hash": "x"},
        }
    with pytest.raises(ApprovalDecisionConflictError):
        await engine.approve(
            "act-b1-1",
            approver,
            comment="ok",
            decision_id="dec-expired",
            expected_approval_id="apr-b1-1",
        )


@pytest.mark.asyncio
async def test_b1_claim_and_undelivered_outbox_expire(b2b_db):
    from app.core.probe_access import probe_action_digest

    async with b2b_db() as session, session.begin():
        event, source, ref = await _seed_published_event(
            session, event_id="evt-b1-2", source_id="src-b1-2"
        )
        frozen = approval_evidence(event, source)
        now = datetime.now(UTC)
        # Action 1: pre-execution _claim_action with stale evidence and no job/outbox.
        act_claim = m.Action(
            action_id="act-claim",
            event_id=event.event_id,
            plan_revision=1,
            action_fingerprint="fp-claim",
            action_category=ActionCategory.RESPONSE.value,
            action_name="isolate_host",
            tool_name="isolate_host",
            action_level=ActionLevel.L3.value,
            execution_phase="immediate",
            target_type="host",
            target="host-1",
            parameters={},
            status=ActionStatus.APPROVED.value,
            reason="contain",
            execution_owner=ExecutionOwner.XDR_MANAGED.value,
            provider_name="mock_xdr",
            auto_execute=False,
            idempotency_key="idem-claim",
            writeback_required=True,
            writeback_applicable=True,
            writeback_readiness=WritebackReadiness.READY.value,
            disposition_source_ref=_locator(ref).model_dump(mode="json"),
        )
        session.add(act_claim)
        await session.flush()
        session.add(
            m.ApprovalRecordORM(
                approval_id="apr-claim",
                action_id=act_claim.action_id,
                event_id=event.event_id,
                plan_revision=1,
                approval_cycle=1,
                required_level="l3",
                decision="require_approval",
                operator="apr-user",
                decided_at=now,
                requested_at=now,
                detail={
                    "approval_evidence": frozen,
                    "probe_action_sha256": probe_action_digest(act_claim),
                    "reason_sha256": _reason_digest(act_claim),
                },
            )
        )
        # Action 2: undelivered outbox + unsubmitted local job -> cancelled & failed.
        act_box = m.Action(
            action_id="act-box",
            event_id=event.event_id,
            plan_revision=1,
            action_fingerprint="fp-box",
            action_category=ActionCategory.RESPONSE.value,
            action_name="isolate_host",
            tool_name="isolate_host",
            action_level=ActionLevel.L3.value,
            execution_phase="immediate",
            target_type="host",
            target="host-1",
            parameters={},
            status=ActionStatus.EXECUTING.value,
            reason="contain",
            execution_owner=ExecutionOwner.XDR_MANAGED.value,
            provider_name="mock_xdr",
            auto_execute=False,
            idempotency_key="idem-box",
            execution_job_id="job-box",
            writeback_required=True,
            writeback_applicable=True,
            writeback_readiness=WritebackReadiness.READY.value,
            disposition_source_ref=_locator(ref).model_dump(mode="json"),
        )
        session.add(
            m.ActionExecutionJob(
                job_id="job-box",
                event_id=event.event_id,
                action_id="act-box",
                provider_name="mock_xdr",
                idempotency_key="idem-box",
                status=ExecutionJobStatus.RUNNING.value,
                attempt=1,
                started_at=now,
            )
        )
        session.add(act_box)
        await session.flush()
        session.add(
            m.ApprovalRecordORM(
                approval_id="apr-box",
                action_id=act_box.action_id,
                event_id=event.event_id,
                plan_revision=1,
                approval_cycle=1,
                required_level="l3",
                decision="require_approval",
                operator="apr-user",
                decided_at=now,
                requested_at=now,
                detail={
                    "approval_evidence": frozen,
                    "probe_action_sha256": probe_action_digest(act_box),
                    "reason_sha256": _reason_digest(act_box),
                },
            )
        )
        payload = {"intent_kind": DispositionIntentKind.ENTITY_ACTION_SUBMIT.value}
        session.add(
            m.DispositionOutbox(
                outbox_id="box-1",
                event_id=event.event_id,
                action_id=act_box.action_id,
                source_record_id=source.source_record_id,
                disposition_id="disp-box",
                writeback_id="wb-box",
                closure_cycle=1,
                source_locator_hash="loc-box",
                source_sequence=1,
                logical_slot="default",
                idempotency_key="idem-box-1",
                intent_kind=DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
                delivery_status=OutboxDeliveryStatus.READY.value,
                latest_writeback_status=WritebackStatus.PENDING.value,
                command_payload=payload,
                command_payload_sha256=_payload_sha256(payload),
            )
        )
        event.investigation_version = 3

    exec_svc = ActionExecutionService(
        b2b_db,
        disposition_sync=AsyncMock(),
        tool_executor=AsyncMock(),
        state_machine=AsyncMock(),
        context_store=AsyncMock(),
    )
    with pytest.raises(ValidationError):
        await exec_svc._claim_action("act-claim")

    async with b2b_db() as session, session.begin():
        act_box_row = await session.get(m.Action, "act-box", with_for_update=True)
        outbox_row = await session.get(m.DispositionOutbox, "box-1", with_for_update=True)
        issue = await _expire_undelivered_review(session, act_box_row, outbox_row)
        assert issue == "approval_evidence_changed"

    async with b2b_db() as session:
        c = await session.get(m.Action, "act-claim")
        b = await session.get(m.Action, "act-box")
        j = await session.get(m.ActionExecutionJob, "job-box")
        apr_b = await session.get(m.ApprovalRecordORM, "apr-box")
        assert c.status == ActionStatus.SUPERSEDED.value
        assert b.status == ActionStatus.FAILED.value
        assert b.writeback_block_reason == "approval_evidence_changed"
        assert j.status == ExecutionJobStatus.CANCELLED.value
        assert (apr_b.detail or {}).get("expired_at")


# --------------------------------------------------------------------------- #
# 3. B6 effect timeout, review queue, late recovery, VerifyAgent CAS & backfill
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_b6_timeout_review_queue_late_recovery_and_backfill(b2b_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setattr(actions_api, "_get_session_factory", lambda: b2b_db)
    now = datetime.now(UTC)
    delivered_at = now - timedelta(seconds=1200)

    async with b2b_db() as session, session.begin():
        event, source, ref = await _seed_published_event(
            session,
            event_id="evt-b6",
            source_id="src-b6",
            connector="board-a",
            product="ohos_probe",
        )
        action = m.Action(
            action_id="act-b6",
            event_id=event.event_id,
            plan_revision=1,
            action_fingerprint="fp-b6",
            action_category=ActionCategory.RESPONSE.value,
            action_name="ISOLATE_HOST",
            tool_name="ISOLATE_HOST",
            action_level=ActionLevel.L3.value,
            execution_phase="immediate",
            target_type="host",
            target="host-1",
            parameters={},
            status=ActionStatus.EXECUTING.value,
            execution_owner=ExecutionOwner.XDR_MANAGED.value,
            provider_name="mock_xdr",
            auto_execute=False,
            idempotency_key="idem-b6",
            execution_job_id="job-b6",
            writeback_required=True,
            writeback_applicable=True,
            writeback_readiness=WritebackReadiness.READY.value,
            disposition_source_ref=_locator(ref).model_dump(mode="json"),
        )
        command = DispositionCommandFactory().build_entity_action_submit(
            action_from_orm(action),
            source_locator=_locator(ref),
            source_concurrency_token="tok-1",
            operator_id="alice",
            disposition_id="disp-b6",
            writeback_id="wb-b6",
            closure_cycle=1,
            entity_action_code="ISOLATE_HOST",
        )
        cmd_payload = command.model_dump(mode="json")
        job = m.ActionExecutionJob(
            job_id="job-b6",
            event_id=event.event_id,
            action_id="act-b6",
            provider_name="mock_xdr",
            provider_job_id="pjob-b6",
            idempotency_key="idem-b6",
            status=ExecutionJobStatus.RUNNING.value,
            attempt=1,
            started_at=delivered_at,
            raw_result={"writeback_id": "wb-b6", "provider_writeback_id": "pwb-b6"},
        )
        outbox = m.DispositionOutbox(
            outbox_id="box-b6",
            event_id=event.event_id,
            action_id="act-b6",
            source_record_id=source.source_record_id,
            disposition_id="disp-b6",
            writeback_id="wb-b6",
            closure_cycle=1,
            source_locator_hash="loc-b6",
            source_sequence=1,
            logical_slot="default",
            idempotency_key="idem-b6",
            intent_kind=DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
            delivery_status=OutboxDeliveryStatus.DELIVERED.value,
            delivered_at=delivered_at,
            latest_writeback_status=WritebackStatus.ACCEPTED.value,
            command_payload=cmd_payload,
            command_payload_sha256=_payload_sha256(cmd_payload),
        )
        receipt = m.DispositionReceipt(
            writeback_id="wb-b6",
            sequence=1,
            disposition_id="disp-b6",
            action_id="act-b6",
            source_record_id=source.source_record_id,
            status=WritebackStatus.ACCEPTED.value,
            provider_job_id="pjob-b6",
            raw_result={"provider_writeback_id": "pwb-b6"},
            simulated=False,
        )
        session.add_all([action, job, outbox, receipt])
        await session.flush()

    # Overdue marking transitions EXECUTING -> UNKNOWN / unverifiable / effect_readback_timeout.
    async with b2b_db() as session, session.begin():
        await mark_overdue(
            session,
            "box-b6",
            "act-b6",
            "job-b6",
            now=now,
            timeout=timedelta(seconds=900),
        )

    async with b2b_db() as session:
        act = await session.get(m.Action, "act-b6")
        jb = await session.get(m.ActionExecutionJob, "job-b6")
        assert act.status == ActionStatus.UNKNOWN.value
        assert act.effect_verification_status == "unverifiable"
        assert jb.provider_code == EFFECT_TIMEOUT
        acc = await listed_acceptance(session, "evt-b6", ["act-b6"])
        assert ("act-b6", "job-b6", "unknown") in acc
        assert acc[("act-b6", "job-b6", "unknown")][1] is not None

    # resolve_unknown refuses manual override while waiting_for_effect() is True.
    exec_svc = ActionExecutionService(
        b2b_db,
        disposition_sync=AsyncMock(),
        tool_executor=AsyncMock(),
        state_machine=AsyncMock(),
        context_store=AsyncMock(),
    )
    with pytest.raises(ValidationError):
        await exec_svc.resolve_unknown(
            "act-b6", "mark_success", principal="admin", comment="manual"
        )

    # Scoped GET /actions/effect-review enforces SOC_DEVICE_GRANTS.
    settings = Settings(
        APP_ENV="test",
        SOC_DEVICE_GRANTS='{"t1":{"viewer-a":["board-a"],"viewer-b":["board-b"]}}',
    )
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(actions_api.router, prefix="/api/v1")
    app.dependency_overrides[get_settings] = lambda: settings

    for user, expected in (("viewer-a", 1), ("viewer-b", 0)):
        principal = Principal(tenant_id="t1", subject=user, roles=["analyst"])
        app.dependency_overrides[get_principal] = lambda p=principal: p

        async def _get_p(req=None, p=principal):
            return p

        monkeypatch.setattr(probe_scope, "get_principal", _get_p)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/api/v1/actions/effect-review")
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] == expected
            if expected:
                assert data["items"][0]["action_id"] == "act-b6"

    # VerifyAgent CAS skips stale snapshot writes.
    async with b2b_db() as session:
        stale = action_from_orm(await session.get(m.Action, "act-b6")).model_copy(
            update={"updated_at": now - timedelta(hours=2)}
        )
    verifier = VerifyAgent(
        llm_client=None,
        working_memory=None,
        session_factory=b2b_db,
    )
    await verifier._persist_effect_verification_statuses(
        [
            VerificationActionResult(
                action_id="act-b6",
                verification_phase=VerificationPhase.EFFECT,
                effect_status=EffectStatus.FAILED,
                writeback_required=True,
                writeback_readiness=WritebackReadiness.READY,
                detail="stale",
            )
        ],
        actions=[stale],
    )
    async with b2b_db() as session:
        assert (await session.get(m.Action, "act-b6")).effect_verification_status == "unverifiable"

    # Late independent readback recovers UNKNOWN -> SUCCESS / verified + audit log.
    completion = EntityEffectCompletion(
        verified=True,
        disposition_id="disp-b6",
        writeback_id="wb-b6",
        provider_writeback_id="pwb-b6",
        action_id="act-b6",
        entity_action_code="ISOLATE_HOST",
        canonical_target="host:host-1",
        target_type="host",
        target="host-1",
        applied_status="isolated",
        provider_record_id="prec-b6",
        observed_version=2,
        provider_code="effect_readback_verified",
    )
    reconciler = EntityEffectReconcilerMixin()
    async with b2b_db() as session, session.begin():
        act = await session.get(m.Action, "act-b6", with_for_update=True)
        box = await session.get(m.DispositionOutbox, "box-b6", with_for_update=True)
        receipt = DispositionReceipt(
            writeback_id="wb-b6",
            sequence=1,
            disposition_id="disp-b6",
            action_id="act-b6",
            source_record_id="src-b6",
            status=WritebackStatus.ACCEPTED,
            provider_job_id="pjob-b6",
            raw_result={"provider_writeback_id": "pwb-b6"},
            simulated=False,
        )
        proj = await reconciler._finalize_entity_effect_completion(
            session, act, box, receipt, completion
        )
        assert proj is not None
        assert act.status == ActionStatus.SUCCESS.value
        assert act.effect_verification_status == "verified"
        audit = await session.scalar(
            select(m.EventAuditLog.reason).where(
                m.EventAuditLog.event_id == "evt-b6",
                m.EventAuditLog.reason.like("late_effect_verified:%"),
            )
        )
        assert audit is not None

    # Backfill dry-run -> apply -> idempotent rerun (reuses target row synced above).
    async with b2b_db() as session, session.begin():
        act = await session.get(m.Action, "act-b6")
        act.effect_verification_status = "unverifiable"

    dry = await backfill_action_effects.repair_page(b2b_db, apply=False)
    assert dry["items"] == [{"action_id": "act-b6", "decision": "eligible"}]
    applied = await backfill_action_effects.repair_page(b2b_db, apply=True)
    assert applied["items"] == [{"action_id": "act-b6", "decision": "repaired"}]
    rerun = await backfill_action_effects.repair_page(b2b_db, apply=True)
    assert rerun["items"] == []
