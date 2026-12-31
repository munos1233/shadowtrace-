"""纯单元回放，覆盖出站绑定、回执关联和独立读回。"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

from app.adapters import factory
from app.adapters.registry import DispositionAdapterRegistry
from app.agents.verify_agent import VerifyAgent
from app.core import config
from app.core.auth import Principal
from app.core.errors import (
    AdapterNotFoundError,
    ApprovalDecisionConflictError,
    DependencyUnavailableError,
)
from app.models.action import TERMINAL_DISPOSITION_TOOL, Action
from app.models.approval import ApprovalDecisionKind
from app.models.disposition import DispositionReceipt, EntityEffectCompletion
from app.models.enums import (
    ActionExecutionPhase,
    ActionStatus,
    ConfirmationEvidence,
    ExecutionJobStatus,
    SourceDisposition,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob
from app.models.tool_meta import CapabilityManifest
from app.services import approval_engine as approvals
from app.services import disposition_sync_service as delivery
from app.services.action_draft_service import source_revision_digest
from app.services.disposition_command_factory import DispositionCommandFactory
from app.services.receipt_projection import map_disposition_receipt_to_job
from app.tools.verify import _common

pytestmark = pytest.mark.unit


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch) -> Action:
    settings = SimpleNamespace(
        disposition_adapter_kind="adapter",
        simulation_enabled=False,
        is_production=lambda: True,
        adapter_name="vendor",
        adapter_tenant="tenant-a",
        adapter_connector="sensor-a",
        adapter_version="1.0",
    )
    for module in (config, approvals, delivery):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    monkeypatch.setattr(factory, "disposition_provider_name", lambda _: "vendor")
    monkeypatch.setattr(factory, "supports_response", lambda *args: True)
    monkeypatch.setattr(factory, "adapter_binding", lambda *args: "registered-v1")
    return Action.model_validate(
        {
            "action_id": "act-1",
            "event_id": "event-1",
            "action_fingerprint": "approved",
            "plan_revision": 1,
            "action_category": "response",
            "action_level": "l1",
            "action_name": "处置账户",
            "tool_name": "disable_account",
            "target_type": "account",
            "target": "acct",
            "execution_owner": "xdr_managed",
            "provider_name": "vendor",
            "disposition_source_ref": {
                "source_kind": "alert",
                "source_product": "vendor",
                "source_tenant_id": "tenant-a",
                "connector_id": "sensor-a",
                "source_object_id": "alert-1",
            },
        }
    )


def command_and_receipt(action: Action) -> tuple[Any, DispositionReceipt]:
    assert action.disposition_source_ref is not None
    command = DispositionCommandFactory().build_entity_action_submit(
        action,
        source_locator=action.disposition_source_ref,
        source_concurrency_token="version-a",
        operator_id="reviewer",
        disposition_id="disp-1",
        writeback_id="pending",
        closure_cycle=action.plan_revision,
        entity_action_code=action.tool_name,
    )
    return command, DispositionReceipt(
        writeback_id="external-1",
        sequence=1,
        disposition_id="disp-1",
        action_id="act-1",
        source_record_id="alert-1",
        status=WritebackStatus.ACCEPTED,
    )


def test_registry_never_falls_back_to_the_single_provider(live: Action) -> None:
    ref = live.disposition_source_ref
    assert ref is not None
    registry = DispositionAdapterRegistry()
    adapter = Mock()
    registry.register("vendor", adapter, scope=("tenant-a", "sensor-a"))
    assert registry.resolve(ref) is adapter
    for key in ("source_product", "source_tenant_id", "connector_id"):
        with pytest.raises(AdapterNotFoundError):
            registry.resolve(ref.model_copy(update={key: "foreign"}))
    with pytest.raises(ValueError):
        registry.register("vendor", Mock())


def _approved_record(live: Action) -> SimpleNamespace:
    detail = {
        "adapter_binding": "registered-v1",
        "adapter_scope_sha256": approvals._approval_scope_digest(live),
        "idempotency": {"operation": "approve"},
    }
    return SimpleNamespace(
        detail=detail,
        decision="require_approval",
        decided_at=datetime.now(UTC),
        operator="human",
        decision_id="vote",
        required_level=live.action_level.value,
        action_id=live.action_id,
        event_id=live.event_id,
        plan_revision=live.plan_revision,
    )


@pytest.mark.parametrize("mode", ["disabled", "mock", "http"])
def test_provider_switch_keeps_sdk_approval_boundary(
    live: Action, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    record = _approved_record(live)
    assert approvals.approved_for_dispatch(live, record)
    monkeypatch.setattr(approvals.get_settings(), "disposition_adapter_kind", mode)
    assert not approvals.approved_for_dispatch(live, None)
    assert not approvals.approved_for_dispatch(live, record)


def test_dispatch_rejects_wrong_approval_level(live: Action) -> None:
    record = _approved_record(live)
    record.required_level = "l3"
    assert not approvals.approved_for_dispatch(live, record)


def test_legacy_simulation_keeps_its_own_binding(
    live: Action, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approvals.get_settings(), "disposition_adapter_kind", "mock")
    monkeypatch.setattr(factory, "disposition_provider_name", lambda _: factory.MOCK_XDR_PROVIDER)
    live.provider_name = factory.MOCK_XDR_PROVIDER
    assert live.disposition_source_ref is not None
    live.disposition_source_ref = live.disposition_source_ref.model_copy(
        update={"source_product": factory.MOCK_XDR_PROVIDER}
    )
    assert approvals.approved_for_dispatch(live, None)
    record = _approved_record(live)
    assert approvals.approved_for_dispatch(live, record)
    record.detail["adapter_binding"] = "other"
    assert not approvals.approved_for_dispatch(live, record)


def test_scope_and_provider_version_are_frozen(
    live: Action, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _approved_record(live)
    assert approvals.approved_for_dispatch(live, record)
    record.decision = "auto_approve"
    assert not approvals.approved_for_dispatch(live, record)
    record.decision = "require_approval"
    assert not approvals.approved_for_dispatch(live.model_copy(update={"target": "other"}), record)
    assert not approvals.approved_for_dispatch(live, None)
    monkeypatch.setattr(factory, "adapter_binding", lambda *args: "registered-v2")
    assert not approvals.approved_for_dispatch(live, record)
    monkeypatch.setattr(factory, "adapter_binding", lambda *args: "")
    assert not approvals.approved_for_dispatch(live, record)


async def test_low_level_sdk_still_requires_human(
    live: Action, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = CapabilityManifest(
        provider_name="vendor",
        allowed_operations=["disable_account"],
        online=True,
        supports_idempotency=True,
        supports_lookup_by_idempotency=True,
    )
    monkeypatch.setattr(factory, "response_manifest", lambda *args: manifest)
    monkeypatch.setattr(approvals, "resolve_runtime_max_auto_level", lambda _: live.action_level)
    engine = approvals.ApprovalEngine(None, capability_manifest=manifest)
    monkeypatch.setattr(engine, "_load_record", AsyncMock(return_value=None))
    monkeypatch.setattr(engine, "_persist_evaluation", AsyncMock())
    monkeypatch.setattr(engine, "_apply_evaluation", AsyncMock())
    decision = await engine.evaluate(live, None, 1)
    assert decision.decision == ApprovalDecisionKind.REQUIRE_APPROVAL
    for role, tenant, cycle in (
        ("approver", "foreign", "cycle"),
        ("analyst", "tenant-a", "cycle"),
        ("approver", "tenant-a", ""),
    ):
        principal = Principal(subject="human", roles=[role], tenant_id=tenant)
        with pytest.raises(ApprovalDecisionConflictError):
            approvals._check_approval_principal(live, principal, cycle, "vote")


def test_source_revision_change_invalidates_draft() -> None:
    source = SimpleNamespace(
        source_record_id="local",
        current_state_version=2,
        current_concurrency_token="private-v1",
        source_object_type="alert",
    )
    original = source_revision_digest(source)
    source.current_concurrency_token = "private-v2"
    assert "private" not in original and source_revision_digest(source) != original


@pytest.mark.parametrize(
    "delta",
    [
        {"action_id": "other"},
        {"disposition_id": "other"},
        {"source_record_id": "other"},
        {"writeback_id": "other"},
        {"simulated": True},
        {"status": "confirmed", "confirmation_evidence": "readback_verified"},
        {"target_results": [{"canonical_target": "account:acct", "status": "failed"}]},
        {"target_results": [{"canonical_target": "account:other", "status": "accepted"}]},
    ],
)
def test_external_receipt_checked_before_local_remapping(
    live: Action, delta: dict[str, Any]
) -> None:
    command, original = command_and_receipt(live)
    delivery._validate_provider_receipt(command, original, expected_writeback_id="external-1")
    receipt = DispositionReceipt.model_validate({**original.model_dump(), **delta})
    with pytest.raises(DependencyUnavailableError):
        delivery._validate_provider_receipt(command, receipt, expected_writeback_id="external-1")


@pytest.mark.parametrize("padding", [50, 150])
def test_large_receipt_keeps_job_readback_identity(live: Action, padding: int) -> None:
    _, receipt = command_and_receipt(live)
    receipt.raw_result = {
        **{str(i): "x" * 2000 for i in range(4)},
        "note": "z" * padding,
        "provider_writeback_id": "external-1",
    }
    receipt.writeback_id = "local-wb"
    job = map_disposition_receipt_to_job(
        receipt, event_id=live.event_id, idempotency_key="key", provider_name="vendor"
    )
    assert job.raw_result["truncated"] is True
    assert job.raw_result["writeback_id"] == "local-wb"
    assert job.raw_result["provider_writeback_id"] == "external-1"
    assert job.raw_result["simulated"] is False
    assert len(str(job.raw_result)) <= 8192


async def test_accepted_needs_independent_effect_and_matching_target(live: Action) -> None:
    command, receipt = command_and_receipt(live)
    receipt = receipt.model_copy(
        update={
            "source_record_id": "local",
            "writeback_id": "local-wb",
            "raw_result": {"provider_writeback_id": "external-1"},
        }
    )
    job = map_disposition_receipt_to_job(
        receipt, event_id=live.event_id, idempotency_key="key", provider_name="vendor"
    )
    assert job.status is ExecutionJobStatus.RUNNING and job.provider_name == "vendor"
    completion = EntityEffectCompletion(
        verified=True,
        disposition_id="disp-1",
        writeback_id="local-wb",
        provider_writeback_id="external-1",
        action_id="act-1",
        entity_action_code="disable_account",
        canonical_target="account:acct",
        target_type="account",
        target="acct",
        applied_status="disabled",
        provider_record_id="observed",
        observed_version=1,
    )
    adapter = Mock()
    adapter.capabilities.return_value.supports_entity_effect_readback = True
    adapter.read_entity_effect_completion = AsyncMock(return_value=completion)
    service = delivery.DispositionSyncService(
        None, context_store=Mock(), adapter_registry=DispositionAdapterRegistry()
    )
    assert (
        await service._maybe_complete_entity_effect(live, command, receipt, adapter) == completion
    )
    assert adapter.read_entity_effect_completion.await_args.args[1].source_record_id == "alert-1"
    assert service._entity_effect_completion_matches(live, command, receipt, completion)
    for field in ("target", "provider_writeback_id", "writeback_id", "disposition_id"):
        assert not service._entity_effect_completion_matches(
            live, command, receipt, completion.model_copy(update={field: "other"})
        )
    failed = receipt.model_copy(update={"status": WritebackStatus.FAILED})
    assert await service._maybe_complete_entity_effect(live, command, failed, adapter) is None
    adapter.read_entity_effect_completion.assert_awaited_once()


async def test_sdk_missing_observation_never_reads_mock(
    live: Action, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(factory, "observe_disposition_verification", AsyncMock(return_value=None))
    monkeypatch.setattr(_common, "get_mock_verification_runtime", Mock(side_effect=AssertionError))
    result = await _common.execute_verification_tool(
        "check_account_status", {"target": live.target}
    )
    assert result["status"] == "unknown" and result["provider_name"] == "vendor"
    assert result["data"]["is_verified"] is False


async def test_restart_lookup_never_assumes_missing_response_is_safe_to_retry(
    live: Action,
) -> None:
    command, receipt = command_and_receipt(live)
    adapter = Mock()
    adapter.capabilities.return_value.supports_lookup_by_idempotency = True
    adapter.capabilities.return_value.supports_status_query = False
    claim = delivery._PausedLookupClaim(
        outbox_id="local-outbox",
        token="lease",
        event_id=live.event_id,
        action_id=live.action_id,
        disposition_id=command.disposition_id,
        writeback_id="local-wb",
        idempotency_key=command.idempotency_key,
        command_payload_sha256="digest",
        command=command,
        adapter=adapter,
        provider_job_id=None,
        provider_writeback_id=receipt.writeback_id,
    )
    service = delivery.DispositionSyncService(
        None, context_store=Mock(), adapter_registry=DispositionAdapterRegistry()
    )
    adapter.lookup_submission = AsyncMock(
        side_effect=[
            TimeoutError(),
            None,
            receipt.model_copy(update={"action_id": "foreign"}),
            receipt,
        ]
    )
    for _ in range(3):
        assert (
            await service._lookup_paused_outbox(claim)
        ).kind == delivery._PausedLookupKind.DEGRADED
    valid = await service._lookup_paused_outbox(claim)
    assert valid.kind == delivery._PausedLookupKind.FOUND and valid.receipt == receipt
    adapter.submit.assert_not_called()


async def test_failed_submit_cannot_become_success_from_readback(live: Action) -> None:
    command, receipt = command_and_receipt(live)
    failed = receipt.model_copy(update={"status": WritebackStatus.FAILED})
    job = map_disposition_receipt_to_job(
        failed,
        event_id=live.event_id,
        idempotency_key=command.idempotency_key,
        provider_name="vendor",
    )
    assert job.status is ExecutionJobStatus.FAILED
    action = SimpleNamespace(status="executing", action_category="response")
    service = delivery.DispositionSyncService(
        None, context_store=Mock(), adapter_registry=DispositionAdapterRegistry()
    )
    await service._apply_action_terminal_from_receipt(Mock(), action, failed)
    assert action.status == "failed"
    await service._apply_action_terminal_from_receipt(
        Mock(), action, receipt.model_copy(update={"status": WritebackStatus.CONFIRMED})
    )
    assert action.status == "failed"


@pytest.mark.parametrize("key", [None, "draft-a61d"])
async def test_sdk_graph_requires_matching_independent_proof(live: Action, key: str | None) -> None:
    live.idempotency_key = key
    command, receipt = command_and_receipt(live)
    live.execution_job_id = "job-1"
    live.status = ActionStatus.SUCCESS
    payload = command.model_dump(mode="json")
    outbox = SimpleNamespace(
        intent_kind=command.intent_kind.value,
        superseded_by_disposition_id=None,
        last_error_code=None,
        closure_cycle=live.plan_revision,
        idempotency_key=command.idempotency_key,
        command_payload=payload,
        command_payload_sha256=delivery._payload_sha256(payload),
        delivery_status="delivered",
        latest_writeback_status="accepted",
        event_id=live.event_id,
        action_id=live.action_id,
        writeback_id="local-wb",
        disposition_id=command.disposition_id,
    )
    effect = EntityEffectCompletion(
        verified=True,
        disposition_id=command.disposition_id,
        writeback_id="local-wb",
        provider_writeback_id=receipt.writeback_id,
        action_id=live.action_id,
        entity_action_code=live.tool_name,
        canonical_target="account:acct",
        target_type="account",
        target="acct",
        applied_status="disabled",
        provider_record_id="observed",
        observed_version=1,
    )
    job = ActionExecutionJob.model_validate(
        {
            "job_id": live.execution_job_id,
            "event_id": live.event_id,
            "action_id": live.action_id,
            "provider_name": live.provider_name,
            "status": "success",
            "idempotency_key": key or "act-1:xdr",
            "raw_result": {
                "effect_completion": effect.model_dump(mode="json"),
                "simulated": False,
                "writeback_id": "local-wb",
                "adapter_version": "1.0",
                "provider_writeback_id": receipt.writeback_id,
            },
            "target_results": [
                {
                    "status": "success",
                    "canonical_target": effect.canonical_target,
                    "artifact_id": "observed",
                    "raw_result": {
                        "writeback_id": "local-wb",
                        "disposition_id": command.disposition_id,
                        "observed_version": 1,
                        "entity_action_code": live.tool_name,
                    },
                }
            ],
        }
    )
    executor = AsyncMock()
    verifier = VerifyAgent(tool_executor=executor)

    async def phase_one(item: ActionExecutionJob):
        return await verifier._verify_phase1_effects(
            event_id=live.event_id,
            actions=[live],
            jobs_map={live.action_id: item},
            outbox_map={live.action_id: [outbox]},
        )

    results, failed, replan, manual = await phase_one(job)
    assert results[0].effect_status.value == "verified" and not (failed or replan or manual)
    for delta in (
        {"job_id": "another-job"},
        {"idempotency_key": "other-job-key"},
        {"event_id": "foreign"},
        {"target_results": []},
        {"raw_result": {**job.raw_result, "effect_completion": None}},
        {"raw_result": {**job.raw_result, "simulated": True}},
        {"raw_result": {**job.raw_result, "adapter_version": "2.0"}},
        {"raw_result": {**job.raw_result, "provider_writeback_id": "other"}},
    ):
        results, _, _, manual = await phase_one(job.model_copy(update=delta))
        assert manual and results[0].effect_status.value == "unverifiable"
    for field, stale in (
        ("closure_cycle", 2),
        ("idempotency_key", "other-command-key"),
        ("last_error_code", "conflicting_receipts"),
    ):
        original = getattr(outbox, field)
        setattr(outbox, field, stale)
        results, _, _, manual = await phase_one(job)
        assert manual and results[0].effect_status.value == "unverifiable"
        setattr(outbox, field, original)
    executor.call.assert_not_called()


@pytest.mark.parametrize("key", [None, "draft-a61d"])
async def test_sdk_command_uses_frozen_keys_at_delivery_and_readback(
    live: Action, key: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    live.idempotency_key = key
    live.execution_job_id = "job"
    live.status = ActionStatus.EXECUTING
    command, _ = command_and_receipt(live)
    assert command.idempotency_key == (key or "act-1:entity")
    payload = command.model_dump(mode="json")
    outbox = SimpleNamespace(
        action_id=live.action_id,
        event_id=live.event_id,
        disposition_id=command.disposition_id,
        intent_kind=command.intent_kind.value,
        closure_cycle=command.closure_cycle,
        source_record_id="source",
        command_payload=payload,
        superseded_by_disposition_id=None,
        last_error_code=None,
        command_payload_sha256=delivery._payload_sha256(payload),
        idempotency_key=command.idempotency_key,
    )
    job = SimpleNamespace(
        status="running",
        action_id=live.action_id,
        event_id=live.event_id,
        provider_name=live.provider_name,
        idempotency_key=key or "act-1:xdr",
    )
    from app.models.ids import canonical_source_identity
    from app.services.action_draft_service import approval_evidence
    from app.services.event_evidence import IDENTITY
    from app.services.event_service import stable_source_record_id

    ref = command.source_locator.model_dump(mode="json")
    identity = canonical_source_identity(**{k: ref[k] for k in IDENTITY})
    outbox.source_record_id = stable_source_record_id(identity=identity)
    session = AsyncMock()
    event = SimpleNamespace(
        event_id=live.event_id,
        closed_at=None,
        disposition_source_ref=None,
        current_primary_source_record_id=outbox.source_record_id,
        creation_source_ref=ref,
        source_reference_snapshots=[ref],
        raw_alert_snapshot={},
        primary_conflict=False,
        published_source_version=1,
        entities={
            "accounts": [
                {
                    "entity_id": "account-acct",
                    "username": live.target,
                    "source_refs": [ref],
                    "attributes": {"provenance": "source", "source_kind": ref["source_kind"]},
                }
            ]
        },
        evidence_digest="published",
        investigation_version=1,
    )
    source = SimpleNamespace(
        source_record_id=outbox.source_record_id,
        current_state_version=1,
        current_concurrency_token="version-a",
        current_source_disposition="pending",
        normalized={},
        **ref,
    )
    session.scalar.return_value = source
    record = _approved_record(live)
    record.detail.update(
        approval_evidence=approval_evidence(event, source),
        action_sha256=approvals._action_digest(live),
        reason_sha256=approvals._reason_digest(live),
    )
    monkeypatch.setattr(approvals, "_latest_approval", AsyncMock(return_value=record))
    rows = {
        live.action_id: live,
        "job": job,
        live.event_id: event,
        outbox.source_record_id: source,
    }
    session.get.side_effect = lambda model, identity, **kwargs: rows[identity]
    for submitting in (True, False):
        job.idempotency_key = key or "act-1:xdr"
        assert await delivery._outbox_binding_current(
            session, outbox, command, submitting=submitting
        )
        job.idempotency_key = "another-job"
        assert not await delivery._outbox_binding_current(
            session, outbox, command, submitting=submitting
        )
    job.idempotency_key = key or "act-1:xdr"
    outbox.superseded_by_disposition_id = "another-disposition"
    assert not await delivery._outbox_binding_current(session, outbox, command)
    outbox.superseded_by_disposition_id = None
    # 即使载荷与存储的摘要同步变更，也不能脱离原审批的键。
    changed = command.model_copy(update={"idempotency_key": "rebound"})
    outbox.idempotency_key = changed.idempotency_key
    outbox.command_payload = changed.model_dump(mode="json")
    outbox.command_payload_sha256 = delivery._payload_sha256(outbox.command_payload)
    assert not await delivery._outbox_binding_current(session, outbox, changed)


@pytest.mark.parametrize("key", [None, "terminal-a61d"])
def test_terminal_writeback_matches_approved_cycle_and_key(live: Action, key: str | None) -> None:
    live.idempotency_key = key
    live.tool_name = TERMINAL_DISPOSITION_TOOL
    live.execution_phase = ActionExecutionPhase.POST_VERIFY
    live.activation_condition = "after_effect_resolution"
    live.approved_terminal_dispositions = [SourceDisposition.CONTAINED]
    command = DispositionCommandFactory().build_event_status_update(
        live,
        source_locator=live.disposition_source_ref,
        source_concurrency_token=None,
        operator_id="reviewer",
        disposition_id="disp-1",
        closure_cycle=live.plan_revision,
        target_disposition=SourceDisposition.CONTAINED,
    )
    outbox = SimpleNamespace(
        closure_cycle=live.plan_revision,
        idempotency_key=key or "act-1:terminal",
        last_error_code=None,
    )
    assert delivery._approved_command_matches(live, command, outbox)
    outbox.closure_cycle = 2
    assert not delivery._approved_command_matches(
        live, command.model_copy(update={"closure_cycle": 2}), outbox
    )
    outbox.closure_cycle = 1
    outbox.idempotency_key = "rebound"
    assert not delivery._approved_command_matches(
        live, command.model_copy(update={"idempotency_key": "rebound"}), outbox
    )


@pytest.mark.parametrize("kind", ["adapter", "mock_xdr"])
@pytest.mark.parametrize("verified", [False, True])
async def test_entity_effect_writes_action_and_job_together(
    live: Action, kind: str, verified: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(delivery.get_settings(), "disposition_adapter_kind", kind)
    monkeypatch.setattr(delivery, "sync_target_results_in_tx", AsyncMock(return_value=True))
    live.status = ActionStatus.EXECUTING
    live.execution_job_id = "job-1"
    command, receipt = command_and_receipt(live)
    receipt = receipt.model_copy(update={"simulated": kind == "mock_xdr"})
    job = map_disposition_receipt_to_job(
        receipt,
        event_id=live.event_id,
        job_id=live.execution_job_id,
        idempotency_key="act-1:xdr",
        provider_name="mock_xdr" if receipt.simulated else "vendor",
    )
    session = AsyncMock()
    session.get.return_value = job
    service = delivery.DispositionSyncService(
        None, context_store=Mock(), adapter_registry=DispositionAdapterRegistry()
    )
    outbox = SimpleNamespace(event_id=live.event_id)
    completion = EntityEffectCompletion(
        verified=verified,
        disposition_id=command.disposition_id,
        action_id=live.action_id,
        writeback_id=receipt.writeback_id,
        provider_writeback_id="remote-1",
        entity_action_code=live.tool_name,
        canonical_target="account:acct",
        target_type="account",
        target="acct",
        applied_status="disabled",
        provider_record_id="observation",
        observed_version=1,
    )
    project = (
        service._finalize_entity_effect_completion
        if verified
        else service._mark_entity_effect_unverified
    )
    projection = await project(session, live, outbox, receipt, completion)
    expected = "success" if verified else "unknown"
    assert projection is not None
    assert live.status == job.status == projection.status == expected
    assert live.execution_job_id == job.job_id and job.lease_expires_at is None


async def test_confirmed_lookup_needs_fresh_independent_confirmation(live: Action) -> None:
    _, receipt = command_and_receipt(live)
    command = DispositionCommandFactory().build_event_status_update(
        live,
        source_locator=live.disposition_source_ref,
        source_concurrency_token=None,
        operator_id="reviewer",
        disposition_id=receipt.disposition_id,
        closure_cycle=1,
        target_disposition=SourceDisposition.CONTAINED,
    )
    candidate = receipt.model_copy(
        update={
            "status": WritebackStatus.CONFIRMED,
            "confirmation_evidence": ConfirmationEvidence.STATUS_QUERIED,
        }
    )
    independent = candidate.model_copy(
        update={
            "confirmation_evidence": ConfirmationEvidence.READBACK_VERIFIED,
            "provider_record_id": "record",
            "confirmed_at": datetime.now(UTC),
        }
    )
    # 首次提交即声称已核验时也必须另走一次读回。
    for optimistic in (candidate, independent):
        provisional = delivery._submitted_receipt(command, optimistic)
        assert provisional.status is WritebackStatus.ACCEPTED
        assert provisional.writeback_id == optimistic.writeback_id
        assert provisional.confirmation_evidence is None and provisional.confirmed_at is None
        assert optimistic.status is WritebackStatus.CONFIRMED
    adapter = Mock()
    adapter.capabilities.return_value.supports_readback_confirmation = True
    adapter.confirm_readback = AsyncMock(
        side_effect=[
            None,
            candidate,
            independent.model_copy(update={"writeback_id": "other"}),
            independent,
        ]
    )

    async def query():
        return await delivery._checked_lookup(
            adapter,
            command,
            candidate,
            expected_job_id=None,
            expected_writeback_id=None,
        )

    for _ in range(3):
        with pytest.raises(DependencyUnavailableError):
            await query()
    assert await query() == independent
    adapter.submit.assert_not_called()
