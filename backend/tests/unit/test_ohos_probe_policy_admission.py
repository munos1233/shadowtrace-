"""复放真实探针形状，验证研判账本和有授权的 TLS 发包。"""

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy import func, select
from test_ohos_probe_dispatch import _approved, _gateway, _service, _snapshot
from test_ohos_probe_dispatch import authentication as authentication
from test_ohos_probe_dispatch import certificates as certificates
from test_ohos_probe_dispatch import dispatch_db as dispatch_db
from test_ohos_probe_timeline import BOOT, OTHER_BOOT, TICKS, TIME, frame
from test_ohos_probe_timeline import timeline_db as timeline_db
from test_ohos_probe_tls import DEVICE

from app.adapters.ohos_probe.action_params import ground_probe_proposal
from app.adapters.ohos_probe.adapter import _command_body
from app.adapters.ohos_probe.command import ProbeCommandValidationError
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.core.config import Settings
from app.core.probe_access import probe_action_digest
from app.db import models as orm
from app.ingestion.source_ingester import source_to_ingestable
from app.models.entities import EntitySet, ProcessEntity
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService, _normalized_baseline_from_dict
from app.services.investigation_intent_service import InvestigationIntentService
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

APP = "ADD_APP_RUNNING_CONTROL_RULE"
DIGEST = "a" * 64


def _exec(name, *, severity="HIGH", user=101, signal=""):
    raw = frame(
        name,
        subject={"uid": user * 200_000 + 10001, "exePath": "/system/bin/test", "comm": "test"},
        payload={
            "sha256": DIGEST,
            "kernel_saw_exec": True,
            "proc_snapshot_matched": True,
            "exe_identity_matched": True,
            "procObservationSource": "live_proc",
            "collectStartTicks": TICKS,
            "enricherObservedStartTicks": TICKS,
            "enricherObservedUid": user * 200_000 + 10001,
            "enricherObservedExe": "/system/bin/test",
            "auditExec": {
                "uid": user * 200_000 + 10001,
                "exePath": "/system/bin/test",
                "success": True,
            },
            "hapSignature": {
                "scope": "installed_hap",
                "source": "bms.install_record",
                "certificateStatus": "fingerprint_only",
                "certificateSha256": DIGEST,
                "sampledAtMs": TIME,
                "bundleName": "app.shared",
                "appId": "app.shared.fixture-id",
            },
        },
    )
    raw["subject"]["tokenId"] = 7001
    raw["detection"] = {
        "severity": severity,
        "iocMatched": True,
        "ruleId": signal or "sha-test",
        "detail": f"Matched sha256={DIGEST}",
    }
    return raw


def _backup():
    return frame(
        "backup",
        source={"layer": "RANSOMWARE_RULE", "domain": "FS", "eventName": "RANSOMWARE_ACTIVITY"},
        payload={
            "reason": "bulk_rename",
            "renameCount": 24,
            "windowSeconds": 10,
            "filePath": "/data/storage/backup",
        },
    ) | {
        "category": "A2_FILE",
        "detection": {
            "severity": "CRITICAL",
            "iocMatched": True,
            "ruleId": "ransomware_bulk_rename",
        },
    }


def _encoded():
    raw = _exec("encoded", severity="MEDIUM", signal="builtin.exec.encoded_argument")
    raw["detection"]["detail"] = "bounded command-line argument heuristic"
    raw["payload"] = {
        "commandLineSignal": {
            "kind": "base64",
            "argumentIndex": 1,
            "argumentBytes": 48,
            "entropyMilli": 4500,
        }
    }
    return raw


def _upgrade():
    return frame(
        "upgrade",
        source={
            "layer": "CES",
            "domain": "CES_PACKAGE",
            "eventName": "usual.event.PACKAGE_REPLACED",
        },
    ) | {"category": "A8_HAP_PERM", "detection": {"severity": "CRITICAL", "iocMatched": True}}


def _canary():
    raw = _backup()
    raw.update(
        eventId="canary",
        source={**raw["source"], "eventName": "RANSOMWARE_CANARY_TAMPERED"},
        detection={**raw["detection"], "ruleId": "ransomware_canary"},
        payload={"filePath": "/data/local/tmp/edr_canary", "reason": "inotify_change"},
    )
    return raw


def _alert(raw):
    return build_source_alert(translate_security_event(raw))


def _event(raw):
    alert = _alert(raw)
    return SimpleNamespace(
        status="new",
        severity=alert.normalized["severity"],
        event_type=alert.normalized["event_type"],
        source_type="ohos_probe",
        creation_source_ref={"source_product": "ohos_edr_probe"},
        raw_alert_snapshot={"normalized": _normalized_baseline_from_dict(alert.normalized)},
    )


@pytest.mark.parametrize(
    ("raw", "minimum", "allowlist", "reason"),
    [
        (_exec("low", severity="LOW"), "critical", "a2_file", "below_min_severity"),
        (_exec("medium-ioc", severity="MEDIUM"), "critical", "a2_file", "below_min_severity"),
        (_exec("unlisted", severity="CRITICAL"), "critical", "a2_file", "event_type_not_allowed"),
        (
            _encoded(),
            "medium",
            "",
            "encoded_argument_only",
        ),
        (_backup(), "high", "", "aggregate_without_attribution"),
        (_upgrade(), "high", "", "package_lifecycle_only"),
    ],
)
def test_replay_policy(raw, minimum, allowlist, reason):
    policy = AutoInvestigatePolicyService(
        Settings(
            auto_investigate_min_severity=minimum,
            auto_investigate_event_types=allowlist,
        )
    )
    decision = policy.evaluate(_event(raw), link_role="provisional")
    assert decision.reason == reason and not decision.eligible


def test_same_bundle_different_users_requires_exact_user_and_never_defaults():
    processes = []
    for user in (100, 101):
        identity = _alert(_exec(f"user-{user}", user=user)).normalized["probe_policy_evidence"][
            "application"
        ]
        processes.append(
            ProcessEntity(
                entity_id=str(user),
                name="app.shared",
                attributes={"probe_policy_application": identity},
            )
        )
    entities = EntitySet(processes=processes)
    assert ground_probe_proposal(APP, "process", "app.shared", {}, entities) == []
    assert ground_probe_proposal(APP, "process", "app.shared", {"userId": 102}, entities) == []
    result = ground_probe_proposal(APP, "process", "app.shared", {"userId": 101}, entities)
    assert result == [
        (
            "process",
            "app.shared",
            {
                "bundleName": "app.shared",
                "appId": "app.shared.fixture-id",
                "tokenId": 7001,
                "userId": 101,
                "allowRunning": False,
            },
        )
    ]
    with pytest.raises(ProbeCommandValidationError, match="explicit userId"):
        _command_body(APP, {"bundleName": "app.shared"}, "process:app.shared")


@pytest.mark.asyncio
async def test_concurrent_replay_creates_one_audited_intent_and_dispatch_rechecks(
    timeline_db, monkeypatch
):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    settings = Settings(
        auto_investigate_min_severity="critical", auto_investigate_event_types="a2_file"
    )
    intents = InvestigationIntentService(timeline_db, settings=settings)
    intents.schedule_dispatch = Mock()
    store = EventContextStore(_MemoryRedis(), timeline_db)
    service = EventService(
        timeline_db,
        store,
        degraded_flags=DegradedFlagService(store, timeline_db),
        investigation_intent=intents,
    )
    # 建立同设备来源后，并发重放同一事件，使用正常事务和唯一约束。
    rejected = source_to_ingestable(_alert(_backup()), source_type="ohos_probe")
    denied = await service.ingest_source_object(rejected)
    await service.ingest_source_object(rejected)
    positive = source_to_ingestable(_alert(_canary()), source_type="ohos_probe")
    outcomes = await asyncio.gather(*(service.ingest_source_object(positive) for _ in range(4)))
    assert sum(result.created for result in outcomes) == 1
    intents.schedule_dispatch.assert_called_once()
    async with timeline_db() as db, db.begin():
        assert await db.scalar(select(func.count()).select_from(orm.InvestigationIntent)) == 1
        row = await db.scalar(select(orm.InvestigationIntent))
        assert row.include_response_execution is False
        intent_id = row.intent_id
        audits = (
            await db.scalars(
                select(orm.EventAuditLog.reason).where(
                    orm.EventAuditLog.operator == "AutoInvestigatePolicyService",
                )
            )
        ).all()
        assert sorted(audits) == [
            "auto_investigate:ohos_canary_observed",
            "auto_investigate:skipped_aggregate_without_attribution",
        ]
        assert denied.event_id != row.event_id
        row.status = "claimed"
    settings.auto_investigate_enabled = False
    assert await intents._commit_enqueued_publish_target(intent_id) is None
    async with timeline_db() as db, db.begin():
        row = await db.get(orm.InvestigationIntent, intent_id)
        assert row.status == "skipped" and row.skip_reason == "probe_policy:disabled"
        # 模拟旧版本已经交给 broker、还没有开始执行的任务。
        row.status, row.broker_task_id = "enqueued", "existing-broker-task"
    admission = await intents.mark_started(intent_id, broker_task_id="existing-broker-task")
    assert admission.value == "already_terminal"
    async with timeline_db() as db:
        row = await db.get(orm.InvestigationIntent, intent_id)
        assert row.status == "skipped" and row.skip_reason == "probe_policy:disabled"


@pytest.mark.asyncio
async def test_model_outbox_checks_scope_frozen_body_user_and_device_before_tls(
    dispatch_db,
    certificates,
    monkeypatch,
    tmp_path,
):
    policy_path = tmp_path / "probe-access.json"
    policy_path.write_text(
        json.dumps(
            {
                "tenant_id": "ohos",
                "devices": [DEVICE],
                "subjects": {
                    "allowed": {"read": [DEVICE], "respond": [DEVICE]},
                    "reader": {"read": [DEVICE]},
                },
            }
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(policy_path))
    cases = {
        "permitted": None,
        "reader": "probe_approval_revoked",
        "wrong-user": "probe_application_identity_mismatch",
        "reinstall": "probe_application_identity_mismatch",
        "wrong-boot": "probe_application_boot_mismatch",
        "device-capability": "probe_capability_app_control_unreported",
        "changed-approval": "probe_approval_revoked",
        "changed-body": "probe_approved_payload_mismatch",
    }
    from test_ohos_probe_dispatch import _pin_fixture
    from app.adapters.ohos_probe.approval_scope import reviewed_scope
    from app.adapters.ohos_probe.dispatch_timing import approval_freeze
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    device = get_ohos_probe_session_manager().get_session(DEVICE)
    device.boot_id = BOOT
    import os
    from pathlib import Path

    sample_path = os.getenv("EDR_BATCH3_LIVE")
    live = json.loads(Path(sample_path).read_text()) if sample_path else {
        "appTokenBinding": True, "appUserSource": "active_accounts", "activeAppUsers": [101, 102],
        "runningControls": [{"userId": u, "appIds": []} for u in (100, 101)],
    }
    device.disposition_json["live"] = live
    for key in cases:
        await _approved(dispatch_db, key, op=APP)
        async with dispatch_db() as db, db.begin():
            action = await db.get(orm.Action, f"action-{key}")
            target_user = 100 if key == "wrong-user" else 102 if key == "device-capability" else 101
            anchor_user = 102 if key == "device-capability" else 101
            action.target_type, action.target = "process", "app.shared"
            action.parameters = {
                "bundleName": "app.shared",
                "appId": "app.shared.fixture-id",
                "tokenId": 7001,
                "userId": target_user,
            }
            anchor = await db.get(orm.SecurityEvent, action.event_id)
            anchor.event_type = "A1_PROCESS"
            source = _exec(key, user=anchor_user)
            if key == "reinstall":
                source["subject"]["tokenId"] = 9002
            if key == "wrong-boot":
                source["bootId"] = OTHER_BOOT
            anchor.raw_alert_snapshot = _event(source).raw_alert_snapshot
            outbox = await db.get(orm.DispositionOutbox, key)
            outbox.command_payload = {
                **outbox.command_payload,
                "operation_params": {
                    **outbox.command_payload["operation_params"],
                    "canonical_target": "process:app.shared",
                },
            }
            scope = await reviewed_scope(db, DEVICE, APP, action.parameters)
            freeze = approval_freeze(approved_at_ms=int(datetime.now(UTC).timestamp()*1000), **scope)
            freeze["approval_id"] = f"approved-{key}"
            db.add(
                orm.ApprovalRecordORM(
                    approval_id=f"approved-{key}",
                    event_id=action.event_id,
                    action_id=action.action_id,
                    plan_revision=1,
                    approval_cycle=1,
                    required_level="L3",
                    decision="require_approval",
                    operator="reader" if key == "reader" else "allowed",
                    decided_at=datetime.now(UTC),
                    detail={
                        "approval_freeze": freeze,
                        "idempotency": {"operation": "approve"},
                        "probe_action_sha256": probe_action_digest(action),
                    },
                )
            )
            await db.flush()
            await _pin_fixture(db, action)
    worker = _service(dispatch_db, OhosProbeSessionManager())
    assert await worker.process_ready_outboxes() == len(cases)
    async with dispatch_db() as db, db.begin():
        action = await db.get(orm.Action, "action-changed-approval")
        action.parameters = {**action.parameters, "allowRunning": True}
        outbox = await db.get(orm.DispositionOutbox, "changed-body")
        outbox.probe_command_body = {
            **outbox.probe_command_body,
            "operations": [
                {
                    "op": APP,
                    "params": {
                        "bundleName": "app.shared",
                        "userId": 100,
                        "allowRunning": False,
                    },
                }
            ]
        }
    async with _gateway(
        dispatch_db,
        certificates,
        heartbeat={
            "bootId": BOOT,
            "disposition": {
                "lastAllSucceeded": True,
                "live": live,
            },
        },
    ) as (reader, _):
        message = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert message["operations"] == [
            {
                "op": APP,
                "params": {
                    "bundleName": "app.shared",
                    "appId": "app.shared.fixture-id",
                    "tokenId": 7001,
                    "userId": 101,
                    "allowRunning": False,
                },
            }
        ]
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.25)
    for key, expected in cases.items():
        row, _, _ = await _snapshot(dispatch_db, key)
        if expected is None:
            assert message["commandId"] == row.probe_command_id and row.probe_claimed_at is not None
        else:
            assert row.last_error_code == expected and row.probe_claimed_at is None


@pytest.mark.asyncio
async def test_ioc_version_drift_cannot_write_from_live_heartbeat(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    manager = OhosProbeSessionManager()
    await manager.handle_message({"msgType": "HEARTBEAT", "deviceId": DEVICE, "iocVersion": "old"})
    manager.remember_device_ioc_state(DEVICE, {"version": "approved"})
    manager._writers[DEVICE] = object()
    send = AsyncMock()
    monkeypatch.setattr(manager, "send_command", send)
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_settings",
        lambda: Settings(tool_mode="live"),
    )
    await manager._reconcile_ioc(DEVICE)
    send.assert_not_awaited()


@pytest.mark.parametrize(
    "patch",
    [
        {"procObservationSource": "cache"},
        {"procObservationSource": None},
        {"enricherObservedStartTicks": TICKS + 1},
        {"enricherObservedUid": 20010001},
        {"enricherObservedExe": "/system/bin/other"},
        {"collectStartTicks": 0},
        {"execAttemptOnly": True},
        {"proc_snapshot_matched": False},
        {"processIdentityTiming": "live_lookup"},
        {"identityConflict": True},
    ],
)
def test_exec_cache_and_raw_conflict_never_grant_process_control(patch):
    raw = _exec("identity")
    raw["payload"].update(patch)
    evidence = _alert(raw).normalized["probe_policy_evidence"]
    assert evidence["attribution"] == "weak"
    assert not evidence["independent_process"] and not evidence["complete"]
    assert "application" not in evidence and "process" not in evidence
