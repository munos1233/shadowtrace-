"""P0 发行修复回归：P0-03 能力统一 / P0-06 有损目标 / P0-07 用户 unknown。

从真实目录投影与空构造起步，不使用预置数据库动作。
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.adapters.ohos_probe.dispatch_policy import probe_dispatch_rejection
from app.adapters.ohos_probe.operation_catalog import (
    APPROVAL_RESTORE,
    AUTO_ROLLBACK,
    IRREVERSIBLE,
    READONLY,
    operation_catalog,
)
from app.adapters.ohos_probe.server import DeviceSessionRecord

BOOT = "11111111-2222-3333-4444-555555555555"


def _device(live=None, caps_extra=None):
    now = datetime.now(UTC)
    sampled = int(now.timestamp() * 1000)
    caps = {
        "socTlsChannel": True,
        "recoveryPending": False,
        "endpointRecoveryPending": False,
        "network": {"dualStack": True, "checkedAtMs": sampled, "state": "released"},
        "endpoint": {"nativePidfd": True, "checkedAtMs": sampled},
    }
    caps.update(caps_extra or {})
    return DeviceSessionRecord(
        device_id="board",
        connected=True,
        heartbeat_received_at=now,
        boot_id=BOOT,
        process_observer_id="55-100",
        disposition_json={"operationCapabilities": caps, "live": live or {}},
    )


def test_p0_03_reversibility_four_classes_present():
    cat = operation_catalog(_device())
    rev = cat["reversibility"]
    assert rev["KILL_NATIVE_PROCESS"] == IRREVERSIBLE
    assert rev["GET_HOST_ISOLATION"] == READONLY
    assert rev["RESTORE_QUARANTINED_FILE"] == APPROVAL_RESTORE
    assert rev["SET_DISABLE_POLICY"] == AUTO_ROLLBACK
    # "可申请解除" 不等于 "自动恢复"
    assert rev["REVOKE_PERMISSION"] == APPROVAL_RESTORE


def test_p0_03_mute_and_disable_aligned():
    live = {"cameraDisabled": False, "microphoneDisabled": False}
    cat = operation_catalog(_device(live=live))
    assert cat["operations"]["SET_DISABLE_POLICY"] is None
    assert cat["operations"]["SET_MUTE_POLICY"] is None
    # 无读回时两者都不得开放
    cat2 = operation_catalog(_device(live={}))
    assert cat2["operations"]["SET_DISABLE_POLICY"] is not None
    assert cat2["operations"]["SET_MUTE_POLICY"] is not None


def test_p0_07_app_users_unknown_distinct_from_unreported():
    cat_unknown = operation_catalog(
        _device(live={"appUserSource": "unknown", "runningControls": []})
    )
    assert cat_unknown["app_user_source"] == "unknown"
    assert (
        cat_unknown["operations"]["ADD_APP_RUNNING_CONTROL_RULE"]
        == "probe_capability_app_users_unknown"
    )
    # 有已回读策略用户 → 可执行
    live = {
        "appUserSource": "policy_readback", "appTokenBinding": True,
        "runningControls": [{"userId": 100, "appIds": ["a"]}],
    }
    cat_ok = operation_catalog(_device(live=live))
    assert cat_ok["app_users"] == [100]
    assert cat_ok["operations"]["ADD_APP_RUNNING_CONTROL_RULE"] is None


def test_p0_06_lossy_target_rejected():
    device = _device()
    action = SimpleNamespace(
        tool_name="QUARANTINE_FILE", target_type="file", target="/data/\ufffdbad", parameters={}
    )
    outbox = SimpleNamespace(
        probe_command_id="cmd",
        probe_command_body={"operations": []},
        command_payload={
            "operation_params": {
                "entity_action_code": "QUARANTINE_FILE",
                "canonical_target": "file:/data/\ufffdbad",
            }
        },
    )
    event = SimpleNamespace(event_type="A2_FILE", raw_alert_snapshot={"normalized": {}})
    assert probe_dispatch_rejection(event, action, outbox, device) == "probe_target_lossy"


def test_p0_03_production_forbids_mock_manifest(monkeypatch):
    import app.core.config as config
    from app.agents.response_agent import ResponseAgent

    monkeypatch.setattr(
        config, "get_settings", lambda: SimpleNamespace(is_production=lambda: True, disposition_mode="live")
    )
    with pytest.raises(RuntimeError, match="live_requires_approved_capability_manifest"):
        ResponseAgent()


def test_p0_03_dev_mock_manifest_allowed(monkeypatch):
    import app.core.config as config
    from app.agents.response_agent import ResponseAgent

    monkeypatch.setattr(
        config,
        "get_settings",
        lambda: SimpleNamespace(is_production=lambda: False, disposition_mode="mock"),
    )
    agent = ResponseAgent()
    assert agent.capability_manifest is not None

def test_individual_handoffs_survive_restart_and_legacy_migration(tmp_path):
    import json

    from app.adapters.ohos_probe.evidence_transfer import EvidenceLedger

    path = tmp_path / "catalog.json"
    ledger = EvidenceLedger("key", state_path=str(path))
    aid = "a" * 64
    ledger.register(aid, "device", "command", 3, "b" * 64, 1000)
    alice, bob, again = ("1" * 32, "2" * 32, "3" * 32)
    assert ledger.mark_downloaded(aid, "alice", alice)
    second = EvidenceLedger("key", state_path=str(path))
    assert second.mark_downloaded(aid, "bob", bob)
    assert not second.mark_downloaded(aid, "alice", bob)
    assert ledger.confirm_handoff(aid, "alice", alice)
    assert not ledger.confirm_handoff(aid, "alice", bob)
    assert second.confirm_handoff(aid, "bob", bob)
    assert ledger.signed_manifest()["artifacts"][0]["handoffConfirmed"]
    assert ledger.mark_downloaded(aid, "alice", again)
    assert not ledger.confirm_handoff(aid, "alice")
    assert second.confirm_handoff(aid, "alice", alice)
    assert second.custody_views("device", "alice")[aid]["pendingDownloadIds"] == [again]
    assert not second.signed_manifest()["artifacts"][0]["handoffConfirmed"]
    assert second.confirm_handoff(aid, "alice", again)

    old = json.loads(path.read_text())
    row = old["artifacts"][aid]
    del row["downloads"]
    row.update(downloaded_by="bob", handoff_principal="alice", handoff_confirmed=True)
    path.write_text(json.dumps(old))
    migrated = EvidenceLedger("key", state_path=str(path))
    assert migrated.custody_views("device", "alice")[aid]["state"] == "downloaded"
    assert not migrated.custody_views("device", "alice")[aid]["pendingDownloadIds"]
    assert migrated.confirm_handoff(aid, "bob")
    assert migrated.signed_manifest()["artifacts"][0]["state"] == "handed_off"


def test_action_collision_and_socket_contracts():
    import json
    import re
    from pathlib import Path

    from app.agents.response_agent import derive_stable_action_id
    from app.agents.verify_agent import _deterministic_verification_action_id
    from app.models.ids import new_action_id

    a, b = [derive_stable_action_id(f"synthetic-action-{i}") for i in (29732, 130683)]
    assert a[:12] == b[:12] == "act-d6f72599"
    assert a != b and a == derive_stable_action_id("synthetic-action-29732")
    verify = _deterministic_verification_action_id(
        event_id="event", source_action_id=a, verify_tool="fixture"
    )
    ids = [a, b, verify, new_action_id()]
    assert all(re.fullmatch(r"act-[0-9a-f]{32}", value) for value in ids)
    backend = Path(__file__).resolve().parents[2]
    for root in (backend / "app", backend.parent):
        patterns = []
        def collect(obj):
            if isinstance(obj.get("action_id"), dict) and "pattern" in obj["action_id"]:
                patterns.append(obj["action_id"]["pattern"])
            return obj

        json.loads((root / "contracts/socketio/events.schema.json").read_text(), object_hook=collect)
        assert len(patterns) >= 5
        for pattern in patterns:
            assert all(re.fullmatch(pattern, value) for value in [*ids, "act-d6f72599"])
            assert not re.fullmatch(pattern, a[:-1])


def test_p0_03_generator_gated_by_device_catalog(monkeypatch):
    """目录拒绝的探针操作不得进入可执行建议；目录允许则保留。"""
    import app.adapters.ohos_probe.server as server_mod
    from app.agents.response_agent import ResponseAgent

    device = _device(live={"cameraDisabled": False})
    monkeypatch.setattr(
        server_mod,
        "get_ohos_probe_session_manager",
        lambda: SimpleNamespace(get_session=lambda did: device if did == "board" else None),
    )
    locator = SimpleNamespace(connector_id="board")
    candidates = [
        SimpleNamespace(tool_name="SET_DISABLE_POLICY", parameters={"permissionName": "ohos.permission.CAMERA"}),
        SimpleNamespace(tool_name="SET_MUTE_POLICY", parameters={"callerType": "MICROPHONE"}),
        SimpleNamespace(tool_name="KILL_NATIVE_PROCESS"),
        SimpleNamespace(tool_name="create_ticket"),
    ]
    kept = ResponseAgent._apply_probe_capability_gate(candidates, locator)
    names = {c.tool_name for c in kept}
    # KILL 需要 endpoint 读回（_device 有 nativePidfd 采样）→ 允许；create_ticket 非探针操作不受门控
    assert "SET_DISABLE_POLICY" in names
    assert "SET_MUTE_POLICY" not in names
    assert "create_ticket" in names
    missing = SimpleNamespace(source_product="ohos_edr_probe", connector_id="missing")
    assert ResponseAgent._apply_probe_capability_gate(candidates, missing) == [candidates[-1]]
    other = SimpleNamespace(source_product="other", connector_id="missing")
    assert ResponseAgent._apply_probe_capability_gate(candidates, other) == candidates

    # 心跳过期 → 全部探针操作被目录拒绝 → 不得进入可执行建议
    stale = _device(live={"cameraDisabled": False})
    stale.heartbeat_received_at = datetime.now(UTC) - timedelta(seconds=300)
    monkeypatch.setattr(
        server_mod,
        "get_ohos_probe_session_manager",
        lambda: SimpleNamespace(get_session=lambda did: stale),
    )
    kept2 = ResponseAgent._apply_probe_capability_gate(candidates, locator)
    assert {c.tool_name for c in kept2} == {"create_ticket"}


def test_p0_03_local_close_and_source_sync_are_separate():
    """SOC 本地结案与上游来源同步必须是不同字段/状态机，不得互相冒充终态。"""
    from app.adapters.ohos_probe.adapter import OhosProbeDispositionAdapter
    from app.db import models as orm
    from app.models.disposition import DispositionCommand, DispositionIntentKind
    from app.models.security_event import SecurityEvent

    # 上游来源状态在 SourceObject 独立表/列；本地状态机与未同步标记在 SecurityEvent
    src_cols = set(orm.SourceObject.__table__.columns.keys())
    assert "current_source_disposition" in src_cols  # 上游来源状态
    assert "source_sync_state" in src_cols  # 上游同步状态机
    evt_cols = set(orm.SecurityEvent.__table__.columns.keys())
    assert "external_unsynced" in evt_cols  # 本地强制结案未同步标记
    assert "current_source_disposition" not in evt_cols  # 不得混入本地事件表
    fields = set(SecurityEvent.model_fields)
    assert "status" in fields  # SOC 本地状态机（永不写外部状态）
    assert "external_unsynced" in fields
    from app.models.security_event import EventListItem

    list_fields = set(EventListItem.model_fields)
    assert "writeback_overall_status" in list_fields  # 回写同步状态独立于本地 status
    assert "status" in list_fields

    adapter = OhosProbeDispositionAdapter(session_manager=SimpleNamespace())
    caps = adapter.capabilities()
    assert caps.intents[DispositionIntentKind.EVENT_STATUS_UPDATE].value == "unsupported"
    cmd = DispositionCommand.model_construct(
        intent_kind=DispositionIntentKind.EVENT_STATUS_UPDATE
    )
    with pytest.raises(ValueError, match="EVENT_STATUS_UPDATE"):
        adapter.validate_command(cmd)


def test_p0_03_per_operation_catalog_frame_contract():
    """生成器可给出的每个操作：目录有可逆性分类，且能构造合法帧。"""
    from app.adapters.ohos_probe.adapter import _command_body
    from app.adapters.ohos_probe.command import CATEGORY_ALLOWED_OPERATIONS
    from app.adapters.ohos_probe.operation_catalog import OPERATIONS, REVERSIBILITY

    generator_ops = set().union(*CATEGORY_ALLOWED_OPERATIONS.values())
    for op in generator_ops:
        assert op in OPERATIONS, f"generator op {op} missing from catalog"
        assert op in REVERSIBILITY, f"catalog op {op} missing reversibility class"

    params_by_op = {
        "KILL_NATIVE_PROCESS": {
            "pid": 321, "startTicks": 987, "exePath": "/data/local/tmp/demo",
            "bootId": BOOT, "processObserverId": "55-100", "execGen": 4,
        },
        "SET_DISABLE_POLICY": {"permissionName": "ohos.permission.CAMERA", "isDisable": True},
        "SET_MUTE_POLICY": {"callerType": "CAMERA", "isMute": True},
    }
    for op, params in params_by_op.items():
        operations, ioc = _command_body(op, params, "process:demo")
        assert operations and operations[0]["op"] == op
        assert ioc is None


# --- P0-01 强身份：企图门控 / 三独立事实 / 签名幂等合并 ---


def _exec_attrs(**over):
    base = {
        "source_layer": "KERNEL_AUDIT",
        "source_event_name": "PROC_EXEC",
        "source_domain": "PROC",
        "subject_observation": "kernel_event",
        "pid": 90,
        "boot_id": "boot-1",
        "process_start_ticks": 555,
        "process_observer_id": "kernel_audit",
        "process_exec_generation": 1,
        "ioc_rule_id": "",
        "ioc_detail": "",
        "ioc_matched": False,
    }
    base.update(over)
    return base


def _exec_payload(**over):
    base = {
        "procObservationSource": "live_proc", "collectStartTicks": 555,
        "enricherObservedStartTicks": 555, "enricherObservedUid": 2000,
        "enricherObservedExe": "/system/bin/demo",
        "kernel_saw_exec": True,
        "proc_snapshot_matched": True,
        "exe_identity_matched": True,
        "auditExec": {"uid": 2000, "exePath": "/system/bin/demo", "success": True},
    }
    base.update(over)
    return base


_EXEC_SUBJECT = {"uid": 2000, "exePath": "/system/bin/demo"}


def test_p0_1_attempt_only_not_direct():
    from app.adapters.ohos_probe.policy_evidence import probe_policy_evidence

    ev = probe_policy_evidence(
        _exec_attrs(), _exec_payload(execAttemptOnly=True), _EXEC_SUBJECT, 1000,
    )
    assert ev["attribution"] == "weak"
    assert ev["reason"] == "exec_attempt_only"


def test_p0_1_failed_audit_exec_not_direct():
    from app.adapters.ohos_probe.policy_evidence import probe_policy_evidence

    ev = probe_policy_evidence(
        _exec_attrs(),
        _exec_payload(auditExec={"uid": 2000, "exePath": "/system/bin/demo", "success": False}),
        _EXEC_SUBJECT, 1000,
    )
    assert ev["attribution"] == "weak"
    assert ev["reason"] == "exec_attempt_only"


def test_p0_1_three_facts_projected_and_direct():
    from app.adapters.ohos_probe.policy_evidence import probe_policy_evidence

    ev = probe_policy_evidence(_exec_attrs(), _exec_payload(), _EXEC_SUBJECT, 1000)
    assert ev["attribution"] == "direct_process"
    assert ev["kernel_saw_exec"] is True
    assert ev["proc_snapshot_matched"] is True
    assert ev["exe_identity_matched"] is True
    assert ev["process"]["pid"] == 90


def test_p0_1_live_lookup_not_direct_even_with_hash():
    from app.adapters.ohos_probe.policy_evidence import probe_policy_evidence

    ev = probe_policy_evidence(
        _exec_attrs(process_identity_timing="live_lookup", process_start_ticks=0),
        _exec_payload(sha256="a" * 64),
        _EXEC_SUBJECT,
        1000,
    )
    assert ev["attribution"] == "weak"


# 来源五元组、缺失原事件和并发补传由 test_ohos_probe_timeline 的真实 PG 用例覆盖。
# 原夹具按 ORM 类名返回固定行，无法发现查询条件写错。
@pytest.mark.parametrize(
    "field, value, expected",
    [
        ("uid", 20200123, "identity_conflict"),
        ("tokenId", 421, "identity_conflict"),
        ("bundleName", "app.other", "identity_conflict"),
        ("execGen", 2, "identity_conflict"),
        ("uid", None, "unbound"),
        ("uid", 20000123, "install_record"),
    ],
)
def test_signature_binding_requires_installation_identity(field, value, expected):
    from app.adapters.ohos_probe.signature_merge import _binding, _identity

    frame = {
        "bootId": "11111111-2222-3333-4444-555555555555",
        "subject": {"uid": 20000123, "bundleName": "app.shared", "tokenId": 42, "execGen": 1},
        "payload": {"appId": "app.shared_1", "bundleVersionCode": 8},
    }
    sample = {
        "identity": _identity({**frame, "subject": {**frame["subject"], field: value}}),
        "fact": {
            "scope": "installed_hap",
            "app_id": "app.shared_1",
            "bundle_name": "app.shared",
            "bundle_version_code": 8,
        },
    }
    assert _binding(frame, sample) == expected


# --- P0-02 事件发起操作草案：四拒绝理由 / 预览 / 服务编排 ---


def test_p0_2_classify_no_permission():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=False, capability_reason=None, operation_code="KILL_NATIVE_PROCESS",
        evidence={"process": {"pid": 1}}, device_boot_id="boot-1",
    ) == "no_permission"


def test_p0_2_classify_no_capability():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=True, capability_reason="probe_capability_heartbeat_stale",
        operation_code="KILL_NATIVE_PROCESS", evidence={"process": {"pid": 1}},
        device_boot_id="boot-1",
    ) == "no_capability"


def test_p0_2_classify_no_evidence_kill_and_app():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=True, capability_reason=None, operation_code="KILL_NATIVE_PROCESS",
        evidence={}, device_boot_id="boot-1",
    ) == "no_evidence"
    assert classify_draft_rejection(
        may_respond=True, capability_reason=None,
        operation_code="ADD_APP_RUNNING_CONTROL_RULE",
        evidence={"complete": False, "application": {}}, device_boot_id="boot-1",
    ) == "no_evidence"
    assert classify_draft_rejection(
        may_respond=True, capability_reason=None, operation_code="ISOLATE_HOST",
        evidence={"attribution": "weak"}, device_boot_id="boot-1",
    ) == "no_evidence"


def test_p0_2_classify_evidence_expired_boot_mismatch():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=True, capability_reason=None, operation_code="KILL_NATIVE_PROCESS",
        evidence={"independent_process": True, "process": {"pid": 1, "bootId": "old-boot"}}, device_boot_id="boot-1",
    ) == "evidence_expired"


def test_legacy_cached_process_never_authorizes_new_draft():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=True, capability_reason=None, operation_code="KILL_NATIVE_PROCESS",
        evidence={"process": {"pid": 90, "bootId": "boot-1"}}, device_boot_id="boot-1",
    ) == "no_evidence"


def test_p0_2_classify_pass():
    from app.services.action_draft_service import classify_draft_rejection

    assert classify_draft_rejection(
        may_respond=True, capability_reason=None, operation_code="KILL_NATIVE_PROCESS",
        evidence={"independent_process": True, "process": {"pid": 1, "bootId": "boot-1"}}, device_boot_id="boot-1",
    ) is None


def test_p0_2_preview_reversibility_and_recovery():
    from app.services.action_draft_service import build_draft_preview

    kill = build_draft_preview(
        operation_code="KILL_NATIVE_PROCESS", target_type="process", target="1:100",
        parameters={}, catalog={"app_users": [], "network": {}},
        device=SimpleNamespace(disposition_json={}), validity_seconds=1800,
    )
    assert kill["reversibility"] == "irreversible"
    assert "不可逆" in kill["recovery_plan"]
    iso = build_draft_preview(
        operation_code="ISOLATE_HOST", target_type="host", target="h:1",
        parameters={}, catalog={"app_users": [], "network": {"state": "released"}},
        device=SimpleNamespace(disposition_json={}), validity_seconds=1800,
    )
    assert iso["reversibility"] == APPROVAL_RESTORE
    assert iso["current_readback"]["network_state"] == "released"
    app = build_draft_preview(
        operation_code="ADD_APP_RUNNING_CONTROL_RULE", target_type="app", target="a:b",
        parameters={}, catalog={"app_users": [0, 10], "network": {}},
        device=SimpleNamespace(disposition_json={"live": {"runningControls": [{}]}}),
        validity_seconds=1800,
    )
    assert app["impact_users"] == [0, 10]
    assert app["current_readback"]["running_controls"] == 1


@pytest.mark.asyncio
async def test_p0_2_create_draft_rejects_missing_device(monkeypatch):
    from app.services import action_draft_service as mod

    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager",
        lambda: SimpleNamespace(get_session=lambda d: None),
    )
    service = mod.ActionDraftService(session_factory=None, approval_engine=None)
    with pytest.raises(mod.DraftRejectedError) as exc:
        await service.create_draft(
            event_id="e1", device_id="dev-1", operation_code="KILL_NATIVE_PROCESS",
            target_type="process", target="1:100", parameters={},
            principal=SimpleNamespace(has_any_role=lambda roles: True),
            access_policy=SimpleNamespace(can=lambda p, c, d: True),
        )
    assert exc.value.reason == "no_capability"


@pytest.mark.asyncio
async def test_p0_2_create_draft_rejects_no_permission(monkeypatch):
    from app.services import action_draft_service as mod

    device = SimpleNamespace(
        boot_id="boot-1", connected=True, disposition_json={}, heartbeat_received_at=None
    )
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager",
        lambda: SimpleNamespace(get_session=lambda d: device),
    )
    service = mod.ActionDraftService(session_factory=None, approval_engine=None)
    with pytest.raises(mod.DraftRejectedError) as exc:
        await service.create_draft(
            event_id="e1", device_id="dev-1", operation_code="KILL_NATIVE_PROCESS",
            target_type="process", target="1:100", parameters={},
            principal=SimpleNamespace(has_any_role=lambda roles: True),
            access_policy=SimpleNamespace(can=lambda p, c, d: False),
        )
    assert exc.value.reason == "no_permission"


# --- P0-04 IOC 增删替换作用域 / 四态基线 / wire / 检测≠阻断 ---


def test_p0_4_merge_add_keeps_old_items():
    from app.adapters.ohos_probe.command import merge_ioc_document

    existing = {
        "version": "v1",
        "ipBlacklist": {"1.1.1.1": {"ruleId": "R1"}},
        "domainBlacklist": [{"domain": "old.example", "ruleId": "D1"}],
    }
    update = {
        "version": "v2",
        "op": "add",
        "ipBlacklist": {"2.2.2.2": {"ruleId": "R2"}},
        "domainBlacklist": [{"domain": "new.example", "ruleId": "D2"}],
    }
    merged = merge_ioc_document(existing, update)
    assert set(merged["ipBlacklist"]) == {"1.1.1.1", "2.2.2.2"}
    assert {d["domain"] for d in merged["domainBlacklist"]} == {"old.example", "new.example"}
    assert "op" not in merged and "scope" not in merged


def test_p0_4_merge_remove_only_specified():
    from app.adapters.ohos_probe.command import merge_ioc_document

    existing = {
        "version": "v1",
        "ipBlacklist": {"1.1.1.1": {"ruleId": "R1"}, "2.2.2.2": {"ruleId": "R2"}},
    }
    merged = merge_ioc_document(
        existing, {"version": "v2", "op": "remove", "ipBlacklist": {"1.1.1.1": "R1"}}
    )
    assert set(merged["ipBlacklist"]) == {"2.2.2.2"}


def test_p0_4_merge_scope_does_not_carry_other_categories():
    from app.adapters.ohos_probe.command import merge_ioc_document

    existing = {"version": "v1", "ipBlacklist": {"1.1.1.1": {"ruleId": "R1"}},
                "portBlacklist": {"4444": {"ruleId": "P1"}}}
    # scope 限定只动 ip；update 里即便带了 port 也不得触碰/带入。
    update = {"version": "v2", "op": "replace", "scope": ["ipBlacklist"],
              "ipBlacklist": {"3.3.3.3": {"ruleId": "R3"}},
              "portBlacklist": {"9999": {"ruleId": "P9"}}}
    merged = merge_ioc_document(existing, update)
    assert set(merged["ipBlacklist"]) == {"3.3.3.3"}
    assert merged["portBlacklist"] == {"4444": {"ruleId": "P1"}}


def test_p0_4_validate_rejects_chains_and_bad_op():
    from app.adapters.ohos_probe.command import (
        ProbeCommandValidationError,
        validate_and_normalize_ioc_update,
    )

    with pytest.raises(ProbeCommandValidationError):
        validate_and_normalize_ioc_update({"version": "v1", "chains": []})
    with pytest.raises(ProbeCommandValidationError):
        validate_and_normalize_ioc_update({"version": "v1", "op": "merge", "ipBlacklist": {}})
    with pytest.raises(ProbeCommandValidationError):
        validate_and_normalize_ioc_update(
            {"version": "v1", "scope": ["notACategory"], "ipBlacklist": {}}
        )


def test_p0_4_frame_strips_semantics_and_marks_wire_version():
    from app.adapters.ohos_probe.command import build_command_frame

    cmd, _ = build_command_frame(
        command_id="cmd-1",
        ioc_update={"version": "v2", "op": "add", "ipBlacklist": {"1.1.1.1": "R1"}},
        timestamp_ms=1700000000000,
    )
    assert "op" not in cmd["iocUpdate"] and "scope" not in cmd["iocUpdate"]
    assert cmd["wireVersion"] == "2.0"
    # replace 无作用域 → 不升版本（legacy 兼容）
    cmd2, _ = build_command_frame(
        command_id="cmd-2",
        ioc_update={"version": "v1", "ipBlacklist": {"1.1.1.1": "R1"}},
        timestamp_ms=1700000000000,
    )
    assert "wireVersion" not in cmd2


def test_p0_4_four_state_sent_not_confirmed_until_readback():
    from app.adapters.ohos_probe.server import OhosProbeSessionManager

    mgr = OhosProbeSessionManager()
    mgr.record_ioc_sent("dev-1", {"version": "v1", "ipBlacklist": {"1.1.1.1": {"ruleId": "R1"}}})
    base = mgr.device_ioc_baseline("dev-1")
    assert base["state"] == "sent"
    assert base["confirmed"] is None
    # 读回一致 → confirmed
    assert mgr.confirm_ioc_sent("dev-1", "v1") == "confirmed"
    base2 = mgr.device_ioc_baseline("dev-1")
    assert base2["state"] == "confirmed"
    assert base2["confirmed_version"] == "v1"


def test_p0_4_four_state_drift_on_version_mismatch():
    from app.adapters.ohos_probe.server import OhosProbeSessionManager

    mgr = OhosProbeSessionManager()
    mgr.record_ioc_sent("dev-1", {"version": "v2"})
    assert mgr.confirm_ioc_sent("dev-1", "v-other") == "drifted"
    base = mgr.device_ioc_baseline("dev-1")
    assert base["state"] == "drifted"
    assert base["confirmed"] is None


def test_p0_4_ioc_effect_is_detection_not_block():
    from app.models.disposition import ENTITY_ACTION_EFFECT_SPECS

    assert ENTITY_ACTION_EFFECT_SPECS["UPDATE_IOC_RULES"][1] == "detection_rule_updated"


# --- P0-05 批准后排队时效 / 有限等待 / 冻结 ---


def test_p0_5_approval_freeze_business_expiry():
    from app.adapters.ohos_probe.dispatch_timing import approval_freeze

    freeze = approval_freeze(
        approved_at_ms=1_000_000, business_ttl_seconds=1800, queue_grace_seconds=600,
        target_state_version="3", revocation_version="apr-1",
    )
    assert freeze["business_expires_at_ms"] == 1_000_000 + (1800 + 600) * 1000
    assert freeze["target_state_version"] == "3"
    assert freeze["revocation_version"] == "apr-1"


def test_p0_5_business_expired_hard_terminates():
    from app.adapters.ohos_probe.dispatch_timing import approval_freeze, dispatch_timing_rejection

    freeze = approval_freeze(approved_at_ms=0, business_ttl_seconds=60, queue_grace_seconds=0)
    assert dispatch_timing_rejection(
        now_ms=120_000, freeze=freeze, heartbeat_missing_only=False
    ) == "approval_business_expired"
    assert dispatch_timing_rejection(
        now_ms=30_000, freeze=freeze, heartbeat_missing_only=False
    ) is None


def test_p0_5_heartbeat_missing_bounded_wait_then_terminate():
    from app.adapters.ohos_probe.dispatch_timing import dispatch_timing_rejection

    # 仅缺心跳且在等待上限内 → None（继续有限等待，不结算失败）
    assert dispatch_timing_rejection(
        now_ms=100_000, freeze=None, heartbeat_missing_only=True,
        queued_since_ms=90_000, max_heartbeat_wait_ms=60_000,
    ) is None
    # 超过等待上限 → 终止
    assert dispatch_timing_rejection(
        now_ms=200_000, freeze=None, heartbeat_missing_only=True,
        queued_since_ms=90_000, max_heartbeat_wait_ms=60_000,
    ) == "queue_wait_exceeded"


def test_p0_5_target_state_change_requires_reapproval():
    from app.adapters.ohos_probe.dispatch_timing import approval_freeze, target_state_rejection

    freeze = approval_freeze(approved_at_ms=0, target_state_version="3")
    assert target_state_rejection(
        freeze=freeze, current_target_state_version="4"
    ) == "target_state_changed"
    assert target_state_rejection(freeze=freeze, current_target_state_version="3") is None


# --- P1-07 资产清单粒度 ---


def test_p1_07_inventory_granularity_preserved_and_unknown():
    from app.adapters.ohos_probe import observations as obs

    page = obs._inventory_page({
        "scanId": "1780000000001-1", "page": 1, "total": 1, "lastPage": True, "baseline": True,
        "added": [{"name": "app.demo", "versionCode": 3, "userId": 100,
                   "installSource": "appgallery", "signatureState": "verified", "disabled": False}],
        "removed": [], "updated": [],
    })
    assert page is not None
    assert page["added"][0]["userId"] == 100
    assert page["added"][0]["installSource"] == "appgallery"
    assert page["added"][0]["signatureState"] == "verified"
    assert page["added"][0]["disabled"] is False
    scan = {"baseline": True, "last": 1, "pages": {"1": page}, "metadata": {}, "total": 1}
    pub = obs._apply_scan({}, "1780000000001-1", scan)
    assert pub["bundles"]["app.demo"] == 3
    assert pub["bundleDetails"]["app.demo"]["signatureState"] == "verified"
    assert pub["bundleDetails"]["app.demo"]["userId"] == 100

    # 不可得字段显式 unknown，不臆造
    bare = obs._inventory_page({
        "scanId": "1780000000002-1", "page": 1, "total": 1, "lastPage": True, "baseline": True,
        "added": [{"name": "app.bare", "versionCode": 1}], "removed": [], "updated": [],
    })
    assert bare["added"][0]["userId"] == "unknown"
    assert bare["added"][0]["installSource"] == "unknown"
    assert bare["added"][0]["signatureState"] == "unknown"
    assert bare["added"][0]["disabled"] == "unknown"


# --- P1-08 网络快照可信度 ---


def test_p1_08_network_snapshot_validity_and_stale_retention():
    from app.adapters.ohos_probe import observations as obs

    good = {"interfaces": [{"name": "eth0"}], "defaultRoutes": [],
            "interfacesValid": True, "routesValid": True,
            "interfacesKnown": True, "routesKnown": True}
    state: dict = {}
    assert obs._reduce_network(state, good, {"timestampMs": 1780000000000, "eventId": "e1"}) \
        == "network_snapshot_committed"
    assert state["snapshot"]["status"] == "current"
    partial = {**good, "routesValid": False, "routesStale": True}
    # P1-08：单源失败按来源合并——保留旧路由、只更新有效接口源，整体降级，
    # 返回 degraded（对外投影 pending，非新现状），不得以空值覆盖旧值仍报 committed。
    assert obs._reduce_network(state, partial, {"timestampMs": 1780000001000, "eventId": "e2"}) \
        == "network_snapshot_degraded"
    assert state["snapshot"]["status"] == "degraded"
    assert state["snapshot"]["interfaces"] == [{"name": "eth0"}]
    # 双源读失败：不以空值覆盖既有快照，保留旧值标旧
    fail = {"interfaces": [], "defaultRoutes": [], "interfacesValid": False, "routesValid": False}
    assert obs._reduce_network(state, fail, {"timestampMs": 1780000002000, "eventId": "e3"}) \
        == "network_snapshot_degraded"
    assert state["snapshot"]["stale"] is True
    assert state["snapshot"]["eventId"] == "e2"


# --- P1-11 心跳合并批写 + 单写者 ---


def test_p1_11_heartbeat_write_coalescing_and_single_writer(tmp_path):
    import fcntl
    import os

    from app.adapters.ohos_probe.server import OhosProbeSessionManager

    state = tmp_path / "state.json"
    mgr = OhosProbeSessionManager(state_path=str(state))
    mgr._persist_interval_ms = 5000
    mgr._last_persist_ms = 0
    mgr._state_dirty = False
    base_writes = mgr._persist_writes
    # 100 次心跳标脏：间隔内合并，不落盘（消除每心跳全量 O(N²) 写放大）。
    for i in range(100):
        mgr._mark_state_dirty_locked()
        mgr._maybe_persist_locked(1000 + i)
    assert mgr._persist_writes == base_writes
    assert mgr._state_dirty is True
    assert mgr._registry_version >= 100
    # 超过间隔 → 合并为 1 次全量写。
    mgr._maybe_persist_locked(6000)
    assert mgr._persist_writes == base_writes + 1
    assert mgr._state_dirty is False
    assert state.is_file()
    # 单写者锁被另一实例占用 → 跳过落盘，避免并发全量覆盖。
    mgr._mark_state_dirty_locked()
    lock_path = state.with_suffix(state.suffix + ".lock")
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o640)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        before = mgr._persist_writes
        mgr._persist_locked()
        assert mgr._persist_writes == before
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


# --- P1-12 多信号在线判定 ---


def test_p1_12_online_status_multisignal():
    from app.adapters.ohos_probe.coverage import online_status

    assert online_status({}, connected=False)["status"] == "offline"
    fresh = {
        "heartbeat_freshness": "fresh", "clock_untrusted": False,
        "sources": [{"source": "KERNEL_AUDIT", "freshness": "fresh"}],
        "uplink_lanes": [{"lane": "alert", "disk_pending": False, "memory_pending": False}],
        "uplink_gap": None,
    }
    assert online_status(fresh, connected=True)["status"] == "online"
    stale = online_status({**fresh, "heartbeat_freshness": "stale"}, connected=True)
    assert stale["status"] == "degraded" and "heartbeat_stale" in stale["reasons"]
    assert online_status({**fresh, "clock_untrusted": True}, connected=True)["status"] == "degraded"
    src = {**fresh, "sources": [{"source": "KERNEL_AUDIT", "freshness": "stale"}]}
    assert "source_stale:KERNEL_AUDIT" in online_status(src, connected=True)["reasons"]
    backlog = {**fresh, "uplink_lanes": [{"lane": "alert", "disk_pending": True}]}
    assert online_status(backlog, connected=True)["status"] == "degraded"
    assert online_status(
        {"heartbeat_freshness": "not_reported"}, connected=True
    )["status"] == "degraded"


def test_p1_12_retention_tier_execution() -> None:
    from app.adapters.ohos_probe.coverage import (
        RETENTION_COLD_MS,
        RETENTION_HOT_MS,
        RETENTION_WARM_MS,
        coverage_view,
        retention_tier,
    )

    assert retention_tier(None) == "unknown"
    assert retention_tier(0) == "hot"
    assert retention_tier(RETENTION_HOT_MS) == "hot"
    assert retention_tier(RETENTION_HOT_MS + 1) == "warm"
    assert retention_tier(RETENTION_WARM_MS) == "warm"
    assert retention_tier(RETENTION_WARM_MS + 1) == "cold"
    assert retention_tier(RETENTION_COLD_MS) == "cold"
    assert retention_tier(RETENTION_COLD_MS + 1) == "expired"
    # 活路径消费：coverage_view 每源带 retention_tier + 顶层留存摘要（常量不再死代码）。
    now = 1_000_000_000_000
    raw = {"sourceHealth": {"sampledAtMs": now, "sources": {}}}
    view = coverage_view(raw, connected=True, received_at_ms=now, now_ms=now)
    assert view["retention"]["policy_ms"] == {
        "hot": RETENTION_HOT_MS, "warm": RETENTION_WARM_MS, "cold": RETENTION_COLD_MS,
    }
    assert view["sources"] and all("retention_tier" in r for r in view["sources"])
    assert set(view["retention"]) >= {"hot", "warm", "cold", "expired", "policy_ms"}


# --- P1-13 取证制品生命周期 ---


def test_p1_13_evidence_ledger_lifecycle() -> None:
    from app.adapters.ohos_probe.evidence_transfer import (
        EVIDENCE_RETENTION_MS,
        EvidenceLedger,
        EvidenceTransferError,
        evidence_download_eligibility,
    )

    now = 1_000_000_000_000
    assert evidence_download_eligibility(now, now + 1000) == "allowed"
    assert evidence_download_eligibility(now, now + EVIDENCE_RETENTION_MS + 1) == "expired"
    assert evidence_download_eligibility(
        now, now + EVIDENCE_RETENTION_MS + 1, legal_hold=True
    ) == "preserved"
    assert evidence_download_eligibility(None, now) == "unknown"

    aid = "a" * 64
    ledger = EvidenceLedger("secret", max_artifacts=2, max_bytes=1000)
    token = ledger.register(aid, "dev", "cmd", 100, "d" * 64, now)
    assert not ledger.confirm_handoff(aid, "alice")
    assert ledger.mark_downloaded(aid, "alice")
    assert not ledger.confirm_handoff(aid, "bob")
    assert token and ledger.confirm_handoff(aid, "alice")
    assert ledger.signed_manifest()["artifacts"][0]["handoffConfirmed"] is True
    assert ledger.signed_manifest()["signature"]
    # 过期回收（无保全）→ 删除证明带签名
    reclaimed = ledger.reclaim_expired(now + EVIDENCE_RETENTION_MS + 1)
    assert reclaimed and reclaimed[0]["artifact_id"] == aid
    assert not ledger.deletion_proofs()
    assert ledger.space_warning()["artifacts"] == 1
    # 保全例外不回收
    bid = "b" * 64
    ledger.register(bid, "dev", "cmd", 100, "e" * 64, now)
    ledger.set_legal_hold(bid, True)
    assert ledger.reclaim_expired(now + EVIDENCE_RETENTION_MS + 1) == []
    assert ledger.is_held(bid)
    # 有界目录：超件数拒绝 + 空间预警
    ledger2 = EvidenceLedger("s", max_artifacts=1, max_bytes=10000)
    ledger2.register("c" * 64, "d", "c", 10, "f" * 64, now)
    try:
        ledger2.register("1" * 64, "d", "c", 10, "2" * 64, now)
        raise AssertionError("should reject full catalog")
    except EvidenceTransferError:
        pass
    assert ledger2.space_warning()["warning"] is True


def test_p1_13_evidence_ledger_persistence() -> None:
    import tempfile
    from pathlib import Path

    from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS, EvidenceLedger

    now = 1_000_000_000_000
    with tempfile.TemporaryDirectory() as td:
        sp = str(Path(td) / "ledger.json")
        led = EvidenceLedger("secret", state_path=sp)
        held = "a" * 64
        led.register(held, "dev", "cmd", 100, "d" * 64, now)
        led.set_legal_hold(held, True)
        assert led.mark_downloaded(held, "alice")
        assert led.confirm_handoff(held, "alice")
        gone = "b" * 64
        led.register(gone, "dev", "cmd", 50, "e" * 64, now)
        # 重启：新实例从同一文件加载，保全/交接/登记保留。
        reborn = EvidenceLedger("secret", state_path=sp)
        assert reborn.is_held(held)
        man = {r["artifactId"]: r for r in reborn.signed_manifest()["artifacts"]}
        assert man[held]["handoffConfirmed"] is True and man[held]["legalHold"] is True
        assert gone in man
        assert reborn.space_warning()["used_bytes"] == 150
        # 过期回收落盘：无保全的 gone 回收后重启消失；保全 held 仍在。
        reborn.reclaim_expired(now + EVIDENCE_RETENTION_MS + 1)
        again = EvidenceLedger("secret", state_path=sp)
        assert {r["artifactId"] for r in again.signed_manifest()["artifacts"]} == {held, gone}
        # 目录损坏拒绝覆盖。
        Path(sp).write_text("{corrupt", encoding="utf-8")
        from app.adapters.ohos_probe.evidence_transfer import EvidenceTransferError
        with pytest.raises(EvidenceTransferError):
            EvidenceLedger("secret", state_path=sp).space_warning()


def test_p1_13_deletion_proof_audit_and_endpoint_reclaim() -> None:
    import tempfile
    from pathlib import Path

    from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS, EvidenceLedger

    now = 1_000_000_000_000
    with tempfile.TemporaryDirectory() as td:
        sp = str(Path(td) / "ledger.json")
        led = EvidenceLedger("secret", state_path=sp)
        aid = "a" * 64
        led.register(aid, "dev", "cmd-1", 100, "d" * 64, now)
        # 过期回收：删除证明持久化（不再被定时调用丢弃），并登记端侧待回收。
        reclaimed = led.reclaim_expired(now + EVIDENCE_RETENTION_MS + 1)
        assert reclaimed[0]["device_id"] == "dev" and not led.deletion_proofs()
        assert led.space_warning()["artifacts"] == 1
        assert led.claim(aid, "wrong", now) is None
        claim = led.claim(aid, "dev", now + EVIDENCE_RETENTION_MS + 2)
        reply = dict(requestId=claim["requestId"], op="RECLAIM_EVIDENCE", deviceId="dev",
                     artifactId=aid, sha256=claim["sha256"], bytes=claim["bytes"],
                     collectCommandId="cmd-1", ok=True, readbackVerified=True, detail="ARTIFACT_REMOVAL_VERIFIED")
        for k in reply:
            assert not led.confirm_endpoint_removal({**reply, k:None}, now + 3)
        assert not led.deletion_proofs()
        assert led.confirm_endpoint_removal(reply, now + EVIDENCE_RETENTION_MS + 3)
        assert not led.confirm_endpoint_removal(reply, now + EVIDENCE_RETENTION_MS + 4)
        proof = led.deletion_proofs()[0]
        assert proof.pop("signature") == led._sign(proof)
        assert led.pending_endpoint_reclaims() == [] and led.space_warning()["used_bytes"] == 0
        # 重启：删除证明跨重启持久化留存（可审计）。
        reborn = EvidenceLedger("secret", state_path=sp)
        assert len(reborn.deletion_proofs()) == 1
        assert reborn.deletion_proofs()[0]["artifactId"] == aid
        # 保全例外：held 制品不回收、不产生删除证明。
        held = "b" * 64
        reborn.register(held, "dev", "cmd-2", 50, "e" * 64, now)
        reborn.set_legal_hold(held, True)
        assert reborn.reclaim_expired(now + EVIDENCE_RETENTION_MS + 1) == []
        assert len(reborn.deletion_proofs()) == 1  # 未新增


@pytest.mark.asyncio
async def test_p1_16_revocation_rejects_enrolled_device(monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json

    from app.adapters.ohos_probe import server
    from app.adapters.ohos_probe.command import device_mac, message_mac

    token = "rotate-test-token"
    device = "board-rotate"
    secret = "device-secret-rotate"
    monkeypatch.setenv("OHOS_PROBE_TOKEN", token)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", _json.dumps({device: secret}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    manager = server.OhosProbeSessionManager()

    def signed_hb() -> dict[str, object]:
        msg = {"msgType": "HEARTBEAT", "schemaVersion": "1.0", "deviceId": device,
               "timestampMs": 1_000_000_000_000}
        msg["deviceMac"] = device_mac(secret, msg)
        msg["mac"] = message_mac(token, msg)
        return msg

    assert (await manager.handle_message(signed_hb()))["status"] == "ok"
    # 吊销：移出设备注册表 → 同一已注册设备后续消息被拒（unknown_device）。
    monkeypatch.setenv("OHOS_PROBE_DEVICES", _json.dumps({}))
    assert (await manager.handle_message(signed_hb()))["reason"] == "unknown_device"


def test_p1_11_persist_lock_contention_defers_not_drops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    from app.adapters.ohos_probe import server

    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    state = str(tmp_path / "fleet.json")
    mgr = server.OhosProbeSessionManager(state_path=state)
    mgr.remember_device_ioc_state("board", {"version": "2.0"})
    assert Path(state).is_file()
    # 模拟单写者锁竞争：flock 抛 BlockingIOError → 落盘延后但保持脏标记（不静默丢关键态）。
    real_flock = fcntl.flock

    def busy(fd: int, op: int) -> None:
        raise BlockingIOError("lock busy")

    monkeypatch.setattr(fcntl, "flock", busy)
    mgr.remember_device_ioc_state("board", {"version": "3.0"})
    assert mgr._state_dirty is True
    deferred = server.OhosProbeSessionManager(state_path=state).device_ioc_state("board")
    assert deferred is not None and deferred["version"] == "2.0"
    # 锁释放后重试落盘成功，关键 IOC 状态最终持久化。
    monkeypatch.setattr(fcntl, "flock", real_flock)
    mgr.flush_state()
    assert mgr._state_dirty is False
    persisted = server.OhosProbeSessionManager(state_path=state).device_ioc_state("board")
    assert persisted is not None and persisted["version"] == "3.0"


# --- P1-14 复核摘要一致性（不选旧成功）---


def test_p1_14_receipt_view_consistency() -> None:
    from app.adapters.ohos_probe.receipt_view import receipt_view

    base = {"command_id": "c1", "verified": True, "all_succeeded": True,
            "results": [{"op": "ISOLATE_HOST", "success": True, "readback_verified": True}]}
    # 回执矛盾 → unknown，绝不以旧成功掩盖新状态
    conflict = receipt_view(base, {}, connected=True, now_ms=1000, consistency_conflict=True)
    assert conflict["summary_consistency"] == "unknown"
    # 一致：verified + 全成功 + 读回生效
    rb = {"network": {"commandId": "c1", "checkedAtMs": 900, "state": "isolated"}}
    missing = receipt_view(base, rb, connected=True, now_ms=1000, readbacks_fresh=True)
    assert missing["execution_verified"] and not missing["current_effect_verified"]
    assert missing["results"][0]["latest_readback"]["clock_quality"] == "missing"
    base["timestamp_ms"] = 800
    consistent = receipt_view(base, rb, connected=True, now_ms=1000, readbacks_fresh=True)
    assert consistent["summary_consistency"] == "consistent"
    assert consistent["execution_result"] == "succeeded"
    assert consistent["event_status"] == "unknown"
    # 步骤成败混合 → 部分
    mixed = {**base, "all_succeeded": False, "results": [
        {"op": "ISOLATE_HOST", "success": True}, {"op": "QUARANTINE_FILE", "success": False}]}
    partial = receipt_view(mixed, {}, connected=True, now_ms=1000)
    assert partial["execution_result"] == "partial"
    assert partial["summary_consistency"] == "partial"


def test_p1_17_cross_org_rejection_and_production_dependency_guard() -> None:
    from app.core.probe_access import (
        DeviceGrants,
        ProbeAccessPolicy,
        cross_org_grants,
        event_is_in_scope,
        high_risk_dependency_ok,
    )

    policy = ProbeAccessPolicy(
        tenant_id="tenant-a",
        devices=frozenset({"dev-1"}),
        subjects={
            "operator-a": DeviceGrants(read=frozenset({"dev-1"}), respond=frozenset({"dev-1"})),
        },
    )

    class P:
        def __init__(self, tenant: str, subject: str) -> None:
            self.tenant_id = tenant
            self.subject = subject

    # 同组织授权生效
    assert policy.can(P("tenant-a", "operator-a"), "respond", "dev-1")
    # 跨组织主体一律空授权（注册/查询/处置/证据/审批逐项拒绝的基础）
    assert cross_org_grants(P("tenant-b", "operator-a"), policy) == DeviceGrants()
    assert not policy.can(P("tenant-b", "operator-a"), "respond", "dev-1")
    assert not policy.can(P("tenant-b", "operator-a"), "read", "dev-1")
    # 跨组织事件不在范围
    assert not event_is_in_scope(
        {
            "source_product": "ohos_edr_probe",
            "source_tenant_id": "tenant-b",
            "connector_id": "dev-1",
        },
        policy, frozenset({"dev-1"}),
    )
    # 生产缺访问策略依赖 → 拒高风险；非生产允许无摘要只读路径；有策略则放行
    assert not high_risk_dependency_ok(None, production=True)
    assert high_risk_dependency_ok(None, production=False)
    assert high_risk_dependency_ok(policy, production=True)
