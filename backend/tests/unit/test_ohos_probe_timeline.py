"""使用真实来源入库、PostgreSQL 索引和重建后的独立研判会话回归探针时间线。"""

import hashlib
import importlib
import os
import uuid
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.ohos_probe import server, timeline
from app.adapters.ohos_probe.command import ProbeCommandValidationError
from app.adapters.ohos_probe.runtime import install_probe_hooks
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer
from app.agents.evidence_agent import EvidenceAgent
from app.api.v1 import deps
from app.api.v1.timeline import get_probe_timeline
from app.core.auth import Principal
from app.db import models, session
from app.db.orm import detection_promotion  # noqa: F401 事件详情依赖该表，建库前注册
from app.models.agent_io import EvidenceAgentInput, TriageResult
from app.models.enums import EventType, EvidenceSource, Severity
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

BOOT = "11111111-2222-3333-4444-555555555555"
OTHER_BOOT = "77777777-2222-3333-4444-555555555555"
TIME = 1_780_000_000_000
TICKS = 9_007_199_254_740_993


@pytest_asyncio.fixture
async def timeline_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL to a local PostgreSQL fixture")
    admin = create_async_engine(url)
    schema = f"timeline_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    migration = importlib.import_module("migrations.versions.0044_probe_timeline")

    def migrate(conn):
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(), Operations.context(ctx):
            migration.upgrade()

    try:
        async with engine.begin() as conn:
            # public 提供 pgvector 类型，但升级后的同名业务表不能替代每个用例的独立表。
            assert await conn.scalar(text("SELECT current_schema()")) == schema
            await conn.run_sync(models.Base.metadata.create_all, checkfirst=False)
            for table in ("security_event", "source_object"):
                assert await conn.scalar(
                    text("SELECT to_regclass(:name) = to_regclass(:local)"),
                    {"name": table, "local": f"{schema}.{table}"},
                )
        async with engine.connect() as conn:
            await conn.run_sync(migrate)
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def frame(name, *, ms=TIME, device="board", boot=BOOT, source=None, subject=None, payload=None):
    return {
        "msgType": "SECURITY_EVENT",
        "deviceId": device,
        "bootId": boot,
        "processObserverId": "88-1000",
        "eventId": name,
        "deliveryId": hashlib.sha256(name.encode()).hexdigest(),
        "timestampMs": ms,
        "category": "A1_PROCESS",
        "source": source or {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_EXEC"},
        "subject": {"pid": 101, "startTicks": TICKS, "execGen": 1, "bundleName": "app.shared"}
        | (subject or {}),
        "payload": {"remoteIp": "192.0.2.1"} | (payload or {}),
    }


def agent_input(event_id):
    return EvidenceAgentInput(
        event_id=event_id,
        triage_result=TriageResult(
            event_type=EventType.A1_PROCESS,
            severity=Severity.HIGH,
            need_investigation=True,
            decision_summary="Process timeline",
        ),
    )


def test_timeline_identity_requires_observed_parent_pair_and_real_dimensions():
    from app.adapters.ohos_probe.translator import (
        extract_correlation_keys,
        translate_security_event,
    )

    def view(*, subject=None, payload=None, boot=BOOT):
        msg = frame("test", subject=subject, payload=payload, boot=boot)
        event = translate_security_event(msg).event
        return timeline._entry(event, []), extract_correlation_keys(event)[2]

    entry, keys = view(subject={"ppid": 50, "parentStartTicks": TICKS - 1})
    assert entry.process_identity_trusted and entry.ppid == 50
    assert entry.parent_start_ticks == str(TICKS - 1)
    assert entry.source_layer == "KERNEL_NETLINK" and entry.source_domain == "PROC"
    assert "comm" not in keys  # 展示名由包名回退而来，不得重复计作进程名。
    entry, keys = view(subject={"parentStartTicks": 4}, payload={"ppid": 50})
    assert entry.ppid is None and "parent_process" not in keys
    for subject in (
        {"ppid": 50},
        {"ppid": True, "parentStartTicks": 4},
        {"ppid": 101, "parentStartTicks": TICKS},
        {"ppid": 50, "parentStartTicks": TICKS + 1},
    ):
        entry, keys = view(subject=subject)
        assert entry.ppid is entry.parent_start_ticks is None
        assert "parent_process" not in keys
    for extra in (
        {"boot": None},
        {"payload": {"subjectObservation": "fd_candidate"}},
        {"payload": {"processIdentityTiming": "live_lookup"}},
    ):
        entry, keys = view(subject={"ppid": 50, "parentStartTicks": 4}, **extra)
        assert not entry.process_identity_trusted
        assert entry.ppid is entry.parent_start_ticks is None
        assert not {"process_instance", "process_exec", "parent_process"} & keys.keys()


def test_correlation_rejects_other_tenants_and_ambiguous_parent_direction():
    target = dict(
        event_id="a",
        source_tenant_id="ohos",
        device_id="board",
        boot_id=BOOT,
        occurred_at=datetime.now(UTC),
        subject_observation="kernel_event",
        pid=1,
        ppid=2,
        process_start_ticks=TICKS,
        parent_start_ticks=TICKS,
    )
    reciprocal = dict(target, event_id="b", pid=2, ppid=1)
    foreign = dict(target, event_id="foreign", source_tenant_id="elsewhere")
    assert timeline.correlate_device_events(target, [reciprocal, foreign]) == []


@pytest.mark.asyncio
async def test_timeline_filters_before_limit_and_uses_nearest_observations(timeline_db):
    product = "ohos_edr_probe"

    def source(msg):
        return models.SourceObject(
            source_record_id=msg["eventId"],
            source_product=product,
            source_tenant_id="ohos",
            connector_id="board",
            source_kind="alert",
            source_object_id=msg["eventId"],
            raw_payload=msg,
            source_updated_at=datetime.fromtimestamp(msg["timestampMs"] / 1000, tz=UTC),
        )

    def weak(name, dt, *, subject=None, payload=None, boot=BOOT):
        return frame(
            name,
            ms=TIME + dt,
            boot=boot,
            subject={"pid": 200, "bundleName": None} | (subject or {}),
            payload={"remoteIp": None} | (payload or {}),
        )

    async with timeline_db() as db, db.begin():
        db.add(
            models.SourceConnector(
                connector_id="board", source_product=product, display_name="test"
            )
        )
        await db.flush()
        for name, boot in (("anchor", BOOT), ("legacy", None)):
            db.add(
                models.SecurityEvent(
                    event_id=name,
                    event_type="A1_PROCESS",
                    title=name,
                    creation_source_ref=dict(
                        source_kind="alert",
                        source_product=product,
                        source_tenant_id="ohos",
                        connector_id="board",
                        source_object_id=name,
                    ),
                )
            )
            db.add(
                source(
                    frame(
                        name,
                        boot=boot,
                        subject={"comm": "demo", "exePath": "/bin/demo"},
                        payload={"filePath": "/tmp/demo"},
                    )
                )
            )
        db.add(source(frame("legacy-two", boot=None)))
        db.add(source(frame("device-conflict", device="other")))
        db.add_all(
            source(
                weak(
                    f"noise-{i}",
                    300_000 + i,
                    subject={"comm": "other", "bundleName": "other"},
                    payload={"TO_CALL_PKG": "app.shared"},
                )
            )
            for i in range(120)
        )
        db.add_all(
            map(
                source,
                [
                    weak("peer", -1, payload={"PEER_IP": "192.0.2.1"}),
                    weak("bundle", -2, payload={"TO_CALL_PKG": "app.shared"}),
                    weak("exe", -3, subject={"exePath": "/bin/demo"}),
                    weak("file", 4, payload={"file_path": " /tmp/demo "}),
                    weak("comm", 5, subject={"comm": "demo"}),
                    weak("boundary", -600_000, payload={"bundle_name": "app.shared"}),
                ],
            )
        )

    async def read(name="anchor"):
        return await timeline.read_probe_timeline(name, session_factory=timeline_db)

    legacy = await read("legacy")
    assert [entry.source_event_id for entry, _ in legacy.entries] == ["legacy"]
    result = await read()
    assert not result.limited and not result.limit_reasons
    assert [entry.source_event_id for entry, _ in result.entries] == [
        "anchor",
        "peer",
        "bundle",
        "exe",
        "file",
        "comm",
        "boundary",
    ]
    assert [entry.matched_dimensions for entry, _ in result.entries[1:]] == [
        ["remote_ip"],
        ["bundle_name"],
        ["exe_path"],
        ["file_path"],
        ["comm"],
        ["bundle_name"],
    ]
    async with timeline_db() as db, db.begin():
        db.add_all(
            source(weak(f"shared-{i}", 100 + i, subject={"comm": "demo"})) for i in range(80)
        )
    result = await read()
    assert set(result.limit_reasons) == {"context_candidate_limit", "result_limit"}
    assert [entry.source_event_id for entry, _ in result.entries[1:6]] == [
        "peer",
        "bundle",
        "exe",
        "file",
        "comm",
    ]
    async with timeline_db() as db, db.begin():
        db.add_all(source(frame(f"exec-{i}", ms=TIME + i)) for i in range(-30, 31) if i)
    result = await read()
    assert result.limited and "process_candidate_limit" in result.limit_reasons
    assert {entry.source_event_id for entry, _ in result.entries[1:]} == {
        f"exec-{i}" for i in range(-10, 11) if i
    }


@pytest.mark.asyncio
async def test_persisted_timeline_preserves_generation_provenance_and_scope(
    timeline_db, monkeypatch, tmp_path
):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    store = EventContextStore(_MemoryRedis(), timeline_db)
    service = EventService(
        timeline_db, store, degraded_flags=DegradedFlagService(store, timeline_db)
    )
    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=service))
    monkeypatch.setattr(session, "get_session_factory", lambda: timeline_db)
    monkeypatch.setattr(timeline, "get_session_factory", lambda: timeline_db)

    state_path = tmp_path / "session.json"
    gateway = OhosProbeSessionManager(state_path=str(state_path))
    install_probe_hooks(OhosProbeTCPServer(session_manager=gateway))
    await gateway.handle_message({"msgType": "HEARTBEAT", "deviceId": "board"})
    heartbeat_snapshot = state_path.read_bytes()

    certificate = {
        "scope": "installed_hap",
        "source": "bms.install_record",
        "certificateStatus": "digest_confirmed",
        "certificateSha256": "a" * 64,
        "sampledAtMs": TIME,
    }
    inputs = [
        frame("anchor", subject={"ppid": 50, "parentStartTicks": 400}) | {"detection": {"severity": "HIGH"}},
        frame("same-one", ms=TIME + 1, payload={"hapSignature": certificate}),
        frame("same-two", ms=TIME + 2),
        frame("different-exec", subject={"execGen": 2}),
        frame("reused-pid", subject={"startTicks": TICKS + 1}),
        frame("old-observer") | {"processObserverId": "66-500"},
        frame(
            "fd-writer",
            source={"layer": "KERNEL_INOTIFY", "domain": "FILE", "eventName": "FILE_WRITE"},
            payload={"subjectObservation": "fd_candidate"},
        ),
        frame("live-lookup", payload={"processIdentityTiming": "live_lookup"}),
        frame("parent", subject={"pid": 50, "startTicks": 400}),
        frame("child", subject={"pid": 110, "ppid": 101, "parentStartTicks": TICKS}),
        frame("other-boot", boot=OTHER_BOOT),
        frame("legacy-without-boot", boot=None),
        frame("other-device", device="another-board"),
        frame("out-of-window", ms=TIME + 600_001),
    ]
    for msg in inputs:
        result = await gateway.handle_message(msg, conn_token=msg["deviceId"])
        assert result["status"] == "ingested", result
    assert not gateway.get_ingested_events()
    assert state_path.read_bytes() == heartbeat_snapshot

    async with timeline_db() as db, db.begin():
        anchor_id = await db.scalar(
            select(models.SecurityEvent.event_id).where(
                models.SecurityEvent.creation_source_ref["source_object_id"].as_string() == "anchor"
            )
        )
        assert anchor_id and anchor_id != "anchor"
        foreign = frame("other-tenant")
        db.add(
            models.SourceObject(
                source_record_id="other-tenant",
                source_product="ohos_edr_probe",
                source_tenant_id="foreign",
                connector_id="board",
                source_kind="alert",
                source_object_id=foreign["eventId"],
                raw_payload=foreign,
                source_updated_at=datetime.fromtimestamp(TIME / 1000, tz=UTC),
            )
        )

    restarted = OhosProbeSessionManager(state_path=str(state_path))
    install_probe_hooks(OhosProbeTCPServer(session_manager=restarted))
    assert (await restarted.handle_message(inputs[0]))["status"] == "duplicate"
    assert not restarted.get_ingested_events()
    assert state_path.read_bytes() == heartbeat_snapshot
    async with timeline_db() as db:
        assert (
            await db.scalar(select(func.count()).select_from(models.SourceObject))
            == len(inputs) + 1
        )

    view = await get_probe_timeline(anchor_id, Principal(subject="ops"))
    assert view.window_seconds == 600 and not view.limited
    rows = {row.source_event_id: row for row in view.entries}
    assert set(rows) == {
        "anchor",
        "same-one",
        "same-two",
        "different-exec",
        "reused-pid",
        "old-observer",
        "fd-writer",
        "live-lookup",
        "parent",
        "child",
    }
    assert rows["same-one"].relationship == rows["same-two"].relationship == "same_execution"
    assert rows["same-one"].process_start_ticks == str(TICKS)
    assert rows["same-one"].subject_observation == "kernel_event"
    assert rows["same-one"].installation_certificate["runtime_integrity"] == "unverified"
    assert rows["same-one"].executable_integrity is None
    assert (
        rows["different-exec"].relationship == rows["old-observer"].relationship == "same_process"
    )
    assert rows["parent"].relationship == rows["child"].relationship == "parent_child"
    assert rows["child"].ppid == 101 and rows["child"].parent_start_ticks == str(TICKS)
    assert rows["anchor"].ppid == 50 and rows["anchor"].parent_start_ticks == "400"
    assert rows["fd-writer"].subject_observation == "fd_candidate"
    assert rows["fd-writer"].relationship == rows["live-lookup"].relationship == "shared_context"
    assert rows["reused-pid"].relationship == "shared_context"

    worker_factory = async_sessionmaker(timeline_db.kw["bind"], expire_on_commit=False)
    agent = EvidenceAgent(session_factory=worker_factory)
    evidence, success, failures, gaps = await agent._collect_probe_window_evidence(
        agent_input(anchor_id)
    )
    assert success == [EvidenceSource.ENDPOINT.value] and not failures
    # The distinct signal is only a weak context match, not independent process evidence.
    assert [gap.reason for gap in gaps] == ["probe_repeated"]
    assert len(agent._dedup_and_sort(evidence)) == len(rows)
    fd = next(item for item in evidence if item.source_ref.source_object_id == "fd-writer")
    assert fd.confidence <= 0.35
    assert fd.raw_data["result"] == "fd_candidate"
    await agent._persist_evidence(agent._dedup_and_sort(evidence))
    assert not agent.last_persist_error
    async with worker_factory() as db:
        assert await db.scalar(select(func.count()).select_from(models.Evidence)) == len(rows)
        fd_record = await db.get(models.Evidence, fd.evidence_id)
        assert fd_record.raw_data["result"] == "fd_candidate"

    async with timeline_db() as db, db.begin():
        await db.execute(text("SET LOCAL enable_seqscan = off"))
        plan = (
            (
                await db.execute(
                    text("""
            EXPLAIN (COSTS OFF) SELECT source_record_id FROM source_object
            WHERE source_kind = 'alert' AND source_product IN ('ohos_edr_probe', 'ohos_probe')
            AND source_tenant_id = 'ohos' AND connector_id = 'board'
            AND left(coalesce(raw_payload->>'bootId', ''), 37) = :boot
            AND left(raw_payload#>>'{subject,pid}', 11) = '101'
            AND left(raw_payload#>>'{subject,startTicks}', 20) = :ticks
            AND left(raw_payload->>'processObserverId', 32) = '88-1000'
            AND left(raw_payload#>>'{subject,execGen}', 20) = '1'
            ORDER BY source_updated_at DESC, source_record_id DESC LIMIT 21
        """),
                    {"boot": BOOT, "ticks": str(TICKS)},
                )
            )
            .scalars()
            .all()
        )
        assert any("ix_probe_timeline_exec" in line for line in plan), plan

    async with timeline_db() as db, db.begin():
        for number in range(70):
            noisy = frame(
                f"noise-{number}", ms=TIME + 10_000 + number, subject={"pid": 200 + number}
            )
            db.add(
                models.SourceObject(
                    source_record_id=noisy["eventId"],
                    source_product="ohos_edr_probe",
                    source_tenant_id="ohos",
                    connector_id="board",
                    source_kind="alert",
                    source_object_id=noisy["eventId"],
                    raw_payload=noisy,
                    source_updated_at=datetime.fromtimestamp(noisy["timestampMs"] / 1000, tz=UTC),
                )
            )
    saturated = await get_probe_timeline(anchor_id, Principal(subject="ops"))
    assert saturated.limited and len(saturated.entries) == timeline.TIMELINE_LIMIT + 1
    assert set(saturated.limit_reasons) == {"context_candidate_limit", "result_limit"}
    assert {"same-one", "same-two"} <= {row.source_event_id for row in saturated.entries}


@pytest.mark.asyncio
async def test_timeline_timeout_signals_gap_and_api_unavailable(monkeypatch):
    read = AsyncMock(side_effect=TimeoutError)
    monkeypatch.setattr(timeline, "read_probe_timeline", read)
    evidence, success, failures, gaps = await EvidenceAgent()._collect_probe_window_evidence(
        agent_input("missing")
    )
    assert not evidence and not success and failures == [EvidenceSource.ENDPOINT.value]
    assert gaps[0].reason == "probe_timeline_timeout"
    monkeypatch.setattr("app.api.v1.timeline.read_probe_timeline", read)
    with pytest.raises(HTTPException) as raised:
        await get_probe_timeline("missing", Principal(subject="ops"))
    assert raised.value.status_code == 503


@pytest.mark.asyncio
async def test_gateway_bounds_legacy_send_and_receipt_caches_without_evicting_unknown(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.setattr(server, "_COMMAND_CACHE_LIMIT", 2)
    monkeypatch.setattr(server, "_RECEIPT_CACHE_LIMIT", 2)
    manager = OhosProbeSessionManager()
    operation = [{"op": "GET_HOST_ISOLATION", "params": {}}]
    unknown = await manager.send_command(
        device_id="board", command_id="unknown", operations=operation
    )
    assert await manager.expire_commands(timeout_s=0) == [unknown]
    done = await manager.send_command(device_id="board", command_id="done", operations=operation)
    with pytest.raises(ProbeCommandValidationError, match="cache is full"):
        await manager.send_command(device_id="board", command_id="denied", operations=operation)
    done.terminal = True
    await manager.send_command(device_id="board", command_id="next", operations=operation)
    assert [*manager._in_flight_by_command] == ["unknown", "next"]
    for index in range(3):
        result = await manager.handle_message(
            {
                "msgType": "COMMAND_RECEIPT",
                "deviceId": "board",
                "commandId": f"orphan-{index}",
                "allSucceeded": True,
                "results": [],
            }
        )
        assert result["status"] == "orphan"
    assert manager.get_receipt("orphan-0") is None
    assert [receipt.command_id for receipt in manager.get_orphan_receipts()] == [
        "orphan-1",
        "orphan-2",
    ]

@pytest.mark.asyncio
async def test_legacy_secret_redaction_before_postgres_and_timeline(
    timeline_db, monkeypatch, tmp_path
):
    from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event

    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    store = EventContextStore(_MemoryRedis(), timeline_db)
    service = EventService(
        timeline_db, store, degraded_flags=DegradedFlagService(store, timeline_db)
    )
    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=service))
    monkeypatch.setattr(session, "get_session_factory", lambda: timeline_db)
    gateway = OhosProbeSessionManager(state_path=str(tmp_path / "sessions.json"))
    install_probe_hooks(OhosProbeTCPServer(session_manager=gateway))
    marker = "AUDITMARKER"
    url = f"https://demo:{marker}@a.invalid/?api-key={marker}&ok=2#access_token={marker}"
    msg = frame(
        "legacy-secret",
        subject={
            "cmdline": url,
            "execCmdline": f'demo --client-secret="test {marker}"',
            "argv": ["demo", "--clientSecret", marker, f'--api-key="{marker}"'],
            "ancestors": [{"cmdline": url}],
            "tokenId": 123,
        },
        payload={
            "clientSecret": marker,
            "url": url,
            "env": ["API_KEY=" + marker],
            "nested": {"X-API-Key": marker, "url": "https://b.invalid/?next=" + url},
        },
    ) | {"detection": {"severity": "HIGH"}}
    translated = translate_security_event(msg)
    assert marker not in repr(build_source_alert(translated))
    assert marker not in repr(translated)
    assert translated.raw_payload["subject"]["tokenId"] == 123
    assert "ok=2" in translated.raw_payload["payload"]["url"]
    assert marker in msg["subject"]["cmdline"]
    for _ in range(2):
        assert (await gateway.handle_message(msg, conn_token="board"))["status"] in (
            "ingested",
            "duplicate",
        )
    async with timeline_db() as db:
        saved = (await db.scalars(select(models.SecurityEvent))).one()
        source = (await db.scalars(select(models.SourceObject))).one()
        assert marker not in repr(saved.raw_alert_snapshot)
        assert marker not in repr(source.normalized)
        assert "a.invalid" in repr(saved.raw_alert_snapshot)


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse", [False, True])
async def test_signature_order_restart_and_conflicts(timeline_db, monkeypatch, tmp_path, reverse):
    import asyncio

    from app.adapters.ohos_probe.signature_merge import KIND
    from app.services.event_service import _security_event_from_row

    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    store = EventContextStore(_MemoryRedis(), timeline_db)
    service = EventService(
        timeline_db, store, degraded_flags=DegradedFlagService(store, timeline_db)
    )
    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=service))
    monkeypatch.setattr(session, "get_session_factory", lambda: timeline_db)

    async def send(msg):
        gateway = OhosProbeSessionManager(state_path=str(tmp_path / (uuid.uuid4().hex + ".json")))
        install_probe_hooks(OhosProbeTCPServer(session_manager=gateway))
        result = await gateway.handle_message(msg, conn_token="board")
        assert result["status"] in ("ingested", "duplicate"), result

    def signature(key, digest="a", **over):
        cert = {
            "scope": "installed_hap",
            "source": "bms.install_record",
            "certificateStatus": "digest_confirmed",
            "certificateSha256": digest * 64,
            "sampledAtMs": TIME,
        }
        return frame(
            key,
            ms=TIME + 1,
            source=dict(layer="SIGNATURE", domain="CODE_SIGNATURE", eventName="SIGNATURE_EVIDENCE"),
            payload={"sourceEventId": "demo-event", "hapSignature": cert},
            **over,
        )

    original = frame("demo-event") | {"detection": {"severity": "HIGH"}}
    sample = signature("demo-signature")
    for msg in [sample, original] if reverse else [original, sample]:
        await send(msg)
    async with timeline_db() as db:
        event = (await db.scalars(select(models.SecurityEvent))).one()
        assert event.creation_source_ref["source_object_id"] == "demo-event"
        facts = _security_event_from_row(event).attributes["signature_evidence"]
        assert len(facts) == 1 and facts[0]["binding"] == "unbound"
        assert facts[0]["certificate_sha256"] == "a" * 64
        initial = event.raw_alert_snapshot["normalized"]["probe_policy_evidence"]
    await asyncio.gather(
        send(sample), send(signature("parallel-b", "b")), send(signature("parallel-c", "c"))
    )
    await send(signature("no-boot", "d", boot=""))
    await send(signature("other-boot", "e", boot=OTHER_BOOT))
    await send(signature("other-generation", "f", subject={"execGen": 2}))
    await send(signature("other-device", "1", device="other"))
    from app.adapters.ohos_probe.runtime import ingest_probe_event
    from app.adapters.ohos_probe.translator import translate_security_event

    foreign = translate_security_event(signature("foreign-tenant", "2"))
    from dataclasses import replace

    foreign = replace(foreign, source_reference=foreign.source_reference.model_copy(
        update={"source_tenant_id": "other"}
    ))
    await ingest_probe_event(foreign)
    await send(original)
    async with timeline_db() as db:
        event = (await db.scalars(select(models.SecurityEvent))).one()
        assert (
            await db.scalars(select(models.SourceObject))
        ).one().source_product == "ohos_edr_probe"
        saved = event.raw_alert_snapshot["normalized"]
        assert saved["probe_policy_evidence"] == initial
        loaded = await timeline.read_probe_timeline(event.event_id, session_factory=timeline_db)
        assert loaded.entries[0][0].signature_evidence == saved["signature_evidence"]
        assert loaded.entries[0][0].independent_process is False
        evidence = saved["signature_evidence"]
        assert len(evidence) == 3
        assert {x["certificate_sha256"] for x in evidence} == {v * 64 for v in "abc"}
        assert all(x["runtime_integrity"] == "unverified" for x in evidence)
        state = (await db.get(models.ProbeObservation, ("board", KIND))).state
        pending = state["waiting"]
        conflicts = state.get("conflicts") or {}
        assert len(pending) == 1
        assert any(x["tenant"] == "other" for x in pending.values())
        assert len(conflicts) == 3
        assert all(x.get("reason", "").endswith("_conflict") for x in conflicts.values())
