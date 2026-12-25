"""业务复审第三批。隔离库复刻旧冻结字段、普通执行异步补证和真实设备授权路径。"""

import asyncio
import json
import os
import pwd
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from time import time_ns
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from test_ohos_probe_timeline import OTHER_BOOT, TIME, frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe import signature_merge as sig
from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.runtime import install_probe_hooks
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.api.v1 import connectors, create_api_router, deps, events, probe_scope
from app.core.auth import Principal, get_principal
from app.db import models as m
from app.db import session
from app.services import parameter_view
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from app.services.evidence_projection import _row_from_orm
from scripts.repair_probe_parameters import Scope, repair
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

pytestmark = pytest.mark.asyncio
PATH = "/system/bin/test-worker"
MARKER = "fixture-only-marker"


@pytest.fixture
def harness(timeline_db, monkeypatch, tmp_path):
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    store = EventContextStore(_MemoryRedis(), timeline_db)
    service = EventService(
        timeline_db, store, degraded_flags=DegradedFlagService(store, timeline_db)
    )
    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=service))
    monkeypatch.setattr(session, "get_session_factory", lambda: timeline_db)
    monkeypatch.setattr(timeline, "get_session_factory", lambda: timeline_db)

    async def send(msg):
        manager = OhosProbeSessionManager(state_path=str(tmp_path / (uuid.uuid4().hex + ".json")))
        gateway = OhosProbeTCPServer(session_manager=manager)
        install_probe_hooks(gateway)
        assert gateway.on_signature_sweep is sig.sweep_signatures
        result = await manager.handle_message(msg, conn_token="board")
        assert result["status"] in ("ingested", "duplicate"), result

    def api():
        identity = Principal(subject="analyst3", roles=["analyst"], tenant_id="ohos")
        app = FastAPI()
        app.include_router(create_api_router(include_chat=False), prefix="/api/v1")
        app.dependency_overrides[get_principal] = lambda: identity
        app.dependency_overrides[deps._get_session_factory] = lambda: timeline_db
        app.dependency_overrides[events.get_event_service] = lambda: service
        monkeypatch.setattr(probe_scope, "get_principal", AsyncMock(return_value=identity))
        monkeypatch.setattr(probe_scope, "get_session_factory", lambda: timeline_db)
        monkeypatch.setattr(connectors, "get_session_factory", lambda: timeline_db)
        monkeypatch.setattr(events, "_try_get_session_factory", lambda: timeline_db)
        monkeypatch.setattr(deps, "_get_session_factory", lambda: timeline_db)
        config = tmp_path / "policy.json"
        monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(config))

        def grant(devices):
            operator = pwd.getpwuid(os.geteuid()).pw_name
            config.write_text(
                json.dumps(
                    {
                        "tenant_id": "ohos",
                        "devices": ["board", "other"],
                        "subjects": {
                            "analyst3": {"read": devices},
                            operator: {"read": devices, "ops": True},
                        },
                    }
                )
            )

        grant(["board"])
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
        ), grant

    return send, api, store


def original(name="exec", **kwargs):
    return frame(name, subject={"exePath": PATH}, **kwargs) | {"detection": {"severity": "LOW"}}


def sample(name="signature", source="exec", *, stamp=TIME + 1, subject=None, extra=None, **kwargs):
    return frame(
        name,
        ms=stamp,
        subject={"exePath": PATH, **(subject or {})},
        source={
            "layer": "SIGNATURE",
            "domain": "CODE_SIGNATURE",
            "eventName": "SIGNATURE_EVIDENCE",
        },
        payload={
            "sourceEventId": source,
            "executableIntegrity": {
                "scope": "executable_path",
                "source": "kernel.statx",
                "fsVerity": "not_enabled",
                "sampledAtMs": stamp,
            },
            **(extra or {}),
        },
        **kwargs,
    )


@pytest.mark.parametrize("reverse", [True, False])
async def test_no_alert_signature_authorized_timeline(timeline_db, harness, reverse):
    send, api, _ = harness
    order = [original(), sample()]
    for msg in order[::-1] if reverse else order:
        await send(msg)
        await timeline_db.kw["bind"].dispose()
    await asyncio.gather(send(sample()), send(sample("replay")), send(original()))
    async with timeline_db() as db:
        source = (await db.scalars(select(m.SourceObject))).one()
        record_id = source.source_record_id
        assert not await db.scalar(select(m.SecurityEvent))
        archive = (await db.scalars(select(m.ProbeSignatureArchive))).one()
        assert len(archive.evidence) == 1
        fact = archive.evidence[0]
        assert fact["sourceRevision"] == 1 and fact["sourceRecordId"] == record_id
        assert fact["binding"] == "path_observation" and fact["fs_verity"] == "not_enabled"
        assert "signature_evidence" not in source.normalized
    await send(original("anchor", ms=TIME + 2) | {"detection": {"severity": "HIGH"}})
    async with timeline_db() as db:
        alert = (await db.scalars(select(m.SecurityEvent))).one()
        linked = await timeline.read_probe_timeline(alert.event_id, session_factory=timeline_db)
        assert next(
            e for e, _ in linked.entries if e.source_event_id == "exec"
        ).signature_evidence == [fact]
    client, grant = api()
    async with client:
        url = f"source-records/{record_id}/probe-timeline"
        resp = await client.get(url)
        assert resp.status_code == 200
        assert resp.json()["entries"][0]["signature_evidence"] == [fact]
        grant(["other"])
        assert (await client.get(url)).status_code == 404


async def test_revisions_and_identity_conflicts(timeline_db, harness):
    send, _, _ = harness
    await send(original(payload={"fileObjectId": "dev:inode:a"}))
    await send(sample(stamp=TIME + 30))
    for item in (
        sample("boot", boot=OTHER_BOOT),
        sample("pid", subject={"pid": 404}),
        sample("gen", subject={"execGen": 2}),
        sample("observer") | {"processObserverId": "89-1"},
        sample("object", stamp=TIME + 22, extra={"fileObjectId": "dev:inode:b"}),
        sample("path", subject={"exePath": "/system/bin/other"}),
        sample("other", device="other"),
    ):
        await send(item)
    foreign = translate_security_event(sample("foreign"))
    foreign = replace(
        foreign,
        source_reference=foreign.source_reference.model_copy(
            update={"source_tenant_id": "another"}
        ),
    )
    await sig.reconcile_signatures(foreign, timeline_db)
    async with timeline_db() as db, db.begin():
        source = (await db.scalars(select(m.SourceObject))).one()
        record_id = source.source_record_id
        revision = build_source_alert(translate_security_event(original(ms=TIME + 20)))
        source.current_state_version = 2
        source.current_source_updated_at = datetime.fromtimestamp((TIME + 20) / 1000, UTC)
        source.normalized = revision.normalized
        state = (await db.get(m.ProbeObservation, ("board", sig.KIND))).state
        pending = state["waiting"]
        conflicts = state.get("conflicts", {})
        assert sum(x.get("reason", "").endswith("conflict") for x in conflicts.values()) == 6
        assert len(pending) == 1
        assert (await db.get(m.ProbeObservation, ("other", sig.KIND))).state["waiting"]
    await send(sample("delayed"))
    await send(sample("replay-of-revision-one", stamp=TIME + 30))
    before = await timeline.read_source_timeline(record_id, session_factory=timeline_db)
    assert before.entries[0][0].signature_evidence == []
    await send(sample("fresh", stamp=TIME + 21))
    await send(sample("retry", stamp=TIME + 21))
    after = await timeline.read_source_timeline(record_id, session_factory=timeline_db)
    assert [x["sampleId"] for x in after.entries[0][0].signature_evidence] == ["fresh"]
    async with timeline_db() as db:
        rows = list(await db.scalars(select(m.ProbeSignatureArchive)))
        assert {row.source_revision: len(row.evidence) for row in rows} == {1: 1, 2: 1}
        assert not await db.scalar(select(m.SecurityEvent))


async def test_existing_waiting_restart_and_above_limit(timeline_db, harness):
    send, _, _ = harness
    await send(original("exec0"))
    now = time_ns() // 1000000
    waiting = {}
    async with timeline_db() as db, db.begin():
        seed = (await db.scalars(select(m.SourceObject))).one()
        # 复刻旧库的 128 个有效等待项，累计缺口计数不能因后续恢复而清零。
        for n in range(204):
            key = f"exec{n}"
            if n:
                db.add(
                    m.SourceObject(
                        source_record_id=f"record{n}",
                        source_product=seed.source_product,
                        source_tenant_id=seed.source_tenant_id,
                        connector_id="board",
                        source_kind="alert",
                        source_object_id=key,
                        raw_payload=original(key),
                        source_updated_at=seed.source_updated_at,
                    )
                )
            if n < 128:
                item = sig._sample(translate_security_event(sample(f"sample{n}", key)))
                waiting[item["key"]] = dict(item, received=now)
        db.add(
            m.ProbeObservation(
                device_id="board", kind=sig.KIND, state={"waiting": waiting, "dropped": 76}
            )
        )
    await timeline_db.kw["bind"].dispose()
    for n in range(128, 204):
        await send(sample(f"sample{n}", f"exec{n}"))
    cursor = None
    for _ in range(32):
        cursor = await sig.sweep_signatures(cursor, session_factory=timeline_db)
    async with timeline_db() as db:
        state = (await db.get(m.ProbeObservation, ("board", sig.KIND))).state
        assert state["waiting"] == {} and state["dropped"] == 76
        assert await db.scalar(select(func.count()).select_from(m.ProbeSignatureArchive)) == 204
        assert not await db.scalar(select(m.SecurityEvent))
    print("ARCHIVE_RECOVERY_PASS old=128 additional=76 waiting=0 old_gap=76 new_gap=0 alerts=0")


async def test_legacy_frozen_parameter_with_journal_read_export_and_repair(timeline_db, harness):
    send, api, store = harness
    body = frame(
        "old-param",
        source={
            "eventName": parameter_view.PARAMETER,
            "domain": "PERSIST",
            "layer": "SYSPARA_WATCHER",
        },
        subject={"pid": 819, "comm": "param_service"},
        payload={"paramKey": "persist.hdc.mode", "paramValue": MARKER},
    ) | {
        "aggKey": "A5:PARAM:persist.hdc.mode=" + MARKER,
        "category": "A5_PERSISTENCE",
        "detection": {"severity": "HIGH", "detail": MARKER},
    }
    await send(body)
    async with timeline_db() as db, db.begin():
        source = (await db.scalars(select(m.SourceObject))).one()
        event = (await db.scalars(select(m.SecurityEvent))).one()
        assert MARKER not in repr((source.raw_payload, source.normalized, event.raw_alert_snapshot))
        event_id = event.event_id
        source_id = source.source_record_id
        old = {
            **source.normalized,
            "agg_key": body["aggKey"],
            "pid": 819,
            "comm": "param_service",
            "process_name": "param_service",
            "title": MARKER,
            "description": MARKER,
            "attributes": {"raw_alert_snapshot": body, "pid": 819, "paramValue": MARKER},
            "risk_score": 74,
        }
        frozen = {"normalized": old, "severity": "high", "debug": MARKER}
        snapshot = {
            "creation_source_ref": event.creation_source_ref,
            "raw_alert_snapshot": frozen,
            "normalized": old,
            "description": MARKER,
        }
        source.normalized, source.raw_payload = old, body
        source.raw_payload_hash = "b" * 64
        event.raw_alert_snapshot, event.title, event.description = frozen, MARKER, MARKER
        status = (event.status, event.final_verdict, event.severity)
        db.add(
            m.Report(
                report_id="legacy",
                event_id=event_id,
                title=MARKER,
                summary=body["aggKey"],
                sections=[
                    {
                        "key": "summary",
                        "title": "摘要",
                        "content": "参数 " + MARKER,
                        "data": {"old": old, "paramValue": MARKER},
                    }
                ],
            )
        )
        assert MARKER not in repr(_row_from_orm(source, None, None).record)
    await store.set(event_id, "source_snapshot", snapshot)
    read = await store.get(event_id, "source_snapshot")
    assert read["normalized"]["risk_score"] == 74
    assert read["normalized"]["parameter_observer_pid"] == 819 and "pid" not in read["normalized"]
    assert parameter_view.safe_snapshot(read) == read
    assert MARKER not in repr((read, await store.get_versioned_field(event_id, "source_snapshot")))
    client, grant = api()
    now = datetime.now(UTC)
    scope = Scope(
        tenant="ohos",
        device="board",
        since=now - timedelta(hours=1),
        until=now + timedelta(hours=1),
    )
    async with client:
        urls = [
            f"events/{event_id}",
            f"events/{event_id}/probe-timeline",
            f"events/{event_id}/report",
            f"source-records/{source_id}",
            f"source-records/{source_id}/probe-timeline",
        ]
        for url in urls + ["events", "events/alert-groups"]:
            resp = await client.get(url)
            assert resp.status_code == 200, (url, resp.status_code)
            assert MARKER not in resp.text and "param_service" not in resp.text
            if url.endswith("probe-timeline"):
                assert resp.json()["entries"][0]["pid"] is None
            if url == urls[0]:
                assert "pid" not in resp.json()["event"]["attributes"]
        preview = await repair(timeline_db, scope)
        assert preview["changes"] == 1 and not preview["applied"]
        with pytest.raises(PermissionError):
            await repair(timeline_db, scope.model_copy(update={"tenant": "foreign"}))
        with pytest.raises(PermissionError):
            await repair(timeline_db, scope.model_copy(update={"device": "other"}))
        await store.set(event_id, "source_snapshot", snapshot)
        with pytest.raises(ValueError, match="预览"):
            await repair(timeline_db, scope, preview["digest"])
        approved = await repair(timeline_db, scope)
        assert (await repair(timeline_db, scope, approved["digest"]))["applied"]
        assert (await repair(timeline_db, scope))["changes"] == 0
        assert MARKER not in repr(await store.get(event_id, "source_snapshot"))
        grant(["other"])
        with pytest.raises(PermissionError):
            await repair(timeline_db, scope)
        for url in urls:
            resp = await client.get(url)
            assert resp.status_code == 404 and MARKER not in resp.text
    async with timeline_db() as db:
        event = await db.get(m.SecurityEvent, event_id)
        assert event.raw_alert_snapshot == frozen and status == (
            event.status,
            event.final_verdict,
            event.severity,
        )
        source = await db.get(m.SourceObject, source_id)
        assert source.raw_payload == body and source.raw_payload_hash == "b" * 64
        audits = list(
            await db.scalars(
                select(m.EventAuditLog.reason).where(
                    m.EventAuditLog.reason.like("parameter_projection%")
                )
            )
        )
        assert len(audits) == 1 and MARKER not in repr(audits)
        versions = list(
            await db.scalars(
                select(m.EventContextJournal.value)
                .where(
                    m.EventContextJournal.event_id == event_id,
                    m.EventContextJournal.field_name == "source_snapshot",
                )
                .order_by(m.EventContextJournal.version)
            )
        )
        assert MARKER in repr(versions[-2]) and MARKER not in repr(versions[-1])
    print("PARAMETER_REPAIR_PASS archived=1 leaked=0 actor=unknown revoked=404")


async def test_parameter_replay_counts(timeline_db, harness):
    """重建报告记录的字段形状和分布，不拷贝板上参数。"""
    from types import SimpleNamespace

    from app.services.behavior_observation_service import row_to_behavior_observation
    from app.services.event_service import _security_event_from_row

    send, _, _ = harness
    await send(
        frame(
            "param-seed",
            source={
                "eventName": parameter_view.PARAMETER,
                "domain": "PERSIST",
                "layer": "SYSPARA_WATCHER",
            },
            payload={"paramKey": "persist.hdc.mode"},
        )
        | {"category": "A5_PERSISTENCE", "detection": {"severity": "HIGH"}}
    )
    async with timeline_db() as db:
        seed = (await db.scalars(select(m.SecurityEvent))).one()
        observation = (await db.scalars(select(m.BehaviorObservation))).one()
        for index in range(59):
            value = f"{MARKER}-{index}" if index < 54 else ""
            attrs = {
                "source_event_name": parameter_view.PARAMETER,
                "pid": 819,
                "comm": "param_service",
                "agg_key": "A5:PARAM:persist.hdc.mode=" + value,
                "paramValue": value,
                "attributes": {"paramValue": value, "pid": 819, "process_name": "param_service"},
            }
            row = SimpleNamespace(**vars(seed))
            row.raw_alert_snapshot = {"normalized": attrs}
            view = _security_event_from_row(row)
            assert "pid" not in view.attributes and not view.entities.processes
            assert view.entities.hosts[0].hostname == "board"
            assert (
                MARKER not in view.model_dump_json()
                and "A5:PARAM:persist." not in view.model_dump_json()
            )
            if index < 47:
                history = SimpleNamespace(**vars(observation))
                history.normalized_attributes = attrs
                history.entity_refs = [
                    {"entity_type": "process", "entity_id": "819", "role": "subject"}
                ]
                result = row_to_behavior_observation(history)
                assert not result.entity_refs and "pid" not in result.normalized_attributes
                assert MARKER not in result.model_dump_json()
    print("PARAMETER_SHAPES_PASS frozen=59 nonempty=54 observations=47 leaked=0 actors=0")


async def test_signature_bounds_and_expiry(timeline_db, harness, caplog):
    send, _, _ = harness
    now = time_ns() // 1000000
    waiting = {}
    for n in range(sig.MAX_WAITING):
        fact = sig._sample(translate_security_event(sample(f"pending{n}", f"missing{n}")))
        waiting[fact["key"]] = dict(fact, received=now + n)
    async with timeline_db() as db, db.begin():
        db.add(m.ProbeObservation(device_id="board", kind=sig.KIND, state={"waiting": waiting}))
    await send(sample("excess", "other-source"))
    async with timeline_db() as db, db.begin():
        row = await db.get(m.ProbeObservation, ("board", sig.KIND))
        assert row.state["dropped"] == 1 and len(row.state["waiting"]) == sig.MAX_WAITING
        assert "COLLECTOR_GAP source=SIGNATURE" in caplog.text
        await sig._process(db, "board", now + sig.MAX_WAIT_MS + 100000)
        assert row.state["dropped"] == sig.MAX_WAITING + 1 and not row.state["waiting"]
    await send(original())
    for n in range(33):
        await send(sample(f"fact{n}", stamp=TIME + 1 + n))
    async with timeline_db() as db:
        archive = (await db.scalars(select(m.ProbeSignatureArchive))).one()
        assert len(archive.evidence) == 32
        row = await db.get(m.ProbeObservation, ("board", sig.KIND))
        assert not row.state["waiting"]
        assert [v["reason"] for v in row.state["conflicts"].values()] == ["evidence_full"]
