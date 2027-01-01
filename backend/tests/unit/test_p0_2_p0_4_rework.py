"""P0-2/P0-4 回归夹具，不依赖板卡或探针进程。"""

import asyncio
import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from importlib import import_module
from random import Random
from types import SimpleNamespace

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import HTTPException
from sqlalchemy import func, select

from app.api.v1 import incidents
from app.db import models as m
from app.models.enums import Severity
from app.services import (
    correlation_worker,
    cross_domain_case,
    event_service,
    incident_work,
    probe_incident_assembler,
)
from app.services.repair_investigations import repair_page
from tests.unit import test_ordered_evidence as signed
from tests.unit import test_probe_chain_verdict as host
from tests.unit import test_receipt_consensus as receipt
from tests.unit import test_soc_operations as ops
from tests.unit.test_p1_4_incidents import _obs


class _Session:
    def __init__(self, row):
        self.row = row
        self.added = []

    async def get(self, *_args, **_kwargs):
        return self.row

    def add(self, value):
        self.added.append(value)

    async def flush(self):
        return None

    async def refresh(self, _row):
        return None


@pytest.mark.asyncio
async def test_same_risk_refresh_does_not_advance_evidence_version(monkeypatch):
    row = SimpleNamespace(
        event_id="evt-risk",
        risk_score=95,
        severity="high",
        confidence=0.99,
        event_context_snapshot={"risk_assessment": {"mode": "full"}},
        row_version=7,
        status="new",
    )
    monkeypatch.setattr(event_service, "_security_event_from_row", lambda value: value)
    monkeypatch.setattr(event_service, "event_summary_from_security_event", lambda value: value)
    db = _Session(row)

    first = await event_service.EventService._apply_risk_fields_in_session(
        None,
        db,
        "evt-risk",
        risk_score=95,
        severity=Severity.HIGH,
        confidence=0.99,
    )
    assert row.row_version == 7 and not db.added
    assert first[0] == 95

    await event_service.EventService._apply_risk_fields_in_session(
        None,
        db,
        "evt-risk",
        risk_score=90,
        severity=Severity.HIGH,
        confidence=0.99,
    )
    assert row.row_version == 8
    await event_service.EventService._apply_risk_fields_in_session(
        None,
        db,
        "evt-risk",
        risk_score=90,
        severity=Severity.HIGH,
        confidence=0.99,
    )
    assert row.row_version == 8 and len(db.added) == 1


def test_background_transfer_and_explanation_changes_are_out_of_band():
    assert cross_domain_case._passive(
        SimpleNamespace(
            action="egress_review",
            normalized_attributes={"review_reason": "minimal_volume"},
        )
    )
    assert cross_domain_case._passive(
        SimpleNamespace(
            action="egress",
            normalized_attributes={"upload_bytes": 2, "destination_trust": "trusted"},
        )
    )
    stable = dict(
        candidate_ids=["candidate"],
        identity_scope={"trusted_device_fingerprint": "device"},
        risk_score=90,
        risk_level="high",
        risk_reasons=["sequence"],
        sequence_ids=["sequence"],
        sequence_hashes=["hash"],
        observation_ids=["a", "b"],
        source_object_ids=["source-a"],
        title="案件",
        first_seen=datetime(2026, 1, 1, tzinfo=UTC),
        last_seen=datetime(2026, 1, 1, 0, 1, tzinfo=UTC),
    )
    existing = SimpleNamespace(
        **stable, baseline_state={"read_samples": 1}, timeline=[{"source_id": "a"}]
    )
    body = {**stable, "baseline_state": {"read_samples": 2}, "timeline": [{"source_id": "a"}]}
    assert cross_domain_case._background_only_change(existing, body)


def _fact(kind, at, *, attempt=False):
    common = dict(
        tenant="tenant",
        device="device",
        kind=kind,
        path="/data/local/tmp/payload",
        observed_at=at,
        missing_time=False,
        boot_id="11111111-2222-3333-4444-555555555555",
        pid=101,
        ticks=900,
        exec_gen=1,
        subject_observation="kernel_event" if kind != "exec" else "proc_snapshot",
        timing="",
        observer="observer-1",
        object="12:1",
        stamp="25:10:3",
        changed="11:9",
        origin="kernel_object" if kind != "exec" else "proc_exe_snapshot",
        sha="",
        bound_digest=False,
        attempt=attempt,
        denial="exec_attempt_only" if attempt else "",
        connection="conn-1" if kind == "connect" else "",
        endpoint=("TCP", "127.0.0.1", 1000, "8.8.8.8", 443, None, None, None),
        direction="outbound",
        remote="8.8.8.8",
        connection_stage="established" if kind == "connect" else "unknown",
        initial=None,
        independent=False,
        mode=None,
        mask=None,
        layer="KERNEL_NETLINK",
        attribute_verified=False,
        rename_paired=False,
        move_id=None,
        from_path="",
        source_object_id=f"source-{kind}-{int(at.timestamp())}",
        action=kind,
        observation_id=f"{kind}-{int(at.timestamp() * 1000)}",
    )
    return common


def test_host_cases_are_stable_when_a_failed_attempt_arrives_late():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    facts = [
        _fact("write", start),
        _fact("exec", start + timedelta(seconds=1)),
        _fact("connect", start + timedelta(seconds=2)),
    ]
    baseline = probe_incident_assembler._cases(facts, full=True)
    late_failed_write = _fact("write", start + timedelta(milliseconds=500), attempt=True)
    with_noise = probe_incident_assembler._cases([*facts, late_failed_write], full=True)
    assert len(baseline) == len(with_noise) == 1
    assert baseline[0]["identity_key"] == with_noise[0]["identity_key"]
    assert baseline[0]["observation_ids"] == with_noise[0]["observation_ids"]


timeline_db = host.timeline_db
harness = host.harness
audit_db = signed.audit_db


async def act(db, actor, item, op, **data):
    return await incidents.update_work(
        item["incident_id"],
        incident_work.Decision(
            operation=op,
            reason="核对当前主证据及审批结果",
            publication_version=item["publication_version"],
            revision=item["work"]["revision"],
            **data,
        ),
        actor,
        db,
    )


async def alert(db, actor):
    page = await incidents.list_incidents(actor, db, priority=True, event_id="event-sample")
    assert len(page.alerts) == 1
    return page.alerts[0]


async def prepare(db, tmp_path, monkeypatch):
    reader, successor, third, denied = ops.policy(tmp_path, monkeypatch, device=receipt.d.DEVICE)
    manager, _ = receipt.gateway(db, tmp_path, monkeypatch)
    await receipt.prepare(db, "sample", "ISOLATE_HOST")
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        event.risk_score, event.confidence = 95, 0.99
    await act(db, reader, await alert(db, reader), "claim")
    await act(
        db,
        reader,
        await alert(db, reader),
        "review",
        outcome="response_required",
        command_id="cmd-sample",
    )
    return reader, successor, third, denied, manager


async def test_100_refresh_reassign_and_resolve_once(timeline_db, tmp_path, monkeypatch):
    db = timeline_db
    reader, successor, _, denied, manager = await prepare(db, tmp_path, monkeypatch)
    original = await alert(db, reader)
    async with db() as session, session.begin():
        service = event_service.EventService(db, None, degraded_flags=None)
        for _ in range(100):
            await service._apply_risk_fields_in_session(
                session, "event-sample", risk_score=95, severity=Severity.CRITICAL, confidence=0.99
            )
        event = await session.get(m.SecurityEvent, "event-sample")
        assert event.row_version == 1
        event.row_version += 1
    await db.kw["bind"].dispose()
    refreshed = await alert(db, reader)
    assert (
        refreshed["work"] == original["work"]
        and refreshed["publication_version"] == original["publication_version"]
    )
    for op, kw, code in [
        ("resolve", {}, 409),
        ("review", dict(outcome="no_action"), 409),
        ("review", {}, 422),
    ]:
        with pytest.raises(HTTPException) as e:
            await act(db, reader, refreshed, op, **kw)
        assert e.value.status_code == code
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        event.raw_alert_snapshot = {"changed": True}
    changed = await alert(db, reader)
    assert changed["work"]["state"] == "reopened" and changed["work"]["response_required"]
    assert changed["work"]["pending_commands"][0]["command_id"] == "cmd-sample"
    await act(db, reader, changed, "escalate", assignee="next")
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        event.raw_alert_snapshot = {"changed": 2}
    queued = await alert(db, reader)
    assert queued["work"]["state"] == "escalated" and queued["work"]["assignee"] == "next"
    with pytest.raises(HTTPException) as e:
        await act(db, reader, queued, "claim")
    assert e.value.status_code == 409
    await act(db, successor, await alert(db, successor), "claim")
    assigned = await alert(db, successor)
    for person in (successor, denied):
        with pytest.raises(HTTPException) as e:
            await act(db, person, assigned, "review", outcome="risk_accepted")
        assert e.value.status_code in (403, 404, 409)
    await act(
        db, successor, assigned, "review", outcome="response_required", command_id="cmd-sample"
    )
    reviewed = await alert(db, successor)
    with pytest.raises(HTTPException) as e:
        await act(db, successor, reviewed, "resolve")
    assert e.value.status_code == 409
    now = datetime.now(UTC)
    stamp = int(now.timestamp() * 1000) - 10000
    record = ops.server.DeviceSessionRecord(
        device_id=receipt.d.DEVICE, connected=True, heartbeat_received_at=now
    )
    record.disposition_json = dict(
        latestReadbacks=dict(
            network=dict(commandId="cmd-sample", state="isolated", checkedAtMs=stamp + 1000)
        ),
        operationCapabilities=receipt.caps(stamp + 8000),
    )
    monkeypatch.setattr(manager, "get_session", lambda _: record)
    monkeypatch.setattr(manager, "writable_connection", lambda _: object())
    async with db() as session, session.begin():
        box = await session.get(m.DispositionOutbox, "sample")
        box.probe_dispatch_state, box.latest_writeback_status = "settled", "confirmed"
        session.add(
            ops.delivery(0, ops.receipt("cmd-sample", receipt.d.DEVICE, "event-sample", stamp), now)
        )
    results = await asyncio.gather(
        *(act(db, successor, reviewed, "resolve") for _ in range(2)), return_exceptions=True
    )
    assert sorted(r.status_code if isinstance(r, HTTPException) else 200 for r in results) == [
        200,
        409,
    ]
    assert (await alert(db, successor))["work"]["state"] == "resolved"
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        event.severity = "high"
    fresh = await alert(db, successor)
    assert fresh["work"]["state"] == "reopened" and not fresh["work"]["response_required"]
    with pytest.raises(HTTPException) as missing_outcome:
        await act(db, successor, fresh, "review")
    assert missing_outcome.value.status_code == 422
    async with db() as session, session.begin():
        session.add(
            m.IncidentWorkLog(
                source_tenant_id=successor.tenant_id,
                incident_id=fresh["incident_id"],
                publication_version=fresh["publication_version"],
                revision=fresh["work"]["revision"] + 1,
                actor=successor.subject,
                owner=successor.subject,
                state="reviewed",
                operation="review",
                reason="历史无结论复核记录",
                details={"outcome": "legacy"},
                created_at=datetime.now(UTC),
            )
        )
    with pytest.raises(HTTPException) as e:
        await act(db, successor, await alert(db, successor), "resolve")
    assert e.value.status_code == 409


async def test_merge_withdraw_and_independent_waiver(timeline_db, tmp_path, monkeypatch):
    db = timeline_db
    reader, successor, *_ = await prepare(db, tmp_path, monkeypatch)
    async with db() as session, session.begin():
        for n, kind in enumerate(("write", "exec", "connect")):
            obs = _obs("merge-" + kind, kind, "/data/local/tmp/merge", n, remote="192.0.2.2")
            obs.connector_id = receipt.d.DEVICE
            obs.source_product, obs.source_tenant_id = "ohos_edr_probe", "ohos"
            if kind == "exec":
                obs.source_object_id = "event-sample"
            session.add(obs)
    await probe_incident_assembler.assemble_probe_incidents(db)
    page = await incidents.list_incidents(reader, db, priority=True)
    assert not page.alerts and len(page.queue_order) == 1
    case = page.incidents[0].model_dump()
    assert case["work"]["response_required"] and case["work"]["owner"] == "reader"
    with pytest.raises(HTTPException) as e:
        await act(db, reader, case, "review", outcome="no_action")
    assert e.value.status_code == 409
    async with db() as session, session.begin():
        obs = await session.get(m.BehaviorObservation, "merge-exec")
        obs.normalized_attributes = {**obs.normalized_attributes, "success": False}
    await probe_incident_assembler.assemble_probe_incidents(db)
    current = await alert(db, reader)
    assert current["work"]["response_required"]
    path = tmp_path / "policy.json"
    rules = json.loads(path.read_text())
    for name in ("reader", "next"):
        rules["subjects"][name]["respond"] = [receipt.d.DEVICE]
    rules["independent_review"] = True
    path.write_text(json.dumps(rules))
    for actor, ref, status in ((reader, "event-sample", 403), (successor, "other", 409)):
        with pytest.raises(HTTPException) as e:
            await act(db, actor, current, "waive", command_id="cmd-sample", evidence_ref=ref)
        assert e.value.status_code == status
    await act(db, successor, current, "waive", command_id="cmd-sample", evidence_ref="event-sample")
    changed = await alert(db, reader)
    assert not changed["work"]["response_required"] and changed["work"]["state"] == "reopened"
    assert changed["work"]["history"][0]["details"]["waived"]["approval_cycle"] == 1


@pytest.mark.parametrize("legacy", ["no_action", "different_approval", "fulfilled", "legacy"])
async def test_migration_unfulfilled_closure_preview_and_repair(
    timeline_db, tmp_path, monkeypatch, legacy
):
    db = timeline_db
    reader, *_ = await prepare(db, tmp_path, monkeypatch)
    cid = "alert-event-sample"
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        ver = event.investigation_version
        event.row_version = ver + 1
        review = await session.get(m.IncidentWorkLog, ("ohos", cid, ver, 2))
        details = {"outcome": "no_action"}
        if legacy in ("different_approval", "fulfilled"):
            proof = {**review.details["response"], "effective": True}
            if legacy == "different_approval":
                proof["approval_cycle"] += 1
            details = {"outcome": "response_required", "response": proof}
        if legacy == "legacy":
            review.details = {"outcome": "legacy"}
            details = {"outcome": "legacy"}
        session.add(
            m.IncidentWorkLog(
                source_tenant_id="ohos",
                incident_id=cid,
                publication_version=ver + 1,
                revision=1,
                actor="reader",
                owner="reader",
                operation="resolve",
                state="resolved",
                reason="旧系统误判办结",
                details=details,
            )
        )

    def migrate(conn):
        release = import_module("migrations.versions.0075_investigation")
        with Operations.context(MigrationContext.configure(conn)):
            release.downgrade()
            release.upgrade()

    async with db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    await db.kw["bind"].dispose()
    pending = legacy not in ("fulfilled", "legacy")
    assert (await alert(db, reader))["work"]["response_required"] == pending
    if legacy == "fulfilled":
        assert not (await repair_page(db, "ohos", "work", apply=True))["affected"]
        assert (await alert(db, reader))["work"]["state"] == "resolved"
        return
    expected = [
        dict(incident_id=cid, reason="unfulfilled_response" if pending else "legacy_outcome")
    ]
    assert (await repair_page(db, "ohos", "work"))["affected"] == expected
    assert (await alert(db, reader))["work"]["revision"] == 1
    assert (await repair_page(db, "ohos", "work", apply=True))["affected"] == expected
    assert not (await repair_page(db, "ohos", "work", apply=True))["affected"]
    current = await alert(db, reader)
    assert current["work"]["revision"] == 2 and current["work"]["response_required"] == pending
    assert current["work"]["state"] == "reopened"
    if pending:
        with pytest.raises(HTTPException):
            await act(db, reader, current, "review", outcome="no_action")


async def test_background_stats_and_real_counterevidence(audit_db, tmp_path, monkeypatch):
    db = audit_db
    actor, *_ = ops.policy(tmp_path, monkeypatch, "lab", "A")
    for label, when in (("login", 0), ("read", 2), ("upload", 4)):
        await signed.send(db, label, when)
    await signed.sessions.drain(db)
    original = (await incidents.list_incidents(actor, db, priority=True)).cross_domain[0]
    cid = original["incident_id"]

    async def detail():
        return await incidents.get_cross_domain_incident(cid, actor, db)

    for op, options in (("claim", {}), ("review", dict(outcome="risk_accepted")), ("resolve", {})):
        await act(db, actor, await detail(), op, **options)
    first = await detail()
    for i in range(40):
        await signed.send(db, "u-partial-" + str(i), -2000 + i, result="partial", upload_bytes=0)
    await signed.send(
        db, "u-small", -2100, upload_bytes=2, destination_trust="trusted", destination="known"
    )
    await signed.send(db, "r-history", -60000, quantity=10, instance="old")
    await signed.sessions.drain(db)
    await db.kw["bind"].dispose()
    await cross_domain_case.assemble_cross_domain(db)
    after = await detail()
    assert after["background"]["total"] == 41
    assert after["baseline_state"]["read_samples"] == 1
    assert (after["work"], after["timeline"], after["publication_version"]) == (
        first["work"],
        first["timeline"],
        1,
    )
    assert not (await repair_page(db, "lab", "cross"))["affected"]
    # 模拟旧版将相同计分证据的解释字段当成新案。仅在能证明同一判定时恢复人工结论。
    async with db() as session, session.begin():
        row = await session.get(m.CrossDomainIncident, cid)
        row.baseline_state = first["baseline_state"]
        await host.incident_publication.archive_cross(session, row, 2, "replaced")
        row.work_owner = actor.subject
        row.publication_version = 2
        row.baseline_state = after["baseline_state"]
    assert (await detail())["work"]["state"] == "reopened"
    assert (await repair_page(db, "lab", "work", apply=True))["affected"][0][
        "reason"
    ] == "background_only"
    assert (await detail())["work"]["state"] == "resolved"
    await signed.send(db, "read", 2, version=2, quantity=51000)
    await signed.sessions.drain(db)
    corrected = await detail()
    assert (
        corrected["risk_score"] == first["risk_score"] and corrected["work"]["state"] == "reopened"
    )
    assert corrected["publication_version"] == 3
    assert not (await repair_page(db, "lab", "work", apply=True))["affected"]


def host_inputs():
    # 保持复审 39+9 原始时序。拒绝、证据不足、反证与无关对象不能混用同一结论。
    base, later = [], []
    for i, name in enumerate(
        (
            "denial",
            "missing",
            "attr",
            "attribute2",
            "other",
            "delete",
            "version",
            "test",
            "staged",
            "long",
            "zero",
            "gap",
            "unobserved",
        )
    ):
        group = list(
            host._messages(
                name,
                400 + i,
                root="/data/storage/el2/base/files" if name != "gap" else "/data/local/tmp",
                object_id="12:" + str(770 + i),
            )
        )
        third = deepcopy(group[0])
        third["eventId"] = "late-" + name
        third["deliveryId"] = hashlib.sha256(third["eventId"].encode()).hexdigest()
        third["timestampMs"] += 500
        third["subject"]["pid"] = 1700 + i
        third["subject"]["startTicks"] = 100000 + i
        if name == "denial":
            third["payload"]["success"] = False
        if name == "missing":
            third["payload"].pop("fileChangeStamp")
        if name.startswith("attr"):
            third["source"].update(eventName="FILE_ATTRIB", layer="KERNEL_INOTIFY")
            third["payload"].update(fileIdentitySource="path_snapshot", fileMode=493, rawMask=4)
            if name == "attribute2":
                third["payload"]["fileIdentitySource"] = ""
        if name == "other":
            third["payload"]["fileObjectId"] = "12:9000"
        if name == "delete":
            third["source"]["eventName"] = "FILE_DELETE"
        if name == "version":
            third["payload"]["fileContentStamp"] = "90:11:0"
        if name == "test":
            third["payload"]["fileIdentitySource"] = ""
        if name == "long":
            for event in group[1:]:
                event["timestampMs"] += 301000
        if name == "zero":
            group[2]["payload"]["remotePort"] = 0
        if name == "gap":
            for event in group:
                for field in ("fileObjectId", "fileChangeStamp", "fileContentStamp"):
                    event["payload"].pop(field, None)
            third["source"]["eventName"] = "FILE_DELETE"
        if name == "unobserved":
            for event in group:
                event.pop("processObserverId")
        if name not in ["staged", "long", "zero", "unobserved"]:
            later.append(third)
        base.extend(group)
    return base, later


async def case_snapshot(factory):
    async with factory() as db:
        cases = list(await db.scalars(select(m.ProbeIncident)))
        facts = [
            f
            for row in await db.scalars(host.endpoint.fact_query())
            if (f := host.endpoint._fact(row))
        ]
        assert len(facts) == 48
        full = {
            item["identity_key"]: item
            for item in host.endpoint._cases(facts, full=True, retired=set())
        }
        assert {c.identity_key for c in cases} == set(full)
        assert {c.file_path.split("/")[-1] for c in cases} == {"denial", "staged", "zero"}
        result = {}
        for c in cases:
            fresh = full[c.identity_key]
            assert (
                c.incident_id,
                c.timeline,
                c.observation_ids,
                c.evidence_strength,
                c.source_object_ids,
            ) == (
                fresh["incident_id"],
                fresh["timeline"],
                fresh["observation_ids"],
                fresh["strength"],
                fresh["source_object_ids"],
            )
            assert not c.recheck_pending and host.review.admit_incident(c).eligible
            result[c.incident_id] = (
                c.publication_version,
                host.review.case_version(c),
                c.observation_ids,
            )
        return result


@pytest.mark.parametrize("order", ["cold", "split", "random", "individual", "repair"])
async def test_late_object_chains_across_replay_and_repair(timeline_db, harness, order):
    db = timeline_db
    send, api, _ = harness
    base, late = host_inputs()
    messages = base + late
    if order == "random":
        Random(123).shuffle(messages)
    for number, msg in enumerate(messages, 1):
        await send(msg)
        if (
            order == "individual"
            or (order == "random" and number % 7 == 0)
            or (order in ("split", "repair") and number == 39)
        ):
            await host._drain(db)
            if number == 39:
                current = await host._visible(db)
                assert len(current) == 11
                await host._remember(db, current["missing"])
    if order == "repair":
        preview = await repair_page(db, "ohos", "probe")
        assert len(preview["affected"]) == 8 and len(await host._visible(db)) == 11
        applied = await repair_page(db, "ohos", "probe", apply=True)
        assert applied["affected"] == preview["affected"]
        assert not (await repair_page(db, "ohos", "probe", apply=True))["affected"]
        async with db() as session:
            assert await session.get(m.ProbeIncidentReview, "old") is not None
            assert (
                await session.get(m.IncidentRevision, ("ohos", current["missing"].incident_id, 1))
            ).reason == "object_unknown"
    await db.kw["bind"].dispose()
    await host._drain(db)
    first = await case_snapshot(db)
    if order in ("repair", "cold", "split"):
        assert {row[0] for row in first.values()} == {1}
    for msg in reversed(messages):
        await send(msg)
    await host._drain(db)
    for _ in range(2):
        await host.endpoint.assemble_probe_incidents(db)
        assert await case_snapshot(db) == first
    client, _ = api()
    async with client:
        page = (await client.get("incidents?priority=true")).raise_for_status().json()
        assert {row["incident_id"] for row in page["incidents"]} == set(first)
        assert all(row["work"]["state"] == "open" for row in page["incidents"])


async def test_metadata_budget_persists_and_resumes(timeline_db, harness):
    db = timeline_db
    send, api, _ = harness
    group = list(host._messages("budget", 911, object_id="12:717"))
    for event in group:
        await send(event)
    await host._drain(db)
    case = (await host._visible(db))["budget"]
    for i in range(33):
        third = deepcopy(group[0])
        third["eventId"] = f"attr-{i}"
        third["deliveryId"] = hashlib.sha256(third["eventId"].encode()).hexdigest()
        third["timestampMs"] += 10 * (i + 1)
        third["subject"].update(pid=1800 + i, startTicks=200000 + i)
        third["source"].update(eventName="FILE_ATTRIB", layer="KERNEL_INOTIFY")
        third["payload"].update(
            fileIdentitySource="path_snapshot", fileMode=493, rawMask=4, isDir=False
        )
        await send(third)
    assert await correlation_worker.drain_once(db)
    await db.kw["bind"].dispose()
    async with db() as session:
        pending = await session.get(m.ProbeIncident, case.incident_id)
        assert (
            pending and pending.recheck_pending and not host.review.admit_incident(pending).eligible
        )
        assert (
            await session.scalar(
                select(func.count())
                .select_from(m.CorrelationEntry)
                .where(m.CorrelationEntry.rebuild)
            )
            == 1
        )
    client, _ = api()
    async with client:
        assert (
            not (await client.get("incidents?priority=true")).raise_for_status().json()["incidents"]
        )
    await host._drain(db)
    after = (await host._visible(db))["budget"]
    assert not after.recheck_pending and len(after.observation_ids) == 36
    await host.endpoint.assemble_probe_incidents(db)
    assert (await host._visible(db))["budget"].publication_version == after.publication_version


async def test_failed_move_does_not_cancel_verified_move(timeline_db, harness):
    send, _, _ = harness
    write, move, execution, counter = host._rename()
    for msg in (write, move, execution):
        await send(msg)
    await host._drain(timeline_db)
    original = (await host._visible(timeline_db))["rename"]
    counter["payload"]["success"] = False
    await send(counter)
    assert "rename" in await host._visible(timeline_db)
    await host._drain(timeline_db)
    await host.endpoint.assemble_probe_incidents(timeline_db)
    final = (await host._visible(timeline_db))["rename"]
    assert (original.observation_ids, original.publication_version) == (
        final.observation_ids,
        final.publication_version,
    )


async def test_waiver_on_closed_source_can_leave_queue(timeline_db, tmp_path, monkeypatch):
    reader, successor, *_ = await prepare(timeline_db, tmp_path, monkeypatch)
    path = tmp_path / "policy.json"
    rules = json.loads(path.read_text())
    rules["subjects"]["next"]["respond"] = [receipt.d.DEVICE]
    path.write_text(json.dumps(rules))
    async with timeline_db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        event.status = "closed"
        event.closed_at = datetime.now(UTC)
        event.severity = "low"
    current = await alert(timeline_db, reader)
    assert current["work"]["response_required"]
    await act(
        timeline_db,
        successor,
        current,
        "waive",
        command_id="cmd-sample",
        evidence_ref="event-sample",
    )
    page = await incidents.list_incidents(reader, timeline_db, priority=True)
    assert not page.alerts


async def test_invalid_legacy_source_cannot_withdraw_history(audit_db):
    db = audit_db
    for label, when in (("login", 0), ("read", 2), ("upload", 4)):
        await signed.send(db, label, when)
    await signed.sessions.drain(db)
    async with db() as session, session.begin():
        case = await session.scalar(select(m.CrossDomainIncident))
        row = await session.get(m.BehaviorObservation, case.observation_ids[0])
        row.source_ref = {}
        oid = row.observation_id
        cid = case.incident_id
    for apply in (False, True):
        check = await repair_page(db, "lab", "cross", apply=apply)
        assert not check["affected"] and check["blocked"] == [
            dict(observation_id=oid, reason="invalid_observation")
        ]
    async with db() as session:
        assert (await session.get(m.CrossDomainIncident, cid)).publication_version == 1


async def test_conflict_while_assigned_to_successor(timeline_db, tmp_path, monkeypatch):
    # 先还原已核实的原命令，然后在新证据版本已指定接手人时收到冲突回执。
    from app.adapters.ohos_probe.receipt_correction import recheck_work

    db = timeline_db
    reader, successor, *_ = await prepare(db, tmp_path, monkeypatch)
    cid = "alert-event-sample"
    async with db() as session, session.begin():
        event = await session.get(m.SecurityEvent, "event-sample")
        ver = event.investigation_version
        review = await session.get(m.IncidentWorkLog, ("ohos", cid, ver, 2))
        proof = {**review.details["response"], "effective": True}
        duty = await session.get(m.IncidentObligation, ("ohos", "cmd-sample"))
        duty.pending = False
        session.add(
            m.IncidentWorkLog(
                source_tenant_id="ohos",
                incident_id=cid,
                publication_version=ver,
                revision=3,
                actor="reader",
                owner="reader",
                operation="resolve",
                state="resolved",
                reason="核实原处置记录",
                details={"outcome": "response_required", "response": proof},
            )
        )
        event.raw_alert_snapshot = {"changed": True}
    await act(db, reader, await alert(db, reader), "escalate", assignee="next")
    async with db() as session, session.begin():
        box = await session.get(m.DispositionOutbox, "sample")
        assert await recheck_work(session, box, conflict=True, apply=True) == 1
        assert await recheck_work(session, box, conflict=True, apply=True) == 0
    await db.kw["bind"].dispose()
    current = await alert(db, successor)
    assert current["work"]["state"] == "escalated" and current["work"]["assignee"] == "next"
    assert current["work"]["response_required"]
    await act(db, successor, current, "claim")
    with pytest.raises(HTTPException) as result:
        await act(db, successor, await alert(db, successor), "review", outcome="no_action")
    assert result.value.status_code == 409
