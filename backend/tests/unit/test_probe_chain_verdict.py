"""从探针接入到案件列表、历史、复核与升级队列的联合回归。"""

import hashlib
import importlib
from copy import deepcopy

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select

from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.execution_evidence import execution_denial, projection_denial
from app.core.auth import Principal
from app.db import models as m
from app.services import correlation_worker, incident_publication
from app.services import incident_model_review as review
from app.services import probe_incident_assembler as endpoint
from tests.unit.test_ohos_probe_business_rework3 import harness as harness
from tests.unit.test_ohos_probe_timeline import TIME, frame
from tests.unit.test_ohos_probe_timeline import timeline_db as timeline_db


def _messages(
    label, pid, *, evidence=None, tied=False, root="/data/local/tmp", writer=None, object_id=None
):
    target = f"{root}/{label}"
    identity = {"pid": pid, "uid": 2000, "exePath": target, "startTicks": pid * 100}
    version = {}
    if object_id:
        version = dict(fileObjectId=object_id, fileContentStamp="25:10:3", fileChangeStamp="11:9")
    for index, (category, layer, domain, event, values) in enumerate(
        (
            (
                "A2_FILE",
                "KERNEL_AUDIT",
                "FS",
                "FILE_CLOSE_WRITE",
                dict(filePath=target, fileIdentitySource="kernel_object", **version),
            ),
            (
                "A1_PROCESS",
                "KERNEL_NETLINK",
                "PROC",
                "PROC_EXEC",
                dict(fileIdentitySource="proc_exe_snapshot", **version, **(evidence or {})),
            ),
            (
                "A3_NETWORK",
                "KERNEL_PROCFS",
                "NET",
                "TCP_CONNECTION",
                dict(proto="TCP", remoteIp="192.0.2.8", remotePort=443, state="ESTABLISHED"),
            ),
        )
    ):
        row = frame(
            f"{label}-{index}",
            ms=TIME + (0 if tied else 1000 * index),
            subject=identity | ((writer or {}) if index == 0 else {}),
            source={"layer": layer, "domain": domain, "eventName": event},
            payload=values,
        )
        row["category"] = category
        row["detection"] = {"severity": "LOW"}
        yield row


async def _drain(factory):
    for _ in range(20):
        if not await correlation_worker.drain_once(factory):
            async with factory() as db:
                assert not await db.scalar(
                    select(m.CorrelationEntry).where(m.CorrelationEntry.ready_at.is_not(None))
                )
            return
    pytest.fail("重算未收敛")


async def _visible(factory):
    async with factory() as db:
        cases = await db.scalars(
            select(m.ProbeIncident).where(
                incident_publication.current_evidence(m.ProbeIncident.observation_ids)
            )
        )
        return {r.file_path.split("/")[-1]: r for r in cases}


async def _remember(factory, case):
    async with factory() as db, db.begin():
        db.add(
            m.ProbeIncidentReview(
                review_id="old",
                incident_id=case.incident_id,
                case_version=review.case_version(case),
                evidence_fingerprint="a" * 64,
                model_name="fixture",
                conclusion="suspicious",
                step_references=[1, 2],
                principal="analyst3",
            )
        )


@pytest.mark.parametrize(
    "payload,reason",
    [
        ({"success": False}, "exec_attempt_only"),
        ({"execAttemptOnly": True}, "exec_attempt_only"),
        ({"attemptOnly": True, "success": False}, "exec_attempt_only"),
        ({"auditExec": {"success": False}}, "exec_attempt_only"),
        ({"auditExec": '{"success":false}'}, "exec_attempt_only"),
        ({"identityConflict": True}, "identity_conflict"),
        ({"exe_identity_matched": False}, "identity_conflict"),
        ({"proc_snapshot_matched": False}, "identity_conflict"),
        ({"kernel_saw_exec": False}, "identity_conflict"),
        ({"enricherObservedStartTicks": 100, "collectStartTicks": 101}, "identity_conflict"),
        ({"enricherObservedUid": 2000, "auditExec": {"uid": 9}}, "identity_conflict"),
        ({"enricherObservedExe": "/a", "auditExec": {"exePath": "/b"}}, "identity_conflict"),
    ],
)
def test_denial_survives_old_projections(payload, reason):
    assert execution_denial(payload) == reason
    for attrs in (
        payload,
        {"probe_policy_evidence": {"reason": reason}},
        {"raw_alert_snapshot": {"payload": payload}},
    ):
        assert projection_denial({"attributes": attrs}) == reason
        assert projection_denial(attrs) == reason


@pytest.mark.asyncio
async def test_gateway_order_and_veto(timeline_db, harness):
    send, api, _ = harness
    variants = {
        "ordered": {},
        "same": {"tied": True},
        "reverse": {},
        "later": {},
        "attempt": {"evidence": {"attemptOnly": True, "success": False}},
        "mismatch": {"evidence": {"exe_identity_matched": False}},
        "audit": {"evidence": {"auditExec": {"success": False}}},
        "ticks": {"evidence": {"enricherObservedStartTicks": 42}},
        "other": {"object_id": "32:9", "writer": {"pid": 888}},
    }
    for i, (name, attrs) in enumerate(variants.items()):
        rows = list(_messages(name, 100 + i, **attrs))
        if name == "reverse":
            rows[0]["timestampMs"] = TIME + 1500
        if name == "later":
            earlier = frame("tied-connect")
            rows.append(
                dict(
                    rows[-1],
                    timestampMs=TIME + 1000,
                    eventId=earlier["eventId"],
                    deliveryId=earlier["deliveryId"],
                )
            )
        for row in reversed(rows):
            await send(row)
    await _drain(timeline_db)
    cases = await _visible(timeline_db)
    assert set(cases) == {"ordered", "later", "same", "other"}
    assert cases["same"].evidence_strength == "cooccurrence"
    assert review.admit_incident(cases["same"]).reason == "order_unconfirmed"
    assert cases["other"].evidence_strength == "object_linked"
    assert not review.admit_incident(cases["other"]).eligible
    assert review.admit_incident(cases["later"]).eligible
    case = cases["ordered"]
    assert review.admit_incident(case).eligible
    version = review.case_version(case)
    for step in case.timeline:
        step.update(relation="translated", subject_strength="translated")
    assert review.admit_incident(case).eligible and review.case_version(case) == version
    case.timeline[1]["execution_status"] = "failed"
    assert not review.admit_incident(case).eligible and review.case_version(case) != version
    async with timeline_db() as db:
        failed = await db.scalar(select(m.SourceObject).filter_by(source_object_id="attempt-1"))
        reasons = set(await db.scalars(select(m.ProbePendingCorrelation.reason)))
        assert {"identity_conflict", "exec_attempt_only"} <= reasons
    view = await timeline.read_source_timeline(failed.source_record_id, session_factory=timeline_db)
    assert view and not view.entries[0][0].process_identity_trusted
    client, _ = api()
    async with client:
        page = (await client.get("incidents")).json()
        tied = next(c for c in page["incidents"] if c["order_status"] == "coincident")
        assert tied["relation_codes"] == ["process_write", "execution", "connection"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "negative",
    [{"success": False}, {"exe_identity_matched": False}, {"auditExec": {"success": False}}],
)
async def test_correction_reconnect_and_independent_support(negative, timeline_db, harness):
    send, _, _ = harness
    write, execution, connect = _messages("fix", 996)
    for row in (write, execution, connect):
        await send(row)
    await _drain(timeline_db)
    old = (await _visible(timeline_db))["fix"]
    await _remember(timeline_db, old)
    root = execution["eventId"]
    correction = deepcopy(execution)
    correction["eventId"] = root + "-rev-1"
    correction["deliveryId"] = hashlib.sha256(correction["eventId"].encode()).hexdigest()
    correction["execRevision"] = {"number": 1, "rootId": root}
    correction["payload"].update(revision=True, revises=root, **negative)
    await send(correction)
    assert not await _visible(timeline_db)
    await timeline_db.kw["bind"].dispose()
    await send(execution)
    await send(correction)
    await _drain(timeline_db)
    assert not await _visible(timeline_db)
    # 新的独立执行观察可以恢复关联，禁止以重放旧帧恢复旧版本或沿用旧复核。
    independent = frame("confirmed")
    await send(
        dict(execution, eventId=independent["eventId"], deliveryId=independent["deliveryId"])
    )
    await _drain(timeline_db)
    new = (await _visible(timeline_db))["fix"]
    assert new.incident_id == old.incident_id and new.publication_version > old.publication_version
    assert root not in new.source_object_ids and "confirmed" in new.source_object_ids
    assert review.case_version(new) != review.case_version(old)
    async with timeline_db() as db:
        history = (await db.scalars(select(m.IncidentRevision))).one()
        assert history.reason == "withdrawn" and history.case_version == review.case_version(old)
    principal = Principal(subject="analyst3", roles=["analyst"], tenant_id="ohos")
    current = await review.describe_incident(timeline_db, new.incident_id, principal)
    assert current["eligible"] and not current["review"]


def _rename():
    name = "rename"
    before, after = "/data/local/tmp/in", "/data/local/tmp/rename"
    write, execution, _ = _messages(name, 105, object_id="77:900")
    write["subject"] = {"pid": -1}
    write["source"]["layer"] = "KERNEL_INOTIFY"
    write["payload"].update(filePath=before, fileIdentitySource="path_snapshot")
    execution["payload"]["fileChangeStamp"] = "12:3"

    def move(mid, path):
        return dict(
            frame(
                mid,
                ms=TIME + 500,
                subject={"pid": -1},
                source=dict(
                    layer="KERNEL_INOTIFY", domain="FS", eventName="FILE_MOVED_TO", inotifyMoveId=67
                ),
                payload=dict(
                    filePath=path,
                    fromPath=before,
                    rawMask=128,
                    isDir=False,
                    fileIdentitySource="path_snapshot",
                    fileObjectId="77:900",
                    fileContentStamp="25:10:3",
                    fileChangeStamp="12:3",
                ),
            ),
            category="A2_FILE",
            detection={"severity": "LOW"},
        )

    return write, move("paired", after), execution, move("counter", after + "-other")


@pytest.mark.asyncio
@pytest.mark.parametrize("late,alternate", [(False, False), (True, False), (True, True)])
async def test_rename_negative_proof(late, alternate, timeline_db, harness):
    send, api, _ = harness
    write, move, execution, counter = _rename()
    for unrelated in _messages("stable", 888):
        await send(unrelated)
    for row in (write, move, execution):
        await send(row)
    if late:
        await _drain(timeline_db)
        first = await _visible(timeline_db)
        old, stable = first["rename"], first["stable"]
        assert old.evidence_strength == "object_linked"
        await timeline_db.kw["bind"].dispose()
    await send(counter)
    await send(move)
    await send(counter)
    assert "rename" not in await _visible(timeline_db)
    if alternate:
        extra = frame("new-write")
        row = dict(
            write, eventId=extra["eventId"], deliveryId=extra["deliveryId"], timestampMs=TIME + 800
        )
        row["payload"] = dict(
            write["payload"], filePath=move["payload"]["filePath"], fileChangeStamp="12:3"
        )
        await send(row)
    await _drain(timeline_db)
    current = await _visible(timeline_db)
    assert ("rename" in current) == alternate
    if late:
        assert current["stable"].publication_version == stable.publication_version
        if alternate:
            new = current["rename"]
            assert new.publication_version > old.publication_version
            assert set(new.source_object_ids) == {"new-write", "rename-1"}
        client, _ = api()
        async with client:
            url = f"incidents/{old.incident_id}"
            detail = await client.get(url)
            assert detail.status_code == (200 if alternate else 404), detail.text
            history = (await client.get(url + "/revisions")).json()["history"]
            assert len(history) == 1 and not history[0]["current"]
            assert history[0]["observation_ids"] == old.observation_ids
            assert (history[0]["reason"] == "withdrawn") != alternate
    await endpoint.assemble_probe_incidents(timeline_db)
    rebuilt = await _visible(timeline_db)
    assert {k: review.case_version(v) for k, v in rebuilt.items()} == {
        k: review.case_version(v) for k, v in current.items()
    }
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.ProbeIncident)) == 1 + alternate
        assert await db.scalar(select(func.count()).select_from(m.IncidentRevision)) == int(late)


@pytest.mark.asyncio
async def test_migrate_legacy_cases(timeline_db, harness):
    send, _, _ = harness
    for i, name in enumerate(("bad", "good", "tie")):
        for msg in _messages(name, 120 + i):
            await send(msg)
    write, move, execution, counter = _rename()
    for msg in (write, move, execution):
        await send(msg)
    await _drain(timeline_db)
    cases = await _visible(timeline_db)
    assert len(cases) == 4
    await send(counter)
    # 还原旧系统消费过反证却未撤案的状态。只剩策略结论时也必须能纠正。
    async with timeline_db() as db, db.begin():
        await db.execute(m.CorrelationEntry.__table__.delete())
        for row in await db.scalars(select(m.ProbeIncident)):
            row.timeline = [
                {k: v for k, v in step.items() if not k.endswith(("_code", "_status"))}
                for step in row.timeline
            ]
            if row.file_path.endswith("/bad"):
                old = row
        for obs in await db.scalars(select(m.BehaviorObservation)):
            if obs.source_object_id == "bad-1":
                obs.normalized_attributes = {
                    **obs.normalized_attributes,
                    "probe_policy_evidence": {"reason": "identity_conflict"},
                }
            if obs.source_object_id.startswith("tie-"):
                obs.observed_at = cases["tie"].first_seen
    await _remember(timeline_db, old)
    assert not review.admit_incident(old).eligible

    def migrate(conn):
        version = importlib.import_module("migrations.versions.0065_probe_chain_verdict")
        with Operations.context(MigrationContext.configure(conn)):
            version.upgrade()
            version.upgrade()

    engine = timeline_db.kw["bind"]
    async with engine.begin() as conn:
        await conn.run_sync(migrate)
    await engine.dispose()
    assert not await _visible(timeline_db)
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.CorrelationEntry)) == 4
    await _drain(timeline_db)
    active = await _visible(timeline_db)
    assert set(active) == {"good", "tie"}
    assert review.admit_incident(active["good"]).eligible
    assert active["tie"].evidence_strength == "cooccurrence"
    async with timeline_db() as db:
        revisions = list(await db.scalars(select(m.IncidentRevision)))
        assert len(revisions) == 4
        assert sum(r.reason == "withdrawn" for r in revisions) == 2
        assert any(r.case_version == review.case_version(old) for r in revisions)
        assert await db.scalar(select(func.count()).select_from(m.ProbeIncidentReview)) == 1
        assert not await db.scalar(select(m.Action))


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [{"attemptOnly": True}, {"proc_snapshot_matched": False}])
async def test_frozen_approval_checks_latest_execution(timeline_db, harness, monkeypatch, payload):
    from tests.unit.test_ohos_probe_exec_revision import test_exec_revision_authorization

    first = frame("early", subject={"uid": 2000, "exePath": "/data/local/tmp/approval"})
    first["detection"] = {"severity": "LOW"}
    frames = [first]
    for number in (1, 2):
        msg = frame(f"early-rev-{number}", subject=first["subject"])
        msg["execRevision"] = {"number": number, "rootId": "early"}
        msg["payload"].update(revision=True, revises=frames[-1]["eventId"])
        msg["detection"] = {"severity": "LOW"}
        frames.append(msg)
    frames[-1]["payload"].update(payload)
    await test_exec_revision_authorization(timeline_db, harness, frames, monkeypatch)


@pytest.mark.asyncio
async def test_counter_across_time_buckets_and_destination_scope(timeline_db, harness):
    send, _, _ = harness
    write, move, execution, counter = _rename()
    execution["timestampMs"] = TIME + 60_000
    # 两个改名各自距执行近两分钟和一分钟，配对冲突恰好在窗口内。
    counter["timestampMs"] = move["timestampMs"] - 60_000
    counter["payload"]["filePath"] = "/data/storage/other"
    for msg in (execution, move, write):
        await send(msg)
    await _drain(timeline_db)
    initial = (await _visible(timeline_db))["rename"]
    for i, difference in enumerate(
        ({"processObserverId": "11-1100"}, {"timestampMs": counter["timestampMs"] - 1})
    ):
        other = frame(f"other-{i}")
        await send(
            dict(counter, eventId=other["eventId"], deliveryId=other["deliveryId"], **difference)
        )
    await _drain(timeline_db)
    assert (await _visible(timeline_db))[
        "rename"
    ].publication_version == initial.publication_version
    await send(counter)
    assert not await _visible(timeline_db)
    await _drain(timeline_db)
    async with timeline_db() as db:
        assert not await db.scalar(select(m.ProbeIncident))
        assert (await db.scalars(select(m.IncidentRevision.reason))).one() == "withdrawn"


def test_conflict_marks_all_repeats_without_chaining_time_windows():
    from datetime import UTC, datetime, timedelta

    from app.services.probe_fact_links import reject_conflicting_moves

    def move(name, target, second):
        return dict(
            observation_id=name,
            kind="rename",
            observer="a",
            move_id=9,
            observed_at=datetime(2025, 1, 1, tzinfo=UTC) + timedelta(seconds=second),
            path=target,
            from_path="in",
            stamp="1:1:1",
            changed="2:2",
            rename_paired=True,
        )

    peers = [move("a", "out", 0), move("b", "out", 0), move("c", "else", 1), move("d", "else", 61)]
    assert reject_conflicting_moves(peers) == {"a", "b", "c"}
    assert peers[-1]["rename_paired"]


@pytest.mark.asyncio
async def test_initial_unmatched_requires_independent_recovery(timeline_db, harness):
    from app.adapters.ohos_probe.exec_revision import revision_update
    from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event

    send, _, _ = harness
    write, execution, connect = _messages(
        "initial",
        522,
        evidence={
            "kernel_saw_exec": True,
            "proc_snapshot_matched": False,
            "exe_identity_matched": False,
        },
    )
    for msg in (write, execution, connect):
        await send(msg)
    await _drain(timeline_db)
    assert not await _visible(timeline_db)
    root = execution["eventId"]
    revision = frame(root + "-rev-1", ms=execution["timestampMs"], subject=execution["subject"])
    revision["execRevision"] = {"number": 1, "rootId": root}
    revision["payload"].update(revises=root, revision=True)
    revision["detection"] = {"severity": "LOW"}
    async with timeline_db() as db:
        stored = await db.scalar(select(m.SourceObject).filter_by(source_object_id=root))
        with pytest.raises(ValueError, match="withdrawn"):
            revision_update(stored, build_source_alert(translate_security_event(revision)))
    subject = execution["subject"]
    revision["payload"].update(
        kernel_saw_exec=True,
        proc_snapshot_matched=True,
        exe_identity_matched=True,
        procObservationSource="live_proc",
        collectStartTicks=subject["startTicks"],
        enricherObservedStartTicks=subject["startTicks"],
        enricherObservedUid=subject["uid"],
        enricherObservedExe=subject["exePath"],
        auditExec={"success": True, "exePath": subject["exePath"], "uid": subject["uid"]},
    )
    await send(revision)
    await _drain(timeline_db)
    incident = (await _visible(timeline_db))["initial"]
    assert incident.timeline[1]["identity_status"] == "independent"
    assert review.admit_incident(incident).eligible
