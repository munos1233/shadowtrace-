"""真实 C++ 帧经网关、入库、行为投影、增量组案，再验证补传与冲突撤回。"""

import asyncio
import hashlib
import json
import os
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_business_rework3 import sample
from test_ohos_probe_timeline import OTHER_BOOT
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.exec_revision import revision_update
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.core import probe_access
from app.db import models as m
from app.services import correlation_worker, incident_publication, probe_mapping_context

pytestmark = pytest.mark.asyncio


@pytest.fixture
def frames():
    source = os.environ.get("EDR_EXEC_REVISION_OUTPUT")
    if not source:
        pytest.skip("bash tools/test_exec_revision.sh")
    result = [json.loads(line) for line in Path(source).read_text().splitlines()]
    for frame in result:
        frame["deliveryId"] = hashlib.sha256(frame["eventId"].encode()).hexdigest()
    return result


def write_before(revision):
    return {
        **revision,
        "category": "A2_FILE",
        "source": {"eventName": "FILE_CLOSE_WRITE", "domain": "FS", "layer": "KERNEL_INOTIFY"},
        "subject": {"pid": -1},
        "eventId": "write",
        "timestampMs": revision["timestampMs"] - 100,
        "payload": {
            "filePath": revision["subject"]["exePath"],
            "fileIdentitySource": "path_snapshot",
            "fileObjectId": "123:456",
            "fileContentStamp": "234:456:123",
            "fileChangeStamp": "456:789",
        },
    }


async def current(factory):
    async with factory() as db:
        return (await db.scalars(select(m.SourceObject).filter_by(source_object_id="early"))).one()


async def incident(factory):
    async with factory() as db:
        return (
            await db.scalars(
                select(m.ProbeIncident).where(
                    incident_publication.current_evidence(m.ProbeIncident.observation_ids)
                )
            )
        ).one_or_none()


async def test_exec_revision_pipeline(timeline_db, harness, frames):
    send, _, _ = harness
    first, revision, conflict = frames
    await send(write_before(first))
    await send(first)
    assert await correlation_worker.drain_once(timeline_db) >= 2
    assert not await incident(timeline_db)
    assert not (await current(timeline_db)).normalized["probe_policy_evidence"][
        "independent_process"
    ]
    sig = sample(
        source="early-rev-1",
        stamp=revision["timestampMs"] + 1,
        boot=revision["bootId"],
        subject=revision["subject"],
        extra={"fileObjectId": "123:456"},
    ) | {"processObserverId": revision["processObserverId"]}
    await send(sig)
    await send(revision)
    updated = await current(timeline_db)
    assert updated.current_state_version == 2
    assert updated.raw_payload["eventId"] == "early"
    assert updated.normalized["probe_policy_evidence"]["independent_process"]
    assert await correlation_worker.drain_once(timeline_db) >= 1
    case = await incident(timeline_db)
    assert case and case.evidence_strength == "object_linked"
    # 映射事件与当前执行复核同一代次，不能继续使用首版的弱身份。
    mapping = {
        **first,
        "category": "A4_MEM_INJECT",
        "eventId": "map",
        "source": {
            "eventName": "MEM_SUSPICIOUS_EXEC_MAPPING",
            "domain": "MEM",
            "layer": "KERNEL_PROCFS",
        },
        "payload": {"filePath": first["subject"]["exePath"]},
        "detection": {"severity": "CRITICAL"},
        "deliveryId": hashlib.sha256(b"map").hexdigest(),
    }
    await send(mapping)
    async with timeline_db() as db:
        links, truncated = await probe_mapping_context.for_case(db, case)
        assert not truncated and len(links) == 1
        assert links[0]["relation"] == "same_execution"
        map_id = links[0]["event_id"]
    mapping_view = await timeline.read_probe_timeline(map_id, session_factory=timeline_db)
    assert any(
        entry.relationship == "same_execution" and entry.source_revision == 2
        for entry, _ in mapping_view.entries
    )

    async def anchor():
        view = await timeline.read_source_timeline(
            updated.source_record_id, session_factory=timeline_db
        )
        assert view and view.entries
        return view.entries[0][0]

    entry = await anchor()
    assert (
        entry.source_revision == 2 and entry.independent_process and entry.process_identity_trusted
    )
    assert len(entry.signature_evidence) == 1
    await timeline_db.kw["bind"].dispose()
    await asyncio.gather(send(first), send(revision), send(revision))
    assert (await current(timeline_db)).current_state_version == 2
    assert (await incident(timeline_db)).publication_version == case.publication_version
    await send(conflict)
    assert not await incident(timeline_db)
    entry = await anchor()
    assert not entry.independent_process and not entry.process_identity_trusted
    assert entry.source_revision == 3 and not entry.signature_evidence
    async with timeline_db() as db:
        assert (await probe_mapping_context.for_case(db, case))[0] == []
    mapping_view = await timeline.read_probe_timeline(map_id, session_factory=timeline_db)
    assert not any(
        entry.source_event_id == "early" and entry.process_identity_trusted
        for entry, _ in mapping_view.entries
    )
    assert await correlation_worker.drain_once(timeline_db) > 0
    await send(first)
    await send(revision)
    await send(conflict)
    await correlation_worker.drain_once(timeline_db)
    assert not await incident(timeline_db)
    assert (await current(timeline_db)).current_state_version == 3
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.ProbeIncident)) == 0
        assert await db.scalar(select(m.IncidentRevision.reason)) == "withdrawn"
        obs = (
            await db.scalars(
                select(m.BehaviorObservation)
                .filter_by(source_object_id="early")
                .order_by(m.BehaviorObservation.source_revision)
            )
        ).all()
        assert len(obs) == 3
        assert [r.supersedes_observation_id for r in obs] == [
            None,
            obs[0].observation_id,
            obs[1].observation_id,
        ]


async def test_exec_revision_order(timeline_db, harness, frames):
    send, _, _ = harness
    first, revision, conflict = frames
    # 补传按优先级到达，最新反证先于首版和补证。
    await send(conflict)
    await timeline_db.kw["bind"].dispose()
    await asyncio.gather(send(revision), send(first), send(conflict))
    await send(write_before(first))
    await correlation_worker.drain_once(timeline_db)
    row = await current(timeline_db)
    assert row.current_state_version == 1 and row.normalized["exec_revision"] == 2
    assert not row.normalized["probe_policy_evidence"]["independent_process"]
    assert not await incident(timeline_db)
    # 不能按相同投递号或 PID 跨代、跨设备、跨启动改写。
    for key, value in (
        ("bootId", OTHER_BOOT),
        ("processObserverId", "99-102"),
        ("deviceId", "other"),
        ("timestampMs", first["timestampMs"] + 1),
        ("pid", 124),
        ("execGen", 3),
        ("startTicks", 78),
        ("exePath", "/other"),
    ):
        bad = deepcopy(revision)
        (bad if key in bad else bad["subject"])[key] = value
        with pytest.raises(ValueError, match="identity_mismatch"):
            revision_update(row, build_source_alert(translate_security_event(bad)))
    for key, value in (("number", True), ("rootId", "alias"), ("number", 65)):
        bad = deepcopy(revision)
        bad["execRevision"][key] = value
        assert not translate_security_event(bad).accepted
    bad = deepcopy(revision)
    bad["payload"]["revises"] = "foreign"
    assert not translate_security_event(bad).accepted
    del bad["execRevision"]
    assert translate_security_event(bad).source_reference.source_object_id == bad["eventId"]
    bad = deepcopy(revision)
    bad["execRevision"]["number"] = 3
    bad["eventId"] = "early-rev-3"
    bad["payload"]["revises"] = "early-rev-2"
    with pytest.raises(ValueError, match="withdrawn"):
        revision_update(row, build_source_alert(translate_security_event(bad)))


async def test_exec_revision_authorization(timeline_db, harness, frames, monkeypatch):
    send, _, _ = harness
    first, revision, conflict = frames
    # 后到独立证据首次提升告警。已冻结的人工批准在反证到达后失效。
    revision["detection"]["severity"] = "HIGH"
    await send(first)
    await send(revision)
    policy = probe_access.ProbeAccessPolicy(
        tenant_id="ohos",
        devices={"board"},
        subjects={"analyst": {"read": ["board"], "respond": ["board"]}},
    )
    monkeypatch.setattr(probe_access, "probe_access_policy", lambda: policy)
    async with timeline_db() as db, db.begin():
        alert = (await db.scalars(select(m.SecurityEvent))).one()
        event_id = alert.event_id
        ref = alert.creation_source_ref
        assert ref["source_object_id"] == "early"
        db.add(
            m.Action(
                action_id="queued",
                event_id=event_id,
                action_category="response",
                action_fingerprint="unit",
                action_level="l3",
                target_type="process",
                target="fixture",
                action_name="inspection",
                tool_name="inspection",
                status="executing",
                writeback_applicable=True,
                execution_owner="xdr_managed",
                parameters={},
            )
        )
        await db.flush()
        db.add(
            m.ApprovalRecordORM(
                approval_id="approved",
                action_id="queued",
                event_id=event_id,
                plan_revision=1,
                approval_cycle=1,
                required_level="l3",
                decision="require_approval",
                operator="analyst",
                decided_at=datetime.now(UTC),
                detail={"idempotency": {"operation": "approve"}},
            )
        )

    async def allowed():
        async with timeline_db() as db:
            return await probe_access.probe_dispatch_allowed(
                db, event_id, "queued", 1, "board", ref
            )

    assert await allowed()
    from app.adapters.ohos_probe.runtime import ingest_probe_event

    control = {k: v for k, v in conflict.items() if k != "deliveryId"}
    assert await ingest_probe_event(translate_security_event(control))
    assert not await ingest_probe_event(translate_security_event(control))
    assert not await allowed()
    await send(revision)
    assert not await allowed()
    view = await timeline.read_probe_timeline(event_id, session_factory=timeline_db)
    anchor = view.entries[0][0]
    assert not anchor.process_identity_trusted and not anchor.independent_process
    assert anchor.source_revision == 3


@pytest.fixture
def object_frames():
    source = os.environ.get("EDR_EXEC_OBJECT_FRAMES")
    if not source:
        pytest.skip("bash tools/test_exec_revision.sh")
    rows = {}
    for line in Path(source).read_text().splitlines():
        frame = json.loads(line)
        key = frame["eventId"]
        frame["deliveryId"] = hashlib.sha256(key.encode()).hexdigest()
        rows[key] = frame
    assert len(rows) == 32
    return rows


async def test_exec_object_replay(timeline_db, harness, object_frames):
    from app.services import probe_incident_assembler as assembler

    send, _, _ = harness
    rows = object_frames
    groups = ["direct", "moved", "hascmd", "nocmd", "nomvmod", "hasmvmod", "longcp", "longmv"]
    for key, frame in rows.items():
        if not key.endswith("-attr"):
            await send(frame)
    assert await correlation_worker.drain_once(timeline_db) > 0

    async def cases():
        async with timeline_db() as db:
            result = await db.scalars(select(m.ProbeIncident))
            return {row.file_path.split("/")[-2]: row for row in result}

    assert set(await cases()) == {"nocmd", "nomvmod", "longcp", "longmv"}
    for key, frame in reversed(rows.items()):
        if key.endswith("-attr"):
            await send(frame)
    assert await correlation_worker.drain_once(timeline_db) > 0
    active = await cases()
    assert set(active) == set(groups)
    for key, case in active.items():
        assert case.evidence_strength == "object_linked"
        assert case.timeline[0]["writer_confirmed"] is False
        assert "写者待核" in case.missing_steps
        assert case.timeline[0]["matching_digest"]
        relations = [step["relation"] for step in case.timeline]
        assert ("同一对象改名" in relations) == (f"{key}-move" in rows)
        assert ("同一对象属性变化" in relations) == (f"{key}-attr" in rows)
        assert relations.count("同一执行代次") == 1
    before = {k: (v.publication_version, v.observation_ids) for k, v in active.items()}
    await timeline_db.kw["bind"].dispose()
    for frame in reversed(rows.values()):
        await send(frame)
    await correlation_worker.drain_once(timeline_db)
    await assembler.assemble_probe_incidents(timeline_db)
    assert {
        k: (v.publication_version, v.observation_ids) for k, v in (await cases()).items()
    } == before

    # 另一 inode 的迟到记录只按路径召回，不能跨设备或跨启动污染本链。
    for case, suffix in [("direct", "other"), ("direct", "swap"), ("moved", "swap")]:
        replacement = deepcopy(rows[case + "-write"])
        ident = case + "-" + suffix
        replacement["eventId"] = ident
        replacement["deliveryId"] = hashlib.sha256(ident.encode()).hexdigest()
        replacement["payload"]["fileObjectId"] = "321:123"
        replacement["timestampMs"] += 5
        if suffix == "other":
            replacement["bootId"] = OTHER_BOOT
        await send(replacement)
        assert await correlation_worker.drain_once(timeline_db)
        if suffix == "other":
            assert set(await cases()) == set(groups)
        else:
            assert case not in await cases()
    assert len(await cases()) == 6
    print("EXEC_OBJECT_REPLAY_PASS sources=8 paired=8 metadata=4 replay=stable withdrawn=2")


async def test_metadata_chain_rejects_incomplete_and_conflicting_facts(object_frames):
    from types import SimpleNamespace

    from app.services import probe_incident_assembler as assembler

    def fact(key):
        frame = object_frames["moved-" + key]
        attrs = translate_security_event(frame).normalized_attributes
        row = SimpleNamespace(
            observation_id=key,
            source_object_id=key,
            source_product="ohos_probe",
            source_tenant_id="ohos",
            connector_id="board",
            action="",
            observed_at=datetime.fromtimestamp(frame["timestampMs"] / 1000, UTC),
            normalized_attributes={
                "source_event_name": attrs["source_event_name"],
                "attributes": attrs,
            },
        )
        return assembler._fact(row)

    write, move, attr, execution = map(fact, ["write", "move", "attr", "exec-rev-1"])
    assert assembler._cases([write, move, attr, execution])
    assert not assembler._cases([write, move, execution])
    assert not assembler._cases([write, attr, execution])
    negatives = [
        (0, "bound_digest", False),
        (0, "sha", "0" * 64),
        (0, "observer", "1-1"),
        (1, "rename_paired", False),
        (1, "from_path", ""),
        (1, "object", "999:1"),
        (2, "origin", "discovery_snapshot"),
        (2, "mode", None),
        (2, "mask", 0),
        (2, "observer", "1-1"),
        (2, "boot_id", OTHER_BOOT),
        (2, "tenant", "other"),
        (2, "stamp", "999:1:0"),
        (2, "changed", "1:0"),
        (2, "device", "other"),
        (2, "observed_at", execution["observed_at"]),
        (2, "attribute_verified", False),
        (3, "bound_digest", False),
        (3, "timing", "live_lookup"),
        (3, "attempt", True),
    ]
    for index, field, bad in negatives:
        facts = deepcopy([write, move, attr, execution])
        facts[index][field] = bad
        assert not assembler._cases(facts), (index, field)
    # 同一进程的写入也不能覆盖执行前的删除、换 inode 或内容反证。
    direct = {
        **execution,
        "observation_id": "direct-write",
        "kind": "write",
        "origin": "path_snapshot",
        "observed_at": write["observed_at"],
    }
    assert assembler._cases([direct, execution])
    for change in [
        {"kind": "remove", "object": ""},
        {"object": "88:19"},
        {"stamp": "21:1:0"},
    ]:
        other = {
            **write,
            "path": execution["path"],
            "observed_at": attr["observed_at"],
            **change,
        }
        retired = set()
        assert not assembler._cases([direct, other, execution], retired=retired)
        assert retired == {("ohos", "board", execution["observation_id"])}
        other["observed_at"] = execution["observed_at"] + timedelta(milliseconds=1)
        assert assembler._cases([direct, other, execution])

    # 新增属性预算不能截短原本有效的长改名链。
    chain = []
    for index in range(40):
        chain.append(
            {
                **move,
                "observation_id": f"mv-{index}",
                "from_path": chain[-1]["path"] if chain else write["path"],
                "path": execution["path"] if index == 39 else f"{write['path']}-{index}",
                "move_id": 100 + index,
                "observed_at": write["observed_at"] + timedelta(milliseconds=index + 1),
            }
        )
    assert assembler._cases([write, *chain, {**execution, "changed": move["changed"]}])
    print(f"EXEC_OBJECT_CONFLICT_PASS rejected={len(negatives) + 3} renames=40")


async def test_exec_object_index(timeline_db):
    import importlib

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import text

    version = importlib.import_module("migrations.versions.0063_probe_file_path")

    def migrate(conn):
        with Operations.context(MigrationContext.configure(conn)):
            version.downgrade()
            version.upgrade()

    async with timeline_db() as db, db.begin():
        conn = await db.connection()
        await conn.run_sync(migrate)
        await db.execute(text("SET LOCAL enable_seqscan=off"))
        path = correlation_worker._FILE_PATH
        stmt = select(m.BehaviorObservation.observation_id).where(
            path.is_not(None),
            path == "/data/local/tmp/object",
            m.BehaviorObservation.source_tenant_id == "ohos",
            m.BehaviorObservation.connector_id == "board",
            correlation_worker._BOOT == OTHER_BOOT,
            m.BehaviorObservation.observed_at >= datetime(2026, 1, 1, tzinfo=UTC),
        )
        sql = stmt.compile(dialect=conn.dialect, compile_kwargs={"literal_binds": True})
        plan = "\n".join(await db.scalars(text("EXPLAIN " + str(sql))))
        assert "ix_probe_file_path" in plan, plan
    print("EXEC_OBJECT_INDEX_PASS upgrade=1 downgrade=1 lookup=1")
