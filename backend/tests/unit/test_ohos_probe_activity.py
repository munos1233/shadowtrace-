"""实板业务第四批回放。测试库、文件与网关状态均为本机临时夹具。"""

import asyncio
import importlib
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import HTTPException
from sqlalchemy import func, select, text

from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.ransomware import board_key
from app.adapters.ohos_probe.runtime import install_probe_hooks
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer
from app.api.v1 import deps, incidents
from app.core.auth import Principal
from app.db import models, session
from app.ingestion.probe_signals import interpret
from app.services import event_alert_groups as board
from app.services import probe_incident_assembler as assembler
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from app.services.probe_review import model_facts, snapshot
from tests.unit.test_ohos_probe_user_session import _MemoryRedis
from tests.unit.test_p1_4_incidents import BOOT, OTHER_BOOT, TENANT, _obs
from tests.unit.test_p1_4_incidents import incident_db as _fixture

incident_db = _fixture

pytestmark = pytest.mark.asyncio
Note = models.ProbePendingCorrelation
Obs = models.BehaviorObservation
analyst = Principal(subject="a", tenant_id=TENANT, roles=["analyst"])


def weak(i):
    row = _obs(
        f"w{i}",
        "write",
        f"/data/local/tmp/sample/{i}",
        1,
        observation="fd_candidate" if 377 <= i < 491 else "unattributed",
    )
    if i >= 491:
        row.normalized_attributes.update(fileObjectId=f"1:{i}", fileIdentitySource="path_snapshot")
    return row


async def test_backlog(incident_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    async with incident_db() as db, db.begin():
        db.add_all(weak(i) for i in range(576))
    results = await asyncio.gather(
        *(assembler.assemble_probe_incidents(incident_db) for _ in range(2))
    )
    assert sorted(row["pending"] for row in results) == [0, 576]
    async with incident_db() as db:
        chunks = list(await db.scalars(select(Note.observation_ids)))
        assert len(chunks) == 10 and max(map(len, chunks)) == 64
    result = await incidents.list_incidents(analyst, incident_db)
    assert result.pending_total == 1 and result.incident_total == 0
    (item,) = result.pending
    assert item["reason_counts"] == {
        "missing_file_identity": 377,
        "object_only": 85,
        "fd_candidate": 114,
    }
    assert item["distinct_objects"] == 85 and item["observation_count"] == 576
    key = item["note_id"]
    seen = []
    for i in range(1, 10):
        page = await incidents.pending_sources(key, analyst, incident_db, i, 64)
        seen.extend(m["source_object_id"] for m in page["items"])
    assert len(set(seen)) == len(seen) == 576
    print("ACTIVITY_BACKLOG_PASS facts=576 blocks=10 batches=1 objects=85")
    async with incident_db() as db, db.begin():
        revised = _obs("fixed", "write", "/data/local/tmp/sample/7", 1)
        revised.supersedes_observation_id = "w7"
        db.add(revised)
    assert (await incidents.pending_sources(key, analyst, incident_db))["total"] == 575
    await assembler.assemble_probe_incidents(incident_db)
    assert (await incidents.pending_sources(key, analyst, incident_db))["total"] == 575
    async with incident_db() as db:
        assert sum(map(len, await db.scalars(select(Note.observation_ids)))) == 575
    monkeypatch.setattr(incidents, "_scope", lambda p: (TENANT, frozenset({"other"})))
    assert (await incidents.list_incidents(analyst, incident_db)).pending_total == 0
    with pytest.raises(HTTPException) as err:
        await incidents.pending_sources(key, analyst, incident_db)
    assert err.value.status_code == 404


async def test_scope_page(incident_db):
    async with incident_db() as db, db.begin():
        for i in range(21):
            db.add(_obs(str(i), "write", "/data/local/tmp/a", i * 10, observation="fd_candidate"))
        for i, boot in enumerate([OTHER_BOOT, "", "", BOOT]):
            row = _obs(
                f"boot{i}", "write", "/data/local/tmp/b", 0, boot=boot, observation="unattributed"
            )
            if i == 3:
                row.source_product = "other"
            db.add(row)
        row = weak(0)
        row.source_tenant_id = "other"
        db.add(row)
    await assembler.assemble_probe_incidents(incident_db)
    pages = [await incidents.list_incidents(analyst, incident_db, None, i, 20) for i in (1, 2)]
    assert [len(r.pending) for r in pages] == [20, 5]
    assert len({item["note_id"] for p in pages for item in p.pending}) == 25


async def test_legacy_upgrade(incident_db):
    version = importlib.import_module("migrations.versions.0059_probe_activity")

    def migrate(conn, step):
        with Operations.context(MigrationContext.configure(conn)):
            step()

    async with incident_db() as db, db.begin():
        db.add_all(weak(i) for i in range(75))
        await db.flush()
        conn = await db.connection()
        await conn.run_sync(migrate, version.downgrade)
        await db.execute(
            text("""INSERT INTO probe_pending_correlation
            (note_id,source_tenant_id,device_id,file_path,reason,observation_ids,idempotency_key)
            SELECT observation_id,source_tenant_id,connector_id,normalized_attributes->>'file_path',
            'missing_file_identity',jsonb_build_array(observation_id),observation_id
            FROM behavior_observation""")
        )
        await conn.run_sync(migrate, version.upgrade)
    assert (await assembler.assemble_probe_incidents(incident_db))["pending"] == 0
    async with incident_db() as db, db.begin():
        db.add(weak(75))
    await assembler.assemble_probe_incidents(incident_db)
    result = await incidents.list_incidents(analyst, incident_db)
    assert result.pending_total == 1 and result.pending[0]["observation_count"] == 76
    async with incident_db() as db, db.begin():
        assert await db.scalar(select(func.count()).select_from(Note)) == 2
        await (await db.connection()).run_sync(migrate, version.downgrade)
        assert await db.scalar(text("select count(*) from probe_pending_correlation")) == 76


async def test_rule_to_store(incident_db, monkeypatch, tmp_path):
    file = os.environ.get("EDR_RANSOMWARE_FRAMES")
    if not file:
        pytest.skip("use tools/test_business_rework4.sh for the C++ frames")
    frames = [json.loads(x) for x in Path(file).read_text().splitlines()]
    store = EventContextStore(_MemoryRedis(), incident_db)
    service = EventService(
        incident_db, store, degraded_flags=DegradedFlagService(store, incident_db)
    )
    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=service))
    monkeypatch.setattr(session, "get_session_factory", lambda: incident_db)
    monkeypatch.setattr(timeline, "get_session_factory", lambda: incident_db)

    def gateway(name):
        g = OhosProbeSessionManager(state_path=str(tmp_path / name))
        install_probe_hooks(OhosProbeTCPServer(session_manager=g))
        return g

    g = gateway("one")

    async def ingest(msg):
        result = await g.handle_message(msg, conn_token="board")
        assert result["status"] in ("ingested", "duplicate"), result

    activity = [x for x in frames if x["source"]["eventName"] == "RANSOMWARE_ACTIVITY"]
    combo = next(x for x in activity if x["payload"]["reason"] == "combined")
    for sample in activity:
        data = sample["payload"]
        severity = sample["detection"]["severity"].lower()
        grade = interpret(sample, severity)
        assert grade["current"] == severity and grade["facts"]["riskBasis"] == data["riskBasis"]
        assert board_key(sample, sample["bootId"])
        for bad in ({"archiveMoves": True}, {"riskBasis": "unknown"}):
            assert board_key(dict(sample, payload=data | bad), sample["bootId"]) is None
        if severity == "medium":
            previous = {**sample, "detection": sample["detection"] | {"severity": "HIGH"}}
            assert board_key(previous, sample["bootId"]) is None
            previous["payload"] = {**data, "evidenceVersion": 1}
            for k in ("riskBasis", "archiveMoves"):
                previous["payload"].pop(k)
            assert board_key(previous, sample["bootId"])
            if data["riskBasis"] in ("entropy_only", "same_extension"):
                assert interpret(previous, "high")["current"] == "medium"
    key = combo["eventId"]
    boot = combo["bootId"]
    assert board_key(combo, boot) and board_key(combo, boot) != board_key(combo, OTHER_BOOT)
    assert board_key(combo, "") is None
    pairs = combo["payload"]["objectPairs"]
    assert len(pairs) == 3 and all(not pair["writeAfterMove"] for pair in pairs)
    assert board_key(
        dict(combo, payload={k: v for k, v in combo["payload"].items() if k != "objectPairs"}), boot
    )

    for change in (
        {"representativeIds": ["a"] * 13},
        {"groupMs": combo["payload"]["firstMs"] - 1},
        {"renameCount": True},
        {"directory": "/foo/../mixed"},
        {"supportedObjects": 2},
        {"objectPairs": []},
        {"objectPairs": [pairs[0]] * 3},
        {"objectPairs": [dict(pairs[0], writeAfterMove=1), *pairs[1:]]},
        {"objectPairs": [dict(pairs[0], writeId=pairs[0]["moveId"]), *pairs[1:]]},
    ):
        assert board_key(dict(combo, payload=combo["payload"] | change), boot) is None
    assert (
        board_key(dict(combo, detection=combo["detection"] | {"lossyFields": ["directory"]}), boot)
        is None
    )

    await ingest(combo)

    async def read(event_id):
        async with incident_db() as db:
            stored = await db.scalar(
                select(models.SecurityEvent).where(
                    models.SecurityEvent.creation_source_ref["source_object_id"].astext == event_id
                )
            )
            assert stored
            assert stored.raw_alert_snapshot["normalized"]["auto_investigate"] is False
            policy = stored.raw_alert_snapshot["normalized"]["probe_policy_evidence"]
            assert policy["reason"] == "aggregate_without_attribution" and not policy["complete"]
        return await timeline.read_probe_timeline(stored.event_id)

    first = (await read(key)).entries[0][0].ransomware
    assert "combination" in first.gaps and not first.windows[0].references
    g = gateway("two")
    for msg in frames:
        if msg["source"]["layer"] == "KERNEL_INOTIFY" or msg in activity:
            await ingest(msg)
    await ingest(combo)
    current = await read(key)
    evidence = current.entries[0][0].ransomware
    assert len(evidence.windows) == 2 and evidence.windows[0].matched_objects >= 3, evidence
    assert "combination" not in evidence.gaps
    # 真实规则帧的改名目标必须经锚点自己的代表引用核对，修订失效后不能继续命中。
    async with incident_db() as db:
        anchor = await db.scalar(
            select(models.SecurityEvent).where(
                models.SecurityEvent.creation_source_ref["source_object_id"].astext == key
            )
        )
    investigator = Principal(
        subject="a", tenant_id=anchor.creation_source_ref["source_tenant_id"], roles=["analyst"]
    )
    target = next(
        r
        for r in evidence.windows[0].references
        if r.paired and r.file_path != combo["payload"]["filePath"]
    )

    async def filtered(path):
        result = await incidents.list_incidents(
            investigator,
            incident_db,
            priority=True,
            event_id=anchor.event_id,
            asset=path,
            rule=combo["detection"]["ruleId"],
            export_page=True,
        )
        assert len(result.export_rows) == result.alert_total
        return result.alert_total

    assert await filtered(target.file_path) == 1
    assert await filtered(target.from_path) == 1
    assert await filtered(target.file_path + ".alias") == 0
    async with incident_db() as db, db.begin():
        (await db.get(models.SourceObject, target.source_record_id)).current_state_version = 2
    assert await filtered(target.file_path) == 0
    async with incident_db() as db, db.begin():
        (await db.get(models.SourceObject, target.source_record_id)).current_state_version = 1
    view, _ = snapshot(current, [], "board", key)
    assert "activity" in view["gaps"] and "/private/" not in json.dumps(model_facts(view))
    async with incident_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.SourceObject)) == 667 + len(
            activity
        )
    async with incident_db() as db:
        groups = await board.list_groups(db, None, board.GroupFilters(page_size=100))
        batches = [group for group in groups.items if group.event_name == "RANSOMWARE_ACTIVITY"]
        assert len(batches) == 16 and sorted(g.event_count for g in batches) == [1] * 8 + [2] * 8, (
            batches
        )
        for batch in batches:
            page = await board.list_members(db, None, board.BoardFilters(), batch.group_id)
            assert page.total == batch.event_count
    for item in activity:
        details = (await read(item["eventId"])).entries[0][0].ransomware
        assert len(details.windows[0].references) == details.windows[0].claimed == 12
        if item["payload"]["reason"] == "combined":
            assert details.windows[0].matched_objects == 3 and "combination" not in details.gaps
            for pair in item["payload"]["objectPairs"]:
                assert pair["writeAfterMove"] == item["payload"]["directory"].endswith("/later")
        if "/expired/" in item["payload"]["directory"]:
            assert len(details.windows) == 1
    # 保持 inode、大小和 mtime 不变，只破坏一个端点。不能拿第四个样本替代声明的对象。
    async with incident_db() as db, db.begin():
        source = models.SourceObject
        row = await db.scalar(select(source).where(source.source_object_id == pairs[0]["moveId"]))
        original = row.raw_payload
        data = original["payload"]
        row.raw_payload = dict(original, payload=dict(data, fromPath=data["fromPath"] + ".alias"))
    broken = (await read(key)).entries[0][0].ransomware
    assert broken.windows[0].matched_objects == 2 and "combination" in broken.gaps
    async with incident_db() as db, db.begin():
        row = await db.scalar(select(source).where(source.source_object_id == pairs[0]["moveId"]))
        row.raw_payload = original
        for idx, oid in enumerate(combo["payload"]["highEntropyIds"]):
            row = await db.scalar(select(source).where(source.source_object_id == oid))
            if idx == 0:
                row.current_state_version = 2
            elif idx == 1:
                row.raw_payload = dict(row.raw_payload, bootId=OTHER_BOOT)
            else:
                row.raw_payload = dict(row.raw_payload, deviceId="foreign")
    refreshed = (await read(key)).entries[0][0].ransomware
    assert {"references", "combination"} <= set(refreshed.gaps)
    assert refreshed.windows[0].matched_objects == 0
    print("RANSOMWARE_PG_PASS", len(activity), "raw=667 restart=1 duplicate=1 invalidated=1")
