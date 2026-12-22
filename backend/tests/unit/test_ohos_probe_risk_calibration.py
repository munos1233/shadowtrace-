"""探针实帧、网关、临时 PG 与分析员看板。"""

import importlib
import json
import os
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select, text
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.db import models as m
from app.ingestion.probe_signals import interpret
from app.services import event_alert_groups as board


def samples(*, queries=False):
    if not (path := os.getenv("EDR_RISK_FRAMES")):
        pytest.skip("使用 tools/test_risk_calibration.sh 生成实帧")
    rows = [frame(r["eventId"]) | r for r in map(json.loads, Path(path).read_text().splitlines())]
    assert len(rows) == 26
    return rows[22:] if queries else rows[:22]


@pytest.mark.asyncio
async def test_query_expression_revision(timeline_db, harness):
    send, _, _ = harness
    rows = samples(queries=True)
    for row in rows:
        assert project(row)["command_line_signal"]["argument_role"] == "query_expression"
        await send(row)
    await timeline_db.kw["bind"].dispose()
    for row in reversed(rows):
        await send(row)
    async with timeline_db() as db:
        stored = list(await db.scalars(select(m.SourceObject)))
        assert len(stored) == 2
        for src in stored:
            assert src.current_state_version == 2
            assert src.normalized["command_line_signal"]["entropy_milli"] == 4750
            assert src.normalized["command_line_signal"]["argument_role"] == "query_expression"
            assert not src.normalized.get("command_candidate")
        assert not await db.scalar(select(func.count()).select_from(m.SecurityEvent))
        # 事件根按执行归并，行为证据按修订保留。补传必须复用同一版本。
        history = list(await db.scalars(select(m.BehaviorObservation)))
        assert len(history) == 4
        for src in stored:
            versions = [obs for obs in history if obs.source_object_id == src.source_object_id]
            assert len(versions) == len({obs.source_revision for obs in versions}) == 2
    print("QUERY_ROLE_PG_PASS frames=4 roots=2 revisions=2 observations=4 alerts=0")


def project(msg):
    return build_source_alert(translate_security_event(msg)).normalized


def test_risk_calibration_contract():
    rows = samples()
    for row, old, new in [(rows[0], "HIGH", "medium"), (rows[9], "CRITICAL", "high")]:
        msg = row | {"detection": row["detection"] | {"severity": old}}
        assert project(msg)["severity"] == new
        assert project(msg)["reported_probe_severity"] == old.lower()
        grade = interpret(msg, old.lower())
        assert grade["current"] == new and grade["status"] == "reclassified"
        for signal in ({"iocMatched": True}, {"ruleIds": ["independent"]}, {"alert": True}):
            independent = msg | {"detection": msg["detection"] | signal}
            assert project(independent)["severity"] == old.lower()
            assert interpret(independent, old.lower())["current"] == old.lower()
        for signal in ({"explicitAlert": True}, {"chainRuleId": "independent"}):
            assert project(msg | {"payload": msg["payload"] | signal})["severity"] == old.lower()
        assert project(msg | {"schemaVersion": "2.0"})["severity"] == old.lower()
    legacy = rows[9] | {"detection": {"severity": "CRITICAL"}}
    for change in ({"perms": None}, {"perms": "rwxp"}, {"mappingBasis": "memfd"}):
        assert project(legacy | {"payload": legacy["payload"] | change})["severity"] == "critical"
    assert project(rows[6])["severity"] == "high"
    assert project(rows[7])["severity"] == "medium"
    outer, inner = rows[18:20]
    assert project(outer)["command_candidate"][7:] == project(inner)["command_candidate"][6:]
    for change in ({"parentStartTicks": 0}, {"ancestors": []}, {"ppid": 1}, {"execGen": 0}):
        assert not project(inner | {"subject": inner["subject"] | change}).get("command_candidate")
    for change in ({"identityConflict": True}, {"processIdentityTiming": "live_lookup"}):
        assert not project(inner | {"payload": inner["payload"] | change}).get("command_candidate")
    for change in (
        {"processObserverId": "1-2"},
        {"bootId": "22222222-2222-2222-2222-222222222222"},
        {"subject": inner["subject"] | {"uid": 1}},
    ):
        assert project(inner | change)["command_candidate"] != project(inner)["command_candidate"]
    strong = outer | {"detection": {"severity": "CRITICAL", "ruleId": "sha", "iocMatched": True}}
    assert project(strong)["auto_investigate"] and not project(strong).get("command_candidate")


@pytest.mark.asyncio
async def test_risk_calibration_replay(timeline_db, harness):
    send, api, _ = harness
    rows = samples()
    # 实板有一侧匹配高熵，另一侧匹配 Base64。不能拿分类或长度代替父子身份证据。
    rows[19]["payload"]["commandLineSignal"]["kind"] = "high_entropy"
    for msg in reversed(rows):
        await send(msg)
    await timeline_db.kw["bind"].dispose()
    for msg in rows:
        await send(msg)
    version = importlib.import_module("migrations.versions.0062_probe_command_pair")

    def migrate(conn):
        with Operations.context(MigrationContext.configure(conn)):
            version.downgrade()
            version.upgrade()

    async with timeline_db() as db, db.begin():
        conn = await db.connection()
        await conn.run_sync(migrate)
        await db.execute(text("SET LOCAL enable_seqscan=off"))
        query = (
            board._filtered(None, board.GroupFilters(), "alerts")
            .select()
            .compile(dialect=conn.dialect, compile_kwargs={"literal_binds": True})
        )
        plan = "\n".join(await db.scalars(text("EXPLAIN " + str(query))))
        assert "ix_probe_command_pair" in plan
        for model in (m.SourceObject, m.BehaviorObservation):
            assert await db.scalar(select(func.count()).select_from(model)) == len(rows)
        sources = {s.source_object_id: s for s in await db.scalars(select(m.SourceObject))}
        alerts = {
            a.creation_source_ref["source_object_id"]: a
            for a in await db.scalars(select(m.SecurityEvent))
        }
        assert len(alerts) == 13
        for i in range(1, 6):
            src = sources[f"risk-{i}"]
            assert f"risk-{i}" not in alerts and src.normalized["parameter_risk"] == "unknown"
            assert "secret-fixture" not in json.dumps([src.raw_payload, src.normalized])
        for i in range(19, 23):
            norm = alerts[f"risk-{i}"].raw_alert_snapshot["normalized"]
            assert norm["auto_investigate"] is False and norm["command_candidate"]
            assert norm["probe_policy_evidence"]["reason"] == "encoded_argument_only"
        assert alerts["risk-11"].severity == "critical" and alerts["risk-10"].severity == "high"
        assert alerts["risk-15"].severity == alerts["risk-16"].severity == "critical"

    client, grant = api()
    async with client:

        async def get(path):
            resp = await client.get("events/" + path)
            assert resp.status_code == 200, resp.text[:300]
            return resp.json()

        telemetry = (await get("alert-groups?category=telemetry"))["items"]
        params = [g for g in telemetry if g["event_name"] == "PERSIST_PARAM_MODIFIED"]
        assert sorted(g["event_count"] for g in params) == [1, 1, 5], params
        group = next(g for g in params if g["event_count"] == 5)
        path = "alert-groups/" + group["group_id"] + "/members"
        members = (await get(path))["items"]
        assert all(x["parameter_batch"] == 1 for x in members)
        assert [x["parameter_sequence"] for x in members] == [1, 2, 3, 4, 5]
        assert [x["parameter_key"] for x in members] == [r["payload"]["paramKey"] for r in rows[:5]]
        assert all(
            x["parameter_transition"] == "first_seen" and x["parameter_risk"] == "unknown"
            for x in members
        )
        groups = (await get("alert-groups"))["items"]
        pairs = [g for g in groups if g["event_name"] == "PROC_EXEC"]
        assert len(pairs) == 2 and all(g["event_count"] == 2 for g in pairs), pairs
        flags = []
        generations = set()
        for g in pairs:
            pair = (await get("alert-groups/" + g["group_id"] + "/members"))["items"]
            assert [x["command_role"] for x in pair] == ["parent", "child"]
            generations.update(x["command_generation"] for x in pair)
            flags.append([x["explicit_option"] for x in pair])
        assert generations == {"3006/6012/2", "3008/6013/2", "3015/6030/2", "3017/6031/2"}
        assert sorted(flags) == [[False, False], [True, True]]
        for idx in (7, 10, 11, 19, 21):
            alert = alerts[f"risk-{idx}"]
            assert (await get(alert.event_id))["probe_grade"]["current"] == alert.severity
        grant([])
        hidden = await client.get("events/" + path)
        assert hidden.status_code in (403, 404) or hidden.json()["total"] == 0
    print("RISK_PG_PASS sources=22 observations=22 alerts=13 parameters=5 pairs=2")


@pytest.mark.asyncio
async def test_risk_calibration_conflicts(timeline_db, harness):
    send, _, _ = harness
    rows = samples()
    parent, child = rows[18:20]

    async def sizes():
        async with timeline_db() as db:
            groups = await board.list_groups(db, None, board.GroupFilters(page_size=100))
            sizes = []
            for group in groups.items:
                members = await board.list_members(db, None, board.BoardFilters(), group.group_id)
                assert members.total == group.event_count
                sizes.append(group.event_count)
            return sorted(sizes)

    await send(child)
    assert await sizes() == [1]
    await send(parent)
    assert await sizes() == [2]
    sibling = child | {
        "eventId": "sibling",
        "deliveryId": frame("sibling")["deliveryId"],
        "subject": child["subject"] | {"pid": 3010, "startTicks": 6019},
    }
    await send(sibling)
    assert await sizes() == [1, 1, 1]

    def conflict(msg):
        root = msg["eventId"]
        name = root + "-rev-1"
        return msg | {
            "eventId": name,
            "deliveryId": frame(name)["deliveryId"],
            "execRevision": {"rootId": root, "number": 1},
            "payload": msg["payload"]
            | {"revision": True, "revises": root, "identityConflict": True},
            "detection": {"severity": "LOW", "iocMatched": False},
        }

    await send(conflict(sibling))
    assert await sizes() == [1, 2]
    await send(conflict(child))
    await send(child)
    assert await sizes() == [1, 1, 1]

    for index, delay in enumerate((-1, 5001, 5000, 1)):
        anchor = 1797489000000 + index * 10000 - 2
        for role, msg in enumerate((parent, child)):
            name = f"boundary-{index}-{role}"
            subject = msg["subject"].copy()
            if index == 3 and role:
                subject["ancestors"] = [subject["ancestors"][0] | {"execGen": 5}]
            await send(
                msg
                | {
                    "eventId": name,
                    "deliveryId": frame(name)["deliveryId"],
                    "subject": subject,
                    "timestampMs": anchor + role * delay,
                    "processObserverId": f"43-{index + 3}",
                }
            )
    assert await sizes() == [1] * 9 + [2]
