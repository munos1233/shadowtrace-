"""实际接入、增量与历史重建、授权、领取、告警移交和稳定翻页的联合验收。"""

import asyncio
import json
import os
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

from app.api.v1 import incidents
from app.core.auth import Principal
from app.db import models as m
from app.services import cross_domain_case, incident_work
from tests.unit import test_ordered_evidence as signed
from tests.unit import test_probe_chain_verdict as endpoint
from tests.unit.test_ohos_probe_adapter import _sign_uplink
from tests.unit.test_ohos_probe_business_rework3 import harness as harness
from tests.unit.test_ohos_probe_policy_admission import _canary, _exec
from tests.unit.test_ohos_probe_timeline import timeline_db as timeline_db

pytestmark = pytest.mark.asyncio
audit_db = signed.audit_db


def allow(tenant, user, devices, visible):
    Path(os.environ["OHOS_PROBE_ACCESS_POLICY"]).write_text(
        json.dumps(
            dict(
                tenant_id=tenant,
                devices=devices,
                subjects={user: dict(read=visible, investigate=visible)},
            )
        )
    )


def decision(item, op):
    return dict(
        operation=op,
        publication_version=item["publication_version"],
        revision=item["work"]["revision"],
        reason="人工核实业务审计记录",
    )


async def test_legacy_continuity_background_and_correction(audit_db, tmp_path, monkeypatch):
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(tmp_path / "policy.json"))
    allow("lab", "reader", ["A", "B"], ["A"])
    principal = Principal(subject="reader", tenant_id="lab", roles=["analyst"])
    for key, second in [("login", 0), ("read", 2), ("upload", 4)]:
        await signed.send(audit_db, key, second, instance=None)
    await signed.sessions.drain(audit_db)
    first = await incidents.list_incidents(principal, audit_db, priority=True)
    item = first.cross_domain[0]
    cid = item["incident_id"]

    async def detail(**kwargs):
        return await incidents.get_cross_domain_incident(cid, principal, audit_db, **kwargs)

    async def work(row, op):
        return await incidents.update_work(
            cid,
            incident_work.Decision(
                **decision(row, op), outcome="risk_accepted" if op == "review" else None
            ),
            principal,
            audit_db,
        )

    for op in ("claim", "review", "resolve"):
        await work(item, op)
        item = await detail()
    await signed.send(audit_db, "ordinary", -10, instance=None, action="login", new_device=False)
    for i in range(40):
        await signed.send(
            audit_db, f"u-old-{i}", -2000 + i, instance=None, result="failure", upload_bytes=0
        )
    await signed.sessions.drain(audit_db)
    await audit_db.kw["bind"].dispose()
    await cross_domain_case.assemble_cross_domain(audit_db)
    after = await detail()
    for key in (
        "incident_id",
        "publication_version",
        "timeline",
        "risk_score",
        "candidate_ids",
        "work",
    ):
        assert after[key] == item[key]
    assert after["work"]["state"] == "resolved" and len(after["timeline"]) == 3
    bg = after["background"]
    assert bg["version"] == 2 and bg["total"] == 41
    assert {r["action"]: r["count"] for r in bg["summary"]} == {"login": 1, "egress_failed": 40}
    ids = set()
    for page in range(1, 6):
        data = await detail(background_page=page, context_version=bg["version"])
        ids.update(step["source_id"] for step in data["background"]["items"])
    assert len(ids) == 41
    await signed.send(audit_db, "u-extra", 5, instance=None, result="failure", upload_bytes=0)
    await signed.sessions.drain(audit_db)
    with pytest.raises(HTTPException) as stale:
        await detail(background_page=2, context_version=bg["version"])
    assert stale.value.status_code == 409
    assert (await detail())["work"] == item["work"]
    # 同一背景来源从失败改成被拒绝，重启后仍只能影响背景。
    await signed.send(
        audit_db, "u-extra", 5, version=2, instance=None, result="denied", upload_bytes=0
    )
    await signed.sessions.drain(audit_db)
    await cross_domain_case.assemble_cross_domain(audit_db)
    changed = await detail()
    assert changed["work"] == item["work"] and changed["publication_version"] == 1
    assert changed["background"]["total"] == 42 and changed["background"]["version"] == 4
    # 原来确认的外发被更正，仍有登录与读取链。不得沿用旧复核，也不能丢失分派或顺延。
    await signed.send(
        audit_db, "upload", 4, version=2, instance=None, result="failure", upload_bytes=0
    )
    await signed.sessions.drain(audit_db)
    corrected = await detail()
    assert (
        corrected["publication_version"] == 2
        and corrected["timeline"][-1]["action"] == "egress_failed"
    )
    assert corrected["risk_score"] < item["risk_score"]
    assert corrected["work"]["state"] == "reopened"
    assert (
        corrected["work"]["owner"] == "reader"
        and corrected["work"]["due_at"] == item["work"]["due_at"]
    )
    assert corrected["work"]["revision"] == 0 and not corrected["work"]["history"]
    assert (
        await incidents.list_incidents(principal, audit_db, priority=True, investigator="reader")
    ).queue_order == [cid]
    with pytest.raises(HTTPException) as stale:
        await work(item, "reopen")
    assert stale.value.status_code == 409
    assert (await work(corrected, "review"))["state"] == "reviewed"
    allow("lab", "reader", ["A", "B"], ["B"])
    with pytest.raises(HTTPException) as denied:
        await detail()
    assert denied.value.status_code == 404
    page = await incidents.list_incidents(principal, audit_db, priority=True, export_page=True)
    assert not page.export_rows and not page.queue_order and page.cross_domain_total == 0


async def test_dual_board_search_assessment_export(timeline_db, harness):
    send, api, _ = harness
    path = "/data/local/tmp/soccheck23_YGmzFajn/sample/part24.bin"
    for device in ("board", "other"):
        msg = _canary()
        msg["deviceId"] = device
        msg["payload"]["filePath"] = path
        await send(msg)
    await endpoint._drain(timeline_db)
    cli, grant = api()
    async with cli:
        grant(["board", "other"])

        async def page(expected, **where):
            res = await cli.get("incidents", params=dict(priority=True, export_page=True, **where))
            data = res.raise_for_status().json()
            assert data["alert_total"] == expected
            assert data["queue_order"] == [i["incident_id"] for i in data["export_rows"]]
            assert len(data["queue_order"]) == min(expected, where.get("page_size", 50))
            return data

        rule = "ransomware_canary"
        default = (await cli.get("incidents", params={"asset": path})).raise_for_status().json()
        assert default["alert_total"] == 2
        await page(2, asset=path)
        await page(2, rule=rule)
        await page(0, asset=path, rule="wrong")
        await page(0, asset=path + "%")
        await page(0, asset=path, account="100")
        both = dict(asset=path, rule=rule)
        one = await page(2, **both, page_size=1)
        two = await page(2, **both, page_size=1, queue_snapshot=one["queue_snapshot"], page=2)
        assert one["queue_order"] != two["queue_order"]
        for row in [*one["export_rows"], *two["export_rows"]]:
            assert row["priority_score"] == 95 and row["priority_level"] == "critical"
            assert row["detection_severity"] == "critical" and row["assessment_score"] is None
            assert "risk_score" not in row and path not in json.dumps(row)
        item = (await page(1, **both, device="board"))["alerts"][0]
        eid = item["event_id"]
        detail = (await cli.get("events/" + eid)).raise_for_status().json()
        assert detail["assessment_score"] is None and detail["assessment_confidence"] is None
        listing = (await cli.get("events")).raise_for_status().json()["items"]
        assert next(row for row in listing if row["event_id"] == eid)["assessment_score"] is None
        grant(["board"])
        assert (
            await cli.get(
                "incidents",
                params=dict(
                    priority=True,
                    export_page=True,
                    page_size=1,
                    page=2,
                    queue_snapshot=one["queue_snapshot"],
                    **both,
                ),
            )
        ).status_code == 409
        await page(0, **both, device="other")
        async with timeline_db() as db, db.begin():
            event = await db.get(m.SecurityEvent, eid)
            event.event_context_snapshot = {"risk_assessment": {"risk_score": 0, "confidence": 0.0}}
        scored = await page(1, **both)
        assert (
            scored["alerts"][0]["assessment_score"]
            == scored["export_rows"][0]["assessment_score"]
            == 0
        )
        detail = (await cli.get("events/" + eid)).raise_for_status().json()
        assert detail["assessment_score"] == detail["assessment_confidence"] == 0
        listing = (await cli.get("events")).raise_for_status().json()["items"]
        assert next(row for row in listing if row["event_id"] == eid)["assessment_score"] == 0
        async with timeline_db() as db, db.begin():
            event = await db.get(m.SecurityEvent, eid)
            event.severity = "high"
            event.risk_score, event.confidence = 80, 0.75
            event.event_context_snapshot = {
                "risk_assessment": {"risk_score": 80, "confidence": 0.75}
            }
        assessed = (await page(1, **both))["export_rows"][0]
        assert assessed["priority_score"] == 75 and assessed["assessment_score"] == 80
        assert assessed["detection_severity"] == "critical"
        assert assessed["device_id"] == "board" and assessed["event_id"] == eid
        detail = (await cli.get("events/" + eid)).raise_for_status().json()
        assert (
            detail["detection_severity"] == "critical" and detail["assessment_confidence"] == 0.75
        )
        async with timeline_db() as db, db.begin():
            source = await db.scalar(
                select(m.SourceObject).where(m.SourceObject.connector_id == "board")
            )
            source.normalized = dict(source.normalized, withdrawn=True)
        await page(0, **both)


async def test_urgent_replay_scope_snapshot_and_export(timeline_db, harness):
    send, api, _ = harness
    for msg in (_canary(), _exec("important", severity="CRITICAL")):
        await send(msg)
        await send(msg)
    await endpoint._drain(timeline_db)
    cli, _ = api()
    allow("ohos", "analyst3", ["board", "other"], ["board"])
    async with cli:
        path = "incidents?priority=true&page_size=1&export_page=true"
        first = (await cli.get(path)).raise_for_status().json()
        assert (
            first["alert_total"] == 2
            and first["incident_total"] == first["cross_domain_total"] == 0
        )
        assert len(first["alerts"]) == len(first["queue_order"]) == 1
        assert first["export_rows"][0]["incident_id"] == first["queue_order"][0]
        assert set(first["export_rows"][0]).isdisjoint({"title", "raw_alert_snapshot", "evidence"})
        all_rows = (await cli.get("incidents?priority=true")).raise_for_status().json()
        assert len(set(all_rows["queue_order"])) == 2
        other = next(x for x in all_rows["alerts"] if x["incident_id"] not in first["queue_order"])
        action = "incidents/" + other["incident_id"] + "/work"
        escalated = await cli.post(action, json=decision(other, "escalate"))
        assert escalated.status_code == 200, escalated.text
        cursor = first["queue_snapshot"]
        next_page = path + "&page=2&queue_snapshot=" + cursor
        await timeline_db.kw["bind"].dispose()
        second = (await cli.get(next_page)).raise_for_status().json()
        assert second["queue_changed"] and second["queue_order"] == [other["incident_id"]]
        assert second["export_rows"][0]["state"] == "escalated"
        assert (await cli.get(next_page + "&risk=high")).status_code == 409
        assert (await cli.get(path)).json()["queue_order"] == second["queue_order"]
        claim = decision(second["alerts"][0], "withdraw")
        statuses = await asyncio.gather(*(cli.post(action, json=claim) for _ in range(2)))
        assert sorted(r.status_code for r in statuses) == [200, 409]
        # 普通行更新保留领取状态。实际证据更正才使旧页面失效。
        async with timeline_db() as db, db.begin():
            await db.execute(
                update(m.SecurityEvent)
                .where(m.SecurityEvent.event_id == other["event_id"])
                .values(row_version=m.SecurityEvent.row_version + 1)
            )
        mine = (await cli.get("incidents?priority=true&investigator=analyst3")).json()
        assert (
            mine["queue_order"] == second["queue_order"]
            and mine["alerts"][0]["work"]["state"] == "investigating"
        )
        active = mine["alerts"][0]
        assert active["publication_version"] == other["publication_version"]
        async with timeline_db() as db, db.begin():
            await db.execute(
                update(m.SecurityEvent)
                .where(m.SecurityEvent.event_id == other["event_id"])
                .values(raw_alert_snapshot={"corrected": True})
            )
        changed = (await cli.get("incidents?priority=true&investigator=analyst3")).json()["alerts"][
            0
        ]
        assert changed["work"]["state"] == "reopened"
        assert changed["publication_version"] > active["publication_version"]
        assert (await cli.post(action, json=decision(active, "review"))).status_code == 409
        assert (await cli.post(action, json=claim)).status_code == 409
        allow("ohos", "analyst3", ["board", "other"], ["other"])
        assert (await cli.get(next_page)).status_code == 409
        invisible = (await cli.get(path)).raise_for_status().json()
        assert (
            not invisible["alert_total"]
            and not invisible["queue_order"]
            and not invisible["export_rows"]
        )
        assert (await cli.post(action, json=claim)).status_code in (403, 404)
        assert (await cli.get("events/" + other["event_id"])).status_code in (403, 404)


async def test_single_event_promoted_without_reassignment(timeline_db, harness, monkeypatch):
    send, api, _ = harness
    write, execute, connect = endpoint._messages("promoted", 170)
    execute["detection"] = {"severity": "CRITICAL", "ruleId": "promotion_rule"}
    monkeypatch.setenv("OHOS_PROBE_TOKEN", "queue-fixture")
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"board": "board-fixture"}))

    def signed_frame(msg):
        return _sign_uplink(msg, token="queue-fixture", device_secret="board-fixture")

    await send(signed_frame(execute))
    await endpoint._drain(timeline_db)
    cli, _ = api()
    allow("ohos", "analyst3", ["board"], ["board"])
    async with cli:
        path = "incidents?priority=true&export_page=true"
        path += "&rule=promotion_rule"
        alert = (await cli.get(path)).raise_for_status().json()["alerts"][0]
        action = "incidents/" + alert["incident_id"] + "/work"
        assert (await cli.post(action, json=decision(alert, "claim"))).status_code == 200
        for message in (write, connect):
            await send(signed_frame(message))
            await endpoint._drain(timeline_db)
            page = (await cli.get(path)).raise_for_status().json()
            assert page["alert_total"] == 0 and len(page["queue_order"]) == 1
            case = page["incidents"][0]
            assert case["work"]["owner"] == "analyst3" and case["work"]["mine"]
            assert case["work"]["risk_level"] == "critical"
            assert case["work"]["due_at"] == alert["work"]["due_at"]
            assert page["export_rows"][0]["owner"] == "analyst3"
            assert (await cli.post(action, json=decision(alert, "claim"))).status_code == 404
        async with timeline_db() as db:
            assert not await db.scalar(select(m.Action))
            assert (await db.scalar(select(m.SecurityEvent))).status == "new"


async def test_assignment_after_withdrawal_and_two_investigators(audit_db, tmp_path, monkeypatch):
    policy = tmp_path / "access.json"
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(policy))
    policy.write_text(
        json.dumps(
            dict(
                tenant_id="lab",
                devices=["A"],
                subjects={name: dict(read=["A"], investigate=["A"]) for name in ("alice", "bob")},
            )
        )
    )
    people = [Principal(subject=n, tenant_id="lab", roles=["analyst"]) for n in ("alice", "bob")]
    for k, ts in [("login", 0), ("upload", 2)]:
        await signed.send(audit_db, k, ts)
    await signed.sessions.drain(audit_db)

    async def page():
        return await incidents.list_incidents(people[0], audit_db, priority=True)

    original = (await page()).cross_domain[0]
    cid = original["incident_id"]

    async def claim(actor):
        return await incidents.update_work(
            cid, incident_work.Decision(**decision(original, "claim")), actor, audit_db
        )

    responses = await asyncio.gather(*(claim(p) for p in people), return_exceptions=True)
    assert len([r for r in responses if isinstance(r, HTTPException) and r.status_code == 409]) == 1
    winner = next(p.subject for p, r in zip(people, responses, strict=True) if isinstance(r, dict))
    await signed.send(audit_db, "upload", 2, version=2, withdrawn=True)
    await signed.sessions.drain(audit_db)
    assert not (await page()).queue_order
    await signed.send(audit_db, "upload", 2, version=3)
    await signed.sessions.drain(audit_db)
    again = (await page()).cross_domain[0]
    assert again["incident_id"] == cid
    assert again["work"]["owner"] == winner
    assert again["work"]["due_at"] == original["work"]["due_at"]
    assert again["work"]["state"] == "reopened" and again["work"]["revision"] == 0


async def test_snapshot_insert_and_expiry(timeline_db, harness):
    from datetime import UTC, datetime, timedelta

    send, api, _ = harness
    for name in ("one", "two"):
        await send(_exec(name, severity="CRITICAL"))
    await endpoint._drain(timeline_db)
    cli, _ = api()
    async with cli:
        path = "incidents?priority=true&page_size=1"
        first = (await cli.get(path)).raise_for_status().json()
        token = first["queue_snapshot"]
        async with timeline_db() as db, db.begin():
            event = await db.scalar(select(m.SecurityEvent))
            db.add(
                m.SecurityEvent(
                    event_id="additional",
                    event_type=event.event_type,
                    title="追加",
                    severity="critical",
                    creation_source_ref={
                        **event.creation_source_ref,
                        "source_object_id": "additional",
                    },
                )
            )
        continuation = path + "&page=2&queue_snapshot=" + token
        second = (await cli.get(continuation)).raise_for_status().json()
        assert second["alert_total"] == first["alert_total"] == 2 and second["queue_changed"]
        assert len(set(second["queue_order"] + first["queue_order"])) == 2
        assert "alert-additional" not in second["queue_order"]
        assert (await cli.get(path)).json()["alert_total"] == 3
        async with timeline_db() as db, db.begin():
            await db.execute(
                update(m.QueueSnapshot)
                .where(m.QueueSnapshot.token == token)
                .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
            )
        assert (await cli.get(continuation)).status_code == 409
