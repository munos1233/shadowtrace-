"""复用复审工作树合成签发源，经真实验签、重算和受权 HTTP 查询核对业务组合。"""

import json
import os
from datetime import datetime, timedelta
from urllib.parse import urlsplit

import pytest
import recheck_soc_business_20261222 as replay
from app.db import models as orm
from app.services.cross_domain_case import assemble_cross_domain
from sqlalchemy import select

timeline_db = replay.timeline_db
pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def local_only():
    url = urlsplit(os.getenv("EDR_PROBE_TIMELINE_PG_URL", ""))
    if url.hostname not in {"127.0.0.1", "localhost"} or url.path != "/post5_fixture":
        pytest.skip("只允许使用本机临时 post5_fixture")


async def test_signed_export_and_alias_scope(timeline_db, tmp_path, monkeypatch):
    client, key, auth, access = replay.signed.setup(tmp_path, monkeypatch, timeline_db)
    login, read, upload = replay.records("export", fresh=True)
    now = datetime.fromisoformat(login["occurred_at"])
    approval = {
        "approval_id": "approval-test",
        "task_id": "job-test",
        "target": upload["destination"],
        "action": "egress",
        "valid_from": now.isoformat(),
        "valid_until": (now + timedelta(hours=1)).isoformat(),
    }
    upload.update(
        exception="authorized_export",
        task_id="job-test",
        destination_trust="untrusted",
        destination_new=False,
        exception_scope=approval,
    )
    async with client:
        await replay.signed.submit(client, key, upload, status=403)
        grants = json.loads(auth.read_text())
        grants["integration"]["exceptions"].append("authorized_export")
        auth.write_text(json.dumps(grants))
        await replay.feed(client, key, timeline_db, upload, read, login, upload)
        assert not await replay.rows(client)
        changed = dict(
            upload, version=2, exception_scope=dict(approval, target="other")
        )
        await replay.feed(client, key, timeline_db, changed, changed)
        row = (await replay.rows(client))["export"]
        detail = await replay.detail(client, row)
        assert (
            detail["risk_score"] == 82
            and "exception_out_of_scope" in detail["risk_reasons"]
        )
        steps = detail["timeline"]
        assert steps[-1]["evidence"]["exception_reason"] == "target_mismatch"
        for raw in (
            read["read_object"],
            upload["destination"],
            "job-test",
            "approval-test",
        ):
            assert raw not in json.dumps(detail)
        aliases = [
            steps[1]["evidence"]["resource_alias"],
            steps[-1]["evidence"]["destination_alias"],
        ]

        async def count(asset):
            result = await client.get("incidents", params={"asset": asset})
            return result.raise_for_status().json()["cross_domain_total"]

        assert [await count(asset) for asset in aliases] == [1, 1]
        assert [
            await count(raw) for raw in (read["read_object"], upload["destination"])
        ] == [0, 0]
        policy = json.loads(access.read_text())
        policy["subjects"]["reader"]["read"] = ["second"]
        access.write_text(json.dumps(policy))
        assert [await count(asset) for asset in aliases] == [0, 0]
        assert (
            await client.get("cross-domain-incidents/" + row["incident_id"])
        ).status_code == 404


async def test_signed_privilege_change_and_replay(timeline_db, tmp_path, monkeypatch):
    client, key = replay.fixture(timeline_db, tmp_path, monkeypatch)
    login, read, upload = replay.records("rights")
    read.update(action="bulk_read")
    grant = replay.offset(
        login,
        "-rights",
        4,
        action="privilege_change",
        privilege="data",
        privilege_direction="elevate",
        privilege_level="admin",
    )
    async with client:
        await replay.feed(client, key, timeline_db, upload, read, grant, login)
        row = (await replay.rows(client))["rights"]
        assert "anomalous-privilege-transfer-v1" in row["sequence_ids"]
        assert "admin_granted" in row["risk_reasons"]
        await replay.feed(
            client,
            key,
            timeline_db,
            dict(grant, version=2, privilege_direction="reduce"),
        )
        await timeline_db.kw["bind"].dispose()
        await assemble_cross_domain(timeline_db)
        changed = (await replay.rows(client))["rights"]
        assert row["incident_id"] == changed["incident_id"]
        assert "admin_granted" not in changed["risk_reasons"]
        assert "anomalous-privilege-transfer-v1" not in changed["sequence_ids"]
        assert changed["risk_score"] == 90
        async with timeline_db() as db:
            assert not await db.scalar(select(orm.Action))
            assert not await db.scalar(select(orm.InvestigationIntent))


async def test_cumulative_limit_and_replay_order():
    from app.detection.operators.event_sequence import _StepRef, selected_sequences
    from app.detection.sequences.releases import CUMULATIVE_TRANSFER

    start = datetime.fromisoformat("2026-12-22T00:00:00+00:00")

    def step(key, offset, action, category, **attrs):
        return _StepRef(
            key, start + timedelta(seconds=offset), action, category, 1, attrs
        )

    login = step("login", 0, "login", "identity")
    reads = [
        step(
            f"r{i:05d}",
            i + 1,
            "sensitive_access",
            "data_access",
            quantity=1,
            resource_alias="one",
        )
        for i in range(1500)
    ]
    upload = step(
        "upload", 1600, "egress", "data_exfiltration", destination_trust="untrusted"
    )
    for count in (999, 1000, 1500):
        source = [login, *reads[:count], upload]
        # 算子入口已做主体分区与签发校验，这里单独验收分页后归并的容量与顺序。
        rows = list(selected_sequences(source, CUMULATIVE_TRANSFER))
        assert rows == list(
            selected_sequences(source[::-1] + source, CUMULATIVE_TRANSFER)
        )
        if count < 1000:
            assert not rows
            continue
        ((matched, _),) = rows
        proof = matched[1].normalized_attributes["read_window"]
        assert len(proof["refs"]) == proof["reported_quantity"] == 1000
        assert proof["distinct_resources"] == 1 and proof["may_repeat"]
        assert proof["lower_bound"] == (count > 1000)
