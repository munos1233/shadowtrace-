"""签发业务审计、影子规则、在线组案、升级重放、端侧时间线与告警板的联合验收。"""

from datetime import timedelta
from importlib import import_module

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import delete, select

from app.db import models as m
from app.detection.sequences.releases import ANOMALOUS_PRIVILEGE, TRANSFER_RULES
from app.services import cross_domain_case as cross
from app.services.incident_publication import current_candidate
from tests.unit import test_ordered_evidence as signed
from tests.unit import test_probe_chain_verdict as host
from tests.unit.test_ohos_probe_policy_admission import _exec

audit_db = signed.audit_db
harness = host.harness
timeline_db = host.timeline_db
send = signed.send
drain = signed.sessions.drain


async def install(factory):
    async with factory() as db, db.begin():
        db.add(
            signed.shadow._package(
                "signed",
                [
                    signed.shadow._rule(r, scope="signed-audit/issuer/main", max_scan=2)
                    for r in (*TRANSFER_RULES, ANOMALOUS_PRIVILEGE)
                ],
            )
        )


async def cases(factory):
    await drain(factory)
    async with factory() as db:
        return list(await db.scalars(select(m.CrossDomainIncident)))


def migrate(conn):
    with Operations.context(MigrationContext.configure(conn)):
        release = import_module("migrations.versions.0072_behavior_coverage")
        release.upgrade()
        release.upgrade()


@pytest.mark.asyncio
async def test_split_read_shadow_history_reversal(audit_db):
    await install(audit_db)
    await send(audit_db, "upload", 30)
    await send(audit_db, "login", 0, action="login")
    await send(audit_db, "r2", 11, quantity=600)
    assert (await send(audit_db, "r2", 11, quantity=600))["duplicate"]
    for device, instance, key in [("A", "different", "r3"), ("B", "present", "r4")]:
        await send(audit_db, key, 12, quantity=600, instance=instance, device=device)
    assert await cases(audit_db) == []
    await send(audit_db, "r1", 10, quantity=600)
    (case,) = await cases(audit_db)
    assert case.risk_score == 80 and len(case.observation_ids) == 4
    stats = case.baseline_state["read_window"]
    assert stats["reported_quantity"] == 1200 and stats["distinct_resources"] == 1
    assert stats["may_repeat"] and stats["read_count"] == 2
    query = select(m.CandidateDetection).where(current_candidate())
    async with audit_db() as db:
        windows = [
            r.provenance["sequence_step_matches"][1]["read_window"] for r in await db.scalars(query)
        ]
        assert len(windows) == 2 and windows[0] == windows[1] and len(windows[0]["refs"]) == 2
    await cross.assemble_cross_domain(audit_db)
    (same,) = await cases(audit_db)
    assert (case.publication_version, case.baseline_state) == (
        same.publication_version,
        same.baseline_state,
    )
    await send(audit_db, "r1", 10, quantity=100, version=2)
    async with audit_db() as db:
        assert not await db.scalar(query)
    assert await cases(audit_db) == []
    await send(audit_db, "r1", 10, quantity=400, version=3, read_object="other")
    (new,) = await cases(audit_db)
    assert new.baseline_state["read_window"]["distinct_resources"] == 2
    assert new.incident_id == case.incident_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "trust,new_device,expected",
    [("new", False, 74), ("unknown", False, 62), ("untrusted", True, 82), ("trusted", True, None)],
)
async def test_destination(audit_db, trust, new_device, expected):
    await send(audit_db, "login", 0, action="login", new_device=new_device, instance=None)
    await send(audit_db, "read", 10, instance=None)
    await send(audit_db, "upload", 30, destination_trust=trust, instance=None)
    result = await cases(audit_db)
    assert [r.risk_score for r in result] == ([] if expected is None else [expected])
    if expected:
        assert result[0].baseline_state["review_only"]
        assert "content_link_unconfirmed" in result[0].risk_reasons
        assert result[0].timeline[-1]["evidence"]["destination_alias"].startswith("destination-")
    await send(
        audit_db, "upload", 30, destination_trust=trust, instance=None, result="denied", version=2
    )
    assert await cases(audit_db) == []


@pytest.mark.asyncio
async def test_privilege_and_exceptions(audit_db):
    await install(audit_db)
    await send(audit_db, "login", 0)
    fields = dict(
        action="privilege_change", privilege="data", privilege_level="admin", new_device=False
    )
    await send(audit_db, "grant", 5, **fields, privilege_direction="grant")
    await send(audit_db, "read", 10, action="bulk_read", exception="vpn")
    await send(
        audit_db,
        "upload",
        30,
        exception="shared_egress",
        destination_new=True,
        destination_trust="untrusted",
    )
    (case,) = await cases(audit_db)
    assert ANOMALOUS_PRIVILEGE.sequence_id in case.sequence_ids
    # 只有管理员授予记录，缺少授权与资源映射以及本次读取的决策凭证。
    assert "admin_granted" not in case.risk_reasons and "privilege_used" not in case.risk_reasons
    assert case.baseline_state["privilege_check"]["reason"] == "resource_unknown"
    assert {
        "exception_out_of_scope",
        "new_destination",
        "untrusted_destination",
    } <= set(case.risk_reasons)
    await send(audit_db, "grant", 5, version=2, **fields, privilege_direction="revoke")
    (changed,) = await cases(audit_db)
    assert not any("privilege" in s for s in changed.sequence_ids + changed.risk_reasons)
    assert "egress_confirmed" in changed.risk_reasons


@pytest.mark.asyncio
async def test_approval_scope(audit_db):
    await send(audit_db, "login", 0)
    await send(audit_db, "read", 5)
    approval = dict(
        approval_id="private-id",
        task_id="private-task",
        target="new",
        action="egress",
        valid_from=signed.START,
        valid_until=signed.START + timedelta(seconds=11),
    )
    for i, (update, why) in enumerate(
        [
            ({}, "approved_task"),
            ({"task_id": "other"}, "task_mismatch"),
            ({"target": "other"}, "target_mismatch"),
            ({"valid_until": signed.START + timedelta(seconds=10)}, "outside_window"),
            ({"action": "bulk_read"}, "action_mismatch"),
        ],
        1,
    ):
        await send(
            audit_db,
            "upload",
            10,
            exception="authorized_export",
            task_id="private-task",
            version=i,
            exception_scope=approval | update,
        )
        (case,) = await cases(audit_db)
        async with audit_db() as db:
            bg = await cross.background_page(db, case, 1, 10, ["A"])
        assert ("egress_confirmed" in case.risk_reasons) == (i > 1)
        step = case.timeline[-1] if i > 1 else bg["items"][0]
        assert step["evidence"]["exception_reason"] == why and "private-" not in str(step)


@pytest.mark.asyncio
async def test_old_projected_exception_replay(audit_db):
    await install(audit_db)
    await send(audit_db, "login", 0, action="login")
    await send(audit_db, "read", 10)
    await send(audit_db, "upload", 15, destination_trust="untrusted", exception="vpn")
    async with audit_db() as db, db.begin():
        old = await db.scalar(
            select(m.BehaviorObservation).where(m.BehaviorObservation.action == "egress")
        )
        old.action = old.category = None
        old.entity_refs = []
        old.normalized_attributes = {
            k: v
            for k, v in old.normalized_attributes.items()
            if k
            not in (
                "behavior_policy",
                "action",
                "category",
                "exception_reason",
                "exception_declared",
            )
        } | {"audit_exception": "vpn"}
        await db.execute(delete(m.CorrelationEntry))
    async with audit_db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    (case,) = await cases(audit_db)
    assert case.risk_score == 82 and "exception_out_of_scope" in case.risk_reasons
    async with audit_db() as db:
        assert (await db.get(m.BehaviorObservation, old.observation_id)).action is None
        assert (
            len(list(await db.scalars(select(m.CandidateDetection).where(current_candidate()))))
            == 2
        )


@pytest.mark.asyncio
async def test_scope_window_and_versions(timeline_db, harness):
    emit, api, _ = harness
    app = "/data/app/el2/100/base/demo/files"
    for i, (label, root, delay, version) in enumerate(
        [
            ("app", app, 0, True),
            ("storage", "/data/storage/el2/base/files", 0, True),
            ("slow", "/data/local/tmp", 299, True),
            ("expired", app, 300, True),
            ("weak", app, 0, False),
            ("mismatch", app, 0, True),
            ("short", "/data/local/tmp", 60, False),
        ]
    ):
        for n, row in enumerate(
            host._messages(
                label, i + 200, root=root, object_id=f"12:{130 + i}" if version else None
            )
        ):
            if n:
                row["timestampMs"] += delay * 1000
            if n == 1 and label == "mismatch":
                row["payload"]["fileChangeStamp"] = "11:8"
            await emit(row)
    await host._drain(timeline_db)
    async with timeline_db() as db:
        rows = list(await db.scalars(select(m.ProbeIncident)))
        assert {r.file_path.split("/")[-1] for r in rows} == {"app", "storage", "slow"}
        assert all(host.review.admit_incident(r).eligible for r in rows)


@pytest.mark.asyncio
async def test_display_group_does_not_merge_actors(timeline_db, harness):
    emit, api, _ = harness
    for i in range(2):
        row = _exec("actor-" + str(i), severity="CRITICAL" if i == 0 else "HIGH")
        row["subject"]["execGen"] = i + 1
        row["timestampMs"] += i * 1000
        if i:
            row["bootId"] = "22222222-2222-3333-4444-555555555555"
            row["processObserverId"] = "89-1002"
        await emit(row)
    await host._drain(timeline_db)
    client, _ = api()
    async with client:
        (group,) = (await client.get("events/alert-groups")).raise_for_status().json()["items"]
        assert [
            group[k] for k in ("boot_count", "process_instance_count", "open_count", "event_count")
        ] == [2, 2, 2, 2]
        async with timeline_db() as db:
            event = await db.get(m.SecurityEvent, group["representative_event_id"])
            assert event.severity == "critical"


@pytest.mark.asyncio
async def test_location_exception_and_many_small_reads(audit_db):
    await install(audit_db)
    await send(audit_db, "login", 0, exception="vpn", new_device=False, coarse_location="west")
    await send(audit_db, "upload", 1801)
    for i in range(20):
        await send(audit_db, f"r{i}", i + 1, quantity=50)
    (case,) = await cases(audit_db)
    assert case.risk_score == 74 and "location_explained" in case.risk_reasons
    assert "anomalous_login" not in case.risk_reasons
    assert case.baseline_state["unique_facts"] == 22
    assert set(case.baseline_state["scored_observation_ids"]) == set(case.observation_ids)
    async with audit_db() as db:
        candidates = list(await db.scalars(select(m.CandidateDetection).where(current_candidate())))
        assert len(candidates) == 2 and all(len(c.idempotency_key) <= 512 for c in candidates)
    await send(audit_db, "upload", 1802, version=2)
    assert not await cases(audit_db)


@pytest.mark.asyncio
async def test_late_weak_context_and_session_samples(audit_db):
    for n in range(3):
        await send(audit_db, f"r-prev-{n}", -3000 + n, quantity=1000, instance=f"past-{n}")
    for n in range(33):
        await send(audit_db, f"r-noisy-{n}", -200 + n, quantity=80000, instance="noisy")
    await send(audit_db, "login", 0, new_device=False, action="login")
    await send(audit_db, "read", 3)
    await send(audit_db, "upload", 12)
    (case,) = await cases(audit_db)
    assert case.baseline_state["read_samples"] == 4 and case.risk_score == 81
    await send(audit_db, "r-weaker", 7, quantity=1000)
    (updated,) = await cases(audit_db)
    assert updated.risk_score == 81
    assert (
        updated.baseline_state["scored_observation_ids"]
        == case.baseline_state["scored_observation_ids"]
    )


@pytest.mark.asyncio
async def test_long_object_late_replacement_and_upgrade(timeline_db, harness):
    emit, _, _ = harness
    events = list(
        host._messages("later", 201, root="/data/storage/el2/base/files", object_id="12:88")
    )
    for n, row in enumerate(events):
        if n:
            row["timestampMs"] += 245000
        await emit(row)
    async with timeline_db() as db, db.begin():
        await db.execute(delete(m.CorrelationEntry))
    async with timeline_db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    await host._drain(timeline_db)
    async with timeline_db() as db:
        case = (await db.scalars(select(m.ProbeIncident))).one()
        assert case.evidence_strength == "connect_confirmed"
    late = next(
        host._messages("other", 303, root="/data/storage/el2/base/files", object_id="12:89")
    )
    late["payload"]["filePath"] = events[0]["payload"]["filePath"]
    late["timestampMs"] += 121000
    await emit(late)
    await host._drain(timeline_db)
    async with timeline_db() as db:
        assert not await db.scalar(select(m.ProbeIncident))
    await host.endpoint.assemble_probe_incidents(timeline_db)
    async with timeline_db() as db:
        assert not await db.scalar(select(m.ProbeIncident))


@pytest.mark.asyncio
async def test_distinct_writer_requires_bound_hash_for_projection(timeline_db, harness):
    emit, _, _ = harness
    for i, label in enumerate(("bound", "unbound")):
        for n, row in enumerate(
            host._messages(label, 220 + i, writer={"pid": 991}, object_id=f"12:{20 + i}")
        ):
            if n < 2:
                row["payload"]["sha256"] = "a" * 64
                if label == "bound":
                    row["payload"]["sha256Source"] = "verified_fd"
            await emit(row)
    await host._drain(timeline_db)
    rows = await host._visible(timeline_db)
    assert all(r.evidence_strength == "object_linked" for r in rows.values())
    assert not host.review.admit_incident(rows["unbound"]).eligible
    result = host.review.project_incident(rows["bound"])
    assert result["steps"][0]["subject_strength"] == "separate_writer"
    assert "same_actor_unconfirmed" in result["gaps"]
    assert "991" not in str(result) and "/data" not in str(result)


@pytest.mark.asyncio
async def test_shared_device_does_not_exempt_data(audit_db):
    await send(audit_db, "login", 0, exception="shared_device")
    await send(audit_db, "read", 2, quantity=30)
    await send(audit_db, "upload", 8)
    assert await cases(audit_db) == []
    await send(audit_db, "read", 2, version=2)
    (case,) = await cases(audit_db)
    assert case.risk_score == 74 and "shared_device_explained" in case.risk_reasons
    assert not {"anomalous_login", "new_device_review"} & set(case.risk_reasons)


@pytest.mark.asyncio
async def test_metadata_upgrade_keeps_investigation_version(audit_db):
    await send(audit_db, "login", 0)
    await send(audit_db, "r", 1)
    await send(audit_db, "u", 2)
    (current,) = await cases(audit_db)
    async with audit_db() as db, db.begin():
        item = await db.get(m.CrossDomainIncident, current.incident_id)
        item.baseline_state = {**item.baseline_state, "policy_version": 2}
        item.timeline = [
            {
                **step,
                "evidence": {k: v for k, v in step["evidence"].items() if not k.endswith("_alias")},
            }
            for step in item.timeline
        ]
    await cross.assemble_cross_domain(audit_db)
    (result,) = await cases(audit_db)
    # B3 策略升级（policy_version 2/3 -> 4）属于实质规则变更，必须递增发布版本并归档修订。
    assert result.publication_version == current.publication_version + 1
    assert result.timeline == current.timeline
    assert result.baseline_state["policy_version"] == 4
    async with audit_db() as db:
        archived = (await db.scalars(select(m.IncidentRevision))).one()
    assert archived.revision == current.publication_version
    assert "risk_policy" in archived.snapshot["revision_causes"]
