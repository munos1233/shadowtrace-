"""Batch 1 B3 数据库回放与存量重算验证（复用 main 隔离 audit_db 夹具）。"""

from __future__ import annotations

import pytest
from sqlalchemy import delete, select

from app.api.v1 import incidents
from app.core.auth import Principal
from app.db import backfill_correlation as job
from app.db import models as m
from app.detection.sequences.releases import GEO_SENSITIVE_SEQUENCE_V2
from tests.unit import test_ordered_evidence as signed

audit_db = signed.audit_db
send = signed.send
drain = signed.sessions.drain


async def _cases(factory):
    await drain(factory)
    async with factory() as db:
        return list(await db.scalars(select(m.CrossDomainIncident)))


async def _revisions(factory, incident_id, *, tenant="lab", device="A"):
    principal = Principal(tenant_id=tenant, subject="analyst", roles=["analyst"])
    original = incidents.probe_access_policy
    monkey_scope = lambda _principal: (tenant, frozenset({device}))  # noqa: E731
    orig_scope = incidents._scope
    orig_check = incidents._check_scope
    incidents.probe_access_policy = lambda: None
    incidents._scope = monkey_scope
    incidents._check_scope = lambda _p, _s: None
    try:
        result = await incidents.get_incident_revisions(incident_id, principal, factory)
        return result["history"]
    finally:
        incidents.probe_access_policy = original
        incidents._scope = orig_scope
        incidents._check_scope = orig_check


@pytest.mark.asyncio
async def test_b3_bulk_restricted_read_hits_59(audit_db):
    await send(audit_db, "login", 0)
    await send(
        audit_db,
        "r-bulk",
        10,
        action="bulk_read",
        object_class="restricted",
        quantity=5000,
    )
    (case,) = await _cases(audit_db)
    assert case.risk_score == 59
    assert GEO_SENSITIVE_SEQUENCE_V2.sequence_id in case.sequence_ids
    assert GEO_SENSITIVE_SEQUENCE_V2.sequence_hash in case.sequence_hashes
    assert case.baseline_state["policy_version"] == 4


@pytest.mark.asyncio
async def test_b3_unknown_classification_read_not_sensitive(audit_db):
    await send(audit_db, "login", 0)
    await send(
        audit_db,
        "r-unk",
        10,
        action="sensitive_access",
        object_class="unknown",
        quantity=10,
    )
    assert await _cases(audit_db) == []


@pytest.mark.asyncio
async def test_b3_duplicate_550kb_transfer_and_distinct_shards(audit_db):
    await send(audit_db, "login", 0, task_id="task-a")
    await send(
        audit_db,
        "r-1",
        5,
        action="sensitive_access",
        object_class="restricted",
        quantity=5000,
        task_id="task-a",
    )
    await send(
        audit_db,
        "u-1",
        10,
        upload_bytes=550_000,
        destination_trust="untrusted",
        transfer_ref="tx-1",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (first,) = await _cases(audit_db)
    assert first.risk_score == 85

    # 重复同 transfer_ref 快照（同大小）保持 85 分。
    await send(
        audit_db,
        "u-dup",
        15,
        upload_bytes=550_000,
        destination_trust="untrusted",
        transfer_ref="tx-1",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (same,) = await _cases(audit_db)
    assert same.risk_score == 85

    # 同一传输的两笔独立增量分片（累计 1.1 MB）升至 92 分。
    await send(
        audit_db,
        "u-s1",
        20,
        upload_bytes=550_000,
        destination_trust="untrusted",
        transfer_ref="tx-2",
        volume_kind="delta",
        part_id="p-1",
        task_id="task-a",
    )
    await send(
        audit_db,
        "u-s2",
        25,
        upload_bytes=550_000,
        destination_trust="untrusted",
        transfer_ref="tx-2",
        volume_kind="delta",
        part_id="p-2",
        task_id="task-a",
    )
    (upgraded,) = await _cases(audit_db)
    assert upgraded.risk_score == 92


@pytest.mark.asyncio
async def test_b3_trusted_large_upload_ignores_late_tiny_upload(audit_db):
    await send(audit_db, "login", 0, task_id="task-a")
    await send(
        audit_db,
        "u-big",
        10,
        upload_bytes=1_000_000,
        destination_trust="trusted",
        transfer_ref="tx-big",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (first,) = await _cases(audit_db)
    assert first.risk_score == 48

    await send(
        audit_db,
        "u-tiny",
        15,
        upload_bytes=10,
        destination_trust="trusted",
        transfer_ref="tx-tiny",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (after,) = await _cases(audit_db)
    assert after.risk_score == 48


@pytest.mark.asyncio
async def test_b3_interleaved_anomalous_tasks_keep_77(audit_db):
    await send(audit_db, "login-a", 1, action="anomalous_login", task_id="task-a")
    await send(
        audit_db,
        "r-a",
        20,
        action="sensitive_access",
        object_class="sensitive",
        quantity=850,
    )
    await send(
        audit_db,
        "u-a",
        40,
        upload_bytes=100_000_000,
        destination_trust="untrusted",
        transfer_ref="tx-a",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (initial,) = await _cases(audit_db)
    assert initial.risk_score == 77

    # 同一会话内交错其他任务的异常登录，原链分数保持 77。
    await send(audit_db, "login-b", 2, action="anomalous_login", task_id="task-b")
    await send(audit_db, "login-c", 0, action="anomalous_login", task_id="task-c")
    (still,) = await _cases(audit_db)
    assert still.risk_score == 77


@pytest.mark.asyncio
async def test_b3_correction_to_other_task_revokes_case(audit_db):
    await send(audit_db, "login-a", 0, action="login", new_device=True, task_id="task-a")
    await send(
        audit_db,
        "r-a",
        10,
        action="bulk_read",
        object_class="restricted",
        quantity=5000,
        task_id="task-a",
    )
    await send(
        audit_db,
        "u-a",
        20,
        upload_bytes=1_000_000,
        destination_trust="new",
        transfer_ref="tx-a",
        volume_kind="snapshot",
        task_id="task-a",
    )
    (initial,) = await _cases(audit_db)
    assert initial.risk_score == 73

    # 同一会话内交错另一个任务登录，原链分数保持 73。
    await send(audit_db, "login-b", 5, action="login", new_device=False, task_id="task-b")
    (still,) = await _cases(audit_db)
    assert still.risk_score == 73

    # 读取被更正为属于另一任务，原关联链撤销。
    await send(
        audit_db,
        "r-a",
        10,
        version=2,
        action="bulk_read",
        object_class="restricted",
        quantity=5000,
        task_id="task-other",
    )
    assert await _cases(audit_db) == []


@pytest.mark.asyncio
async def test_b3_backfill_preview_apply_idempotent_and_conflict(audit_db):
    await send(audit_db, "login", 0)
    await send(
        audit_db,
        "r-bulk",
        10,
        action="bulk_read",
        object_class="restricted",
        quantity=5000,
    )
    await send(
        audit_db,
        "u-1",
        20,
        upload_bytes=1_000_000,
        destination_trust="new",
        transfer_ref="tx-1",
        volume_kind="snapshot",
    )
    (current,) = await _cases(audit_db)
    assert current.publication_version == 1

    # 幂等试算：已发布版本为 unchanged。
    preview = await job.correlation_page(audit_db, tenant="lab", limit=16)
    assert preview["conflicts"] == 0
    assert preview["counts"].get("unchanged", 0) >= 1

    # 删除当前案件后试算应为 created，按 plan_sha256 应用后再次试算为 unchanged。
    async with audit_db() as db, db.begin():
        await db.execute(delete(m.CrossDomainIncident))
    plan = await job.correlation_page(audit_db, tenant="lab", limit=16)
    assert plan["conflicts"] == 0
    assert plan["counts"]["created"] == 1
    applied = await job.correlation_page(
        audit_db, tenant="lab", limit=16, expected=plan["plan_sha256"]
    )
    assert applied["applied"] is True
    replay = await job.correlation_page(audit_db, tenant="lab", limit=16)
    assert replay["counts"].get("unchanged") == 1

    # 产生一次实质修订并验证历史接口返回 policy_version 与 revision_causes。
    await send(audit_db, "u-1", 20, version=2, withdrawn=True)
    await _cases(audit_db)
    history = await _revisions(audit_db, current.incident_id)
    assert history
    latest = history[0]
    assert latest["policy_version"] == 4
    assert isinstance(latest["revision_causes"], list)
    assert latest["risk_score"] is not None

    # 删除候选证明后 backfill 必须拒绝并标 missing_candidate_proof。
    async with audit_db() as db, db.begin():
        await db.execute(delete(m.CandidateDetection))
    broken = await job.correlation_page(audit_db, tenant="lab", limit=16)
    assert broken["conflicts"] == 1
    assert any(page.get("conflict") == "missing_candidate_proof" for page in broken["sessions"])
    with pytest.raises(ValueError):
        await job.correlation_page(
            audit_db, tenant="lab", limit=16, expected=broken["plan_sha256"]
        )
