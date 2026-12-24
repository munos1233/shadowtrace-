"""同一组设备事实必须在回执、命令投影与人工调查中给出相容的结论。"""

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import func, select

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher
from app.adapters.ohos_probe.network_evidence import network_snapshot
from app.adapters.ohos_probe.operation_catalog import operation_catalog
from app.adapters.ohos_probe.receipt_consensus import CONFLICT
from app.adapters.ohos_probe.receipt_view import receipt_view
from app.adapters.ohos_probe.repair_receipts import repair_page
from app.api.v1 import connectors, incidents
from app.db import models as m
from app.services import incident_work as work
from tests.unit import test_ohos_probe_dispatch as d
from tests.unit import test_soc_operations as ops
from tests.unit.test_ohos_probe_timeline import timeline_db as timeline_db

pytestmark = pytest.mark.asyncio


def caps(stamp, state="isolated", dual=True, pending=False, tls=True):
    return dict(
        socTlsChannel=tls,
        recoveryPending=pending,
        network=dict(dualStack=dual, checkedAtMs=stamp, state=state),
    )


@pytest.mark.parametrize("desired", ["isolated", "released"])
async def test_current_effect_requires_independent_evidence(desired):
    raw = ops.receipt("cmd")
    if desired == "released":
        raw["results"][0]["op"] = "RELEASE_HOST_ISOLATION"
    binding = dict(claimBootId="boot", networkEpoch=2)

    def project(snapshot, *, boot="boot", epoch=2, connected=True, command="cmd"):
        proof = network_snapshot(snapshot, 110000, boot=boot, epoch=epoch)
        latest = dict(network=dict(commandId=command, checkedAtMs=101000, state=desired))
        return receipt_view(
            raw, latest, connected=connected, now_ms=110000, network=proof, binding=binding
        )

    valid = caps(109000, desired)
    assert project(valid)["current_effect_verified"]
    opposite = "isolated" if desired == "released" else "released"
    for case in (
        project({}),
        project(caps(109000, opposite)),
        project(caps(101000, opposite)),
        project(caps(109000, desired, dual=False)),
        project(caps(109000, desired, pending=True)),
        project(caps(109000, desired, tls=False)),
        project(caps(110001, desired)),
        project(caps(100000, desired)),
        project(valid, boot="new"),
        project(valid, epoch=3),
        project(valid, connected=False),
        project(valid, command="another"),
    ):
        assert case["execution_verified"] and not case["current_effect_verified"]
        assert case["results"][0]["latest_readback"]["status"] != "effective"


async def prepare(db, key, op="KILL_NATIVE_PROCESS"):
    await d._approved(db, key, op)
    async with db() as session, session.begin():
        if op != "KILL_NATIVE_PROCESS":
            await d._freeze_approval(session, "action-" + key)
        event = await session.get(m.SecurityEvent, "event-" + key)
        event.status, event.severity = "executing_response", "critical"
        row = await session.get(m.DispositionOutbox, key)
        row.probe_command_id = "cmd-" + key
        row.probe_device_id = d.DEVICE
        operation = dict(op=op)
        if op == "KILL_NATIVE_PROCESS":
            operation["params"] = d.KILL_PARAMS
        row.probe_command_body = dict(
            row.probe_command_body, commandId=row.probe_command_id, operations=[operation]
        )
        row.probe_dispatch_state = "in_flight"
        row.delivery_status = "delivered"
        row.probe_claimed_at = datetime.now(UTC) - timedelta(seconds=30)


def gateway(db, tmp_path, monkeypatch):
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "gateway.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: db)
    service = d._service(db, manager)
    service._maybe_resume = AsyncMock()
    return manager, ProbeCommandDispatcher(service)


def replies(key):
    pos = d._receipt("cmd-" + key)
    neg = d._receipt("cmd-" + key)
    neg.update(deliveryId="e" * 64, allSucceeded=False)
    neg["results"][0].update(
        success=False, readbackVerified=False, killVerified=False, detail="operation failed"
    )
    return pos, neg


async def check_projection(db, key):
    box, action, job = await d._snapshot(db, key)
    assert box.probe_dispatch_state == "settled" and box.delivery_status == "delivered"
    assert box.latest_writeback_status == action.status == job.status == "unknown"
    assert action.effect_verification_status == action.writeback_status == "unknown"
    assert box.last_error_code == job.provider_code == CONFLICT
    assert job.raw_result["receipt_conflict"] and not job.raw_result["confirmation_evidence"]
    async with db() as session:
        facts = (
            await session.scalars(
                select(m.DispositionReceipt)
                .where(m.DispositionReceipt.writeback_id == box.writeback_id)
                .order_by(m.DispositionReceipt.sequence)
            )
        ).all()
        assert len(facts) == 2 and facts[0].status in ("confirmed", "failed")
        assert facts[-1].status == "unknown" and facts[-1].confirmation_evidence is None
        assert facts[-1].provider_code == CONFLICT
        assert (await session.get(m.SecurityEvent, box.event_id)).status == "executing_response"


@pytest.mark.parametrize("order", ["success", "failure", "concurrent"])
async def test_delivery_convergence(timeline_db, tmp_path, monkeypatch, order):
    db = timeline_db
    reader, *_ = ops.policy(tmp_path, monkeypatch, device=d.DEVICE)
    manager, handler = gateway(db, tmp_path, monkeypatch)
    await prepare(db, "double")
    pos, neg = replies("double")
    if order == "concurrent":
        await asyncio.gather(handler.receive(pos), handler.receive(neg))
    else:
        first, second = (pos, neg) if order == "success" else (neg, pos)
        await handler.receive(first)
        await db.kw["bind"].dispose()
        handler = ProbeCommandDispatcher(handler._sync)
        assert (await handler.receive(first))["status"] == "duplicate"
        handler._sync._maybe_resume.reset_mock()
        result = await handler.receive(second)
        assert result["reason"] == CONFLICT and not result["verified"]
        assert result["status"] == "accepted" and result["execution_status"] == "unknown"
        handler._sync._maybe_resume.assert_not_awaited()
    await db.kw["bind"].dispose()
    for msg in (pos, neg, dict(pos, deliveryId="c" * 64)):
        await handler.receive(msg)
    await check_projection(db, "double")
    for query in [dict(command_id="cmd-double"), dict(event_id="event-double"), {}]:
        (v,) = await connectors._probe_receipt_views(d.DEVICE, principal=reader, **query)
        assert v["verification_reason"] == CONFLICT and v["execution_result"] == "unknown"
        assert not v["execution_verified"] and not v["current_effect_verified"]
        assert v["delivery_count"] == 3
        assert not v["all_succeeded"] and not v["results"][0]["readback_verified"]
        assert v["results"][0]["reported_success"] is True
    await handler.tick(manager, 0)
    await check_projection(db, "double")


async def test_historical_repair_preview_resume_and_no_redelivery(
    timeline_db, tmp_path, monkeypatch
):
    db = timeline_db
    ops.policy(tmp_path, monkeypatch, device=d.DEVICE)
    _, handler = gateway(db, tmp_path, monkeypatch)
    for i, key in enumerate(("a", "b", "c")):
        await prepare(db, key)
        pos, neg = replies(key)
        await handler.receive(neg if i == 1 else pos)
        async with db() as session, session.begin():
            record = await session.scalar(
                select(m.ProbeUplinkReceipt).where(m.ProbeUplinkReceipt.command_id == "cmd-" + key)
            )
            # 还原旧版只归档迟到矛盾、没有纠正动作和任务的情况。第三组为等价重传。
            data = dict(record.receipt)
            if i < 2:
                data.update(
                    verified=i == 1,
                    all_succeeded=i == 1,
                    execution_status="confirmed" if i == 1 else "failed",
                )
            session.add(ops.delivery(i, data, datetime.now(UTC)))
    preview = await repair_page(db, limit=1)
    assert preview["projections"] == 1 and preview["next"] == "cmd-a"
    assert (await d._snapshot(db, "a"))[1].status == "success"
    first = await repair_page(db, apply=True, limit=1)
    assert first["projections"] == 1
    await db.kw["bind"].dispose()
    last = await repair_page(db, apply=True, after=first["next"])
    assert last["projections"] == 1 and last["next"] is None
    for key in ("a", "b"):
        await check_projection(db, key)
    assert (await d._snapshot(db, "c"))[1].status == "success"
    again = await repair_page(db, apply=True)
    assert again["conflicts"] == 2 and not again["affected"]
    async with db() as session:
        assert await session.scalar(select(func.count()).select_from(m.ProbeUplinkReceipt)) == 6


@pytest.mark.parametrize("origin", ["conflict", "legacy"])
async def test_live_and_historical_investigation(timeline_db, tmp_path, monkeypatch, origin):
    db = timeline_db
    reader, reviewer, *_ = ops.policy(tmp_path, monkeypatch, device=d.DEVICE, independent=True)
    manager, handler = gateway(db, tmp_path, monkeypatch)
    await prepare(db, "sample", "ISOLATE_HOST")
    now = datetime.now(UTC)
    stamp = int(now.timestamp() * 1000) - 12000
    record = server.DeviceSessionRecord(
        device_id=d.DEVICE, connected=True, heartbeat_received_at=now
    )
    record.collection_coverage_received_at_ms = stamp + 11000
    record.collection_coverage = dict(sourceHealth=dict(sampledAtMs=stamp + 11000))
    monkeypatch.setattr(manager, "get_session", lambda _: record)
    monkeypatch.setattr(manager, "writable_connection", lambda _: object())
    body = ops.receipt("cmd-sample", d.DEVICE, "event-sample", stamp)
    async with db() as session, session.begin():
        box = await session.get(m.DispositionOutbox, "sample")
        box.probe_dispatch_state = "settled"
        box.latest_writeback_status = "confirmed"
        session.add(ops.delivery(0, body, now))
    row = (await incidents.list_incidents(reader, db, priority=True)).alerts[0]

    async def act(op, actor, rev, **kw):
        return await incidents.update_work(
            row["incident_id"],
            work.Decision(
                publication_version=row["publication_version"],
                revision=rev,
                operation=op,
                reason="测试人工复核",
                **kw,
            ),
            actor,
            db,
        )

    await act("claim", reader, 0)
    await act("review", reader, 1, outcome="response_required", command_id="cmd-sample")
    record.disposition_json = dict(
        latestReadbacks=dict(
            network=dict(commandId="cmd-sample", state="isolated", checkedAtMs=stamp + 1000)
        )
    )
    for sample, reason in [
        ({}, "probe_isolation_readback_stale"),
        (caps(stamp + 9000, "unknown", False, True), "probe_dual_stack_unavailable"),
        (caps(stamp + 9000, "released"), "probe_already_released"),
    ]:
        record.disposition_json["operationCapabilities"] = sample
        assert operation_catalog(record)["operations"]["RELEASE_HOST_ISOLATION"] == reason
        with pytest.raises(HTTPException) as exc:
            await act("resolve", reviewer, 2)
        assert exc.value.status_code == 409
    record.disposition_json["operationCapabilities"] = caps(stamp + 9000)
    assert (await act("resolve", reviewer, 2))["state"] == "resolved"
    assert not (await repair_page(db))["investigations"]
    if origin == "legacy":
        async with db() as session, session.begin():
            old = await session.scalar(
                select(m.IncidentWorkLog).where(m.IncidentWorkLog.revision == 3)
            )
            old.details = {
                **old.details,
                "response": {
                    **old.details["response"],
                    "readbacks": [dict(status="effective", basis="command_and_time")],
                },
            }
        assert (await repair_page(db))["investigations"] == 1
        assert (await repair_page(db, apply=True))["investigations"] == 1
    else:
        bad = dict(
            commandId="cmd-sample",
            deviceId=d.DEVICE,
            deliveryId="a" * 64,
            timestampMs=stamp,
            results=[dict(op="ADMIT", success=False)],
            allSucceeded=False,
        )
        assert (await handler.receive(bad))["reason"] == CONFLICT
    await db.kw["bind"].dispose()
    result = (await incidents.list_incidents(reader, db, priority=True)).alerts[0]["work"]
    assert result["state"] == "reopened" and result["response_required"] and result["mine"]
    with pytest.raises(HTTPException):
        await act("review", reader, 4, outcome="no_action")
    assert not (await repair_page(db, apply=True))["affected"]


async def test_reused_delivery_and_transaction_failure(timeline_db, tmp_path, monkeypatch):
    """冲突写入中断时，不允许只存原始回执。同交付号异内容也须正确归档。"""
    db = timeline_db
    ops.policy(tmp_path, monkeypatch, device=d.DEVICE)
    _, handler = gateway(db, tmp_path, monkeypatch)
    await prepare(db, "atomic")
    pos, neg = replies("atomic")
    neg["deliveryId"] = pos["deliveryId"]
    await handler.receive(pos)
    with monkeypatch.context() as scoped:
        scoped.setattr(
            handler._sync, "_append_receipt", AsyncMock(side_effect=RuntimeError("interrupted"))
        )
        with pytest.raises(RuntimeError, match="interrupted"):
            await handler.receive(neg)
    await db.kw["bind"].dispose()
    async with db() as session:
        assert await session.scalar(select(func.count()).select_from(m.ProbeUplinkReceipt)) == 1
    assert (await d._snapshot(db, "atomic"))[1].status == "success"
    assert (await handler.receive(neg))["reason"] == CONFLICT
    assert (await handler.receive(neg))["status"] == "duplicate"
    await check_projection(db, "atomic")


@pytest.mark.parametrize("protected", ["superseded", "rolled_back", "manual"])
async def test_do_not_rewrite_manual_or_replaced_action(
    timeline_db, tmp_path, monkeypatch, protected
):
    db = timeline_db
    ops.policy(tmp_path, monkeypatch, device=d.DEVICE)
    _, handler = gateway(db, tmp_path, monkeypatch)
    await prepare(db, "old")
    pos, neg = replies("old")
    await handler.receive(pos)
    async with db() as session, session.begin():
        action = await session.get(m.Action, "action-old")
        if protected == "superseded":
            action.superseded_by_revision = 2
        elif protected == "rolled_back":
            action.status = "rolled_back"
        else:
            # 人工裁决明确标注证据来源，不受后续设备回执覆盖。
            from app.models.enums import ConfirmationEvidence, WritebackStatus

            box = await session.get(m.DispositionOutbox, "old")
            await handler._sync._append_receipt(
                session,
                box,
                status=WritebackStatus.CONFIRMED,
                confirmation_evidence=ConfirmationEvidence.MANUAL_CONFIRMED,
                provider_message="人工已核验",
            )
    assert (await handler.receive(neg))["reason"] == CONFLICT
    assert not (await repair_page(db, apply=True))["affected"]
    box, action, job = await d._snapshot(db, "old")
    assert action.status == ("rolled_back" if protected == "rolled_back" else "success")
    assert job.status == "success"
    if protected == "manual":
        assert box.latest_writeback_status == "confirmed"


async def test_backend_binds_boot_epoch_and_response_scope(timeline_db, tmp_path, monkeypatch):
    db = timeline_db
    reader, _, _, denied = ops.policy(tmp_path, monkeypatch, device=d.DEVICE)
    manager, _ = gateway(db, tmp_path, monkeypatch)
    await prepare(db, "epoch", "ISOLATE_HOST")
    now = datetime.now(UTC)
    stamp = int(now.timestamp() * 1000) - 12000
    device = server.DeviceSessionRecord(
        device_id=d.DEVICE, connected=True, heartbeat_received_at=now, boot_id="boot"
    )
    device.disposition_json = dict(
        latestReadbacks=dict(
            network=dict(commandId="cmd-epoch", state="isolated", checkedAtMs=stamp + 1000)
        ),
        operationCapabilities=caps(stamp + 9000),
    )
    monkeypatch.setattr(manager, "get_session", lambda _: device)
    monkeypatch.setattr(manager, "writable_connection", lambda _: object())
    async with db() as session, session.begin():
        box = await session.get(m.DispositionOutbox, "epoch")
        box.probe_dispatch_state = "settled"
        box.latest_writeback_status = "confirmed"
        box.probe_command_body = dict(box.probe_command_body, claimBootId="boot", networkEpoch=1)
        session.add(
            m.ProbeObservation(device_id=d.DEVICE, kind="ACTION_EPOCH", state={"network": 1})
        )
        session.add(ops.delivery(0, ops.receipt("cmd-epoch", d.DEVICE, "event-epoch", stamp), now))

    async def current(principal=reader):
        view = await connectors.probe_verification(d.DEVICE, principal, command_id="cmd-epoch")
        assert view["execution_verified"]
        return view["current_effect_verified"]

    async def history():
        return await connectors.last_command_history(d.DEVICE, reader, Response())

    # 旧心跳自报成功，当前数据库没有此命令。另一个命令的网络读回不能用于证明效果。
    device.disposition_json.update(
        lastCommandId="old", lastCommandMs=1797480182696, lastAllSucceeded=True
    )
    async with db() as session, session.begin():
        session.add(ops.delivery(1, ops.receipt("old", "hidden"), now))
    missing = await history()
    assert missing["reported_at_ms"] == 1797480182696 and missing["reported_status"] == "succeeded"
    assert missing["archived"] is False and missing["execution_result"] == "unknown"
    assert missing["review_status"] == "unknown" and missing["checked_at_ms"] is None
    assert "command_id" not in missing and "results" not in missing
    device.disposition_json.update(lastCommandId="cmd-epoch", lastCommandMs=stamp)
    good = await history()
    assert good["archived"] and good["execution_result"] == "succeeded"
    assert good["review_status"] == "effective" and good["checked_at_ms"] == stamp + 1000
    device.disposition_json["lastAllSucceeded"] = False
    conflict = await history()
    assert conflict["conflict"] and conflict["review_status"] == "unknown"
    device.disposition_json["lastAllSucceeded"] = True
    with pytest.raises(HTTPException) as invisible:
        await connectors.last_command_history(d.DEVICE, denied, Response())
    assert invisible.value.status_code == 404
    assert await current()
    with pytest.raises(HTTPException) as revoked:
        await current(denied)
    assert revoked.value.status_code == 403
    device.boot_id = "boot-next"
    assert not await current()
    assert (await history())["review_status"] != "effective"
    device.boot_id = "boot"
    async with db() as session, session.begin():
        epoch = await session.get(m.ProbeObservation, (d.DEVICE, "ACTION_EPOCH"))
        epoch.state = {"network": 2}
    assert not await current()
