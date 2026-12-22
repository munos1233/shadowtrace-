"""Evidence checkpoints must not execute, fabricate evidence, or mutate the original event."""

import json
import os
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.translator import translate_security_event
from app.api.v1 import probe_reviews as api
from app.core.auth import Principal
from app.core.probe_access import ProbeAccessPolicy
from app.db import models as orm
from app.services import probe_review as review
from tests.unit.test_ohos_probe_timeline import TIME, frame, timeline_db  # noqa: F401


def source(name, dimensions=None):
    msg = translate_security_event(frame(name, subject={"exePath": "/never/model/private"}))
    return timeline._entry(msg.event, dimensions or []), msg.source_reference


def make_receipt():
    return {
        "device_id": "board",
        "event_id": "event",
        "command_id": "command",
        "execution_verified": True,
        "results": [
            {
                "op": "COLLECT_EVIDENCE",
                "success": True,
                "evidence_availability": "device_reported",
                "evidence_integrity": "sha256_verified",
                "review_digest_verified": True,
                "review_own_download": True,
                "evidence": {"artifactId": "a" * 64, "sha256": "b" * 64},
            }
        ],
    }


def model(refs):
    response = review.Assessment(
        conclusion="suspicious",
        explanation="观察到进程活动",
        alternative="正常启动",
        next_check="核对安装来源",
        references=refs,
    )
    return SimpleNamespace(
        chat=AsyncMock(return_value=SimpleNamespace(parsed=response, model_name="fixture"))
    )


def test_gaps_and_review_seal_distinguish_context_repeats_and_changed_evidence():
    anchor = source("anchor")
    t = timeline.ProbeTimeline([anchor], False)
    old, _ = review.snapshot(t, [], "board", "event")
    assert old["gaps"] == ["single"]
    t.entries.append(source("other", ["bundle_name"]))
    weak, _ = review.snapshot(t, [], "board", "event")
    assert weak["gaps"] == ["context", "repeated"]
    anchor[0].signature_evidence.append({"binding": "unbound"})
    changed, _ = review.snapshot(t, [], "board", "event")
    assert review.compare(changed, old)["changed"] == ["anchor"]
    assert review.compare(changed, old)["added"] == ["other"]
    assert review.digest(weak) != review.digest(changed)
    assert "/never/model/private" not in json.dumps(changed)


@pytest.mark.asyncio
async def test_ai_sees_only_minimal_projection_and_must_cite_real_inputs():
    t = timeline.ProbeTimeline([source("private-anchor-id")], False)
    current, _ = review.snapshot(t, [make_receipt()], "board", "event")
    client = model([1])
    result = await review.assess("event", current, None, client)
    assert result["conclusion"] == "insufficient"
    sent = client.chat.await_args.args[0][-1].content
    assert "private-anchor-id" not in sent and "board" not in sent and "/never/" not in sent
    assert "a" * 64 not in sent and "command" not in sent
    for bad in ([0], [2], [1, 2]):
        with pytest.raises(ValueError, match="reference"):
            await review.assess("event", current, None, model(bad))


def test_receipt_integrity_is_not_content_and_later_conflict_invalidates_finding():
    t = timeline.ProbeTimeline([source("source")], False)
    receipt = make_receipt()
    before, allowed = review.snapshot(t, [receipt], "board", "event")
    assert "content" in before["gaps"] and len(allowed) == 1
    assert not review.snapshot(t, [receipt], "another", "event")[0]["collections"]
    assert not review.snapshot(t, [receipt], "board", "another")[0]["collections"]
    before["collections"][0].update(finding="supports", reviewer="ops")
    receipt["results"][0]["review_own_download"] = False
    other, allowed = review.snapshot(t, [receipt], "board", "event", prior=before)
    assert not allowed and other["collections"][0]["finding"] == "supports"
    assert other["collections"][0]["digest_verified"] is True
    receipt["results"][0]["review_integrity_conflict"] = True
    after, allowed = review.snapshot(t, [receipt], "board", "event", prior=before)
    assert "conflict" in after["gaps"] and "finding" not in after["collections"][0] and not allowed
    receipt = make_receipt()
    receipt["results"][0]["evidence_integrity"] = "not_downloaded"
    assert not review.snapshot(t, [receipt], "board", "event")[1]
    receipt = make_receipt()
    receipt["results"][0]["evidence"]["sha256"] = "invalid"
    invalid, allowed = review.snapshot(t, [receipt], "board", "event")
    assert not allowed and invalid["collections"][0]["status"] == "unverified"


@pytest.mark.asyncio
async def test_shared_signal_does_not_corroborate_repeated_process_observations():
    anchor = source("anchor")
    related = source("same", ["process_instance"])
    weak = source("weak", ["comm"])
    weak[0].event_name = "FILE_MODIFY"
    anchor[0].signature_evidence = [
        {
            "binding": "unbound",
            "certificate_status": "record_mismatch",
            "certificate_sha256": "private",
        },
        {"binding": "never-send", "fs_verity": "enabled"},
    ]
    t = timeline.ProbeTimeline([anchor, related, weak], False)
    current, _ = review.snapshot(t, [], "board", "event")
    assert current["gaps"] == ["certificate", "repeated"]
    sent = json.dumps(review.model_facts(current))
    assert "private" not in sent and "never-send" not in sent
    assert "install_cert:record_mismatch" in sent and "fs_verity:enabled" in sent
    assert (await review.assess("event", current, None, model([1, 2, 3])))[
        "conclusion"
    ] == "insufficient"
    related[0].event_name = "NET_CONNECT"
    current, _ = review.snapshot(t, [], "board", "event")
    assert (await review.assess("event", current, None, model([1, 3])))[
        "conclusion"
    ] == "insufficient"
    assert (await review.assess("event", current, None, model([1, 2])))[
        "conclusion"
    ] == "suspicious"


@pytest.mark.asyncio
async def test_checkpoint_recollect_review_and_stale_write(timeline_db, monkeypatch):  # noqa: F811
    policy = ProbeAccessPolicy(
        tenant_id="ohos",
        devices=["board"],
        subjects={
            "analyst": {"read": ["board"], "investigate": ["board"]},
            "reader": {"read": ["board"]},
        },
    )
    actor = Principal(subject="analyst", tenant_id="ohos", roles=["analyst"])
    monkeypatch.setattr(api, "probe_access_policy", lambda: policy)
    monkeypatch.setattr(api, "get_session_factory", lambda: timeline_db)
    monkeypatch.setattr(timeline, "get_session_factory", lambda: timeline_db)
    receipts = []
    monkeypatch.setattr(api, "_probe_receipt_views", AsyncMock(return_value=receipts))
    analyser = AsyncMock(return_value={"model": "fixture", "conclusion": "insufficient"})
    monkeypatch.setattr(api, "_analyse", analyser)
    ref = dict(
        source_kind="alert",
        source_product="ohos_edr_probe",
        source_tenant_id="ohos",
        connector_id="board",
        source_object_id="anchor",
    )

    async def insert(name):
        async with timeline_db() as db, db.begin():
            db.add(
                orm.SourceObject(
                    source_record_id=name,
                    **{**ref, "source_object_id": name},
                    raw_payload=frame(name),
                    source_updated_at=datetime.fromtimestamp(TIME / 1000, UTC),
                )
            )

    async with timeline_db() as db, db.begin():
        db.add(
            orm.SourceConnector(
                connector_id="board", source_product="ohos_edr_probe", display_name="test"
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="event", event_type="A1_PROCESS", title="anchor", creation_source_ref=ref
            )
        )
    await insert("anchor")

    async def request(mode, **kw):
        state = await api.read_reviews("event", actor)
        assert state["can_review"] and not state["can_request"]
        return api.ReviewRequest(
            revision=state["revision"], fingerprint=state["fingerprint"], mode=mode, **kw
        )

    checkpoint = await request("checkpoint")
    with pytest.raises(HTTPException) as rejected:
        await api._save("event", actor.model_copy(update={"subject": "reader"}), checkpoint)
    assert rejected.value.status_code == 403
    assert (await api._save("event", actor, checkpoint))["revision"] == 1
    analyser.assert_not_called()
    stale = await request("analyse")
    await insert("supplement")
    with pytest.raises(HTTPException) as conflict:
        await api._save("event", actor, stale)
    assert conflict.value.status_code == 409
    assert (await api.read_reviews("event", actor))["delta"]["added"] == ["supplement"]
    with pytest.raises(HTTPException) as forged:
        await api._save(
            "event", actor, await request("checkpoint", findings={"a" * 64: "supports"})
        )
    assert forged.value.status_code == 403
    assert (await api._save("event", actor, await request("analyse")))["revision"] == 2
    assert (await api._save("event", actor, await request("analyse")))["reused"]
    analyser.assert_awaited_once()
    receipts.append(make_receipt())

    async def change_while_running(*_):
        await insert("late")
        return {"model": "fixture"}

    analyser.side_effect = change_while_running
    with pytest.raises(HTTPException) as changed:
        await api._save("event", actor, await request("analyse"))
    assert changed.value.status_code == 409
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(orm.ProbeEvidenceReview)) == 2
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 0
        assert (await db.get(orm.SecurityEvent, "event")).status == "new"


@pytest.mark.asyncio
async def test_review_lock_budget_and_audit_with_local_provider(timeline_db, monkeypatch):  # noqa: F811
    from app.core.llm import factory
    from app.core.redis_client import RedisClient
    from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient

    url = os.getenv("EDR_REVIEW_FIXTURE_REDIS")
    if not url or not url.startswith("redis://127.0.0.1:"):
        pytest.skip("needs a disposable local Redis fixture")
    redis = RedisClient(url=url)
    event_id = f"fixture-{uuid4().hex}"
    settings = api.get_settings().model_copy(
        update={
            "llm_mode": "openai_compatible",
            "llm_primary_model": "fixture-model",
            "llm_api_base_url": "https://fixture.invalid",
            "llm_api_key": "fixture-only",
            "llm_fallback_models": "",
        }
    )
    actor = Principal(subject="analyst", tenant_id="ohos", roles=["analyst"])
    monkeypatch.setattr(api, "get_settings", lambda: settings)
    monkeypatch.setattr(api, "_get_redis", lambda: redis)
    monkeypatch.setattr(api, "get_session_factory", lambda: timeline_db)
    monkeypatch.setattr(factory, "get_session_factory", lambda: timeline_db)
    current, _ = review.snapshot(
        timeline.ProbeTimeline([source("id")], False), [], "board", event_id
    )
    state = {
        "current": current,
        "fingerprint": review.digest(current),
        "attestable": [],
        "can_review": True,
    }
    monkeypatch.setattr(api, "_current", AsyncMock(return_value=state))
    async with timeline_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event_id,
                event_type="A1_PROCESS",
                title="fixture",
                creation_source_ref={"connector_id": "board", "source_product": "ohos_edr_probe"},
            )
        )

    def respond(request):
        assert request.url.host == "fixture.invalid"
        payload = json.loads(request.content)
        assert payload["response_format"] == {"type": "json_object"}
        answer = {
            "conclusion": "suspicious",
            "references": [1],
            "explanation": "单一来源",
            "alternative": "正常进程",
            "next_check": "验证时间线",
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(answer)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 24, "completion_tokens": 26, "total_tokens": 50},
            },
        )

    body = api.ReviewRequest(revision=0, mode="analyse", fingerprint=state["fingerprint"])
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            monkeypatch.setattr(OpenAICompatibleLLMClient, "_http", AsyncMock(return_value=client))
            async with redis.get_client().lock(
                "probe:review:" + review.digest(event_id), timeout=10
            ):
                with pytest.raises(HTTPException) as busy:
                    await api.create_review(event_id, body, actor)
                assert busy.value.status_code == 409
            assert (await api.create_review(event_id, body, actor))["revision"] == 1
            assert (
                await api.create_review(event_id, body.model_copy(update={"revision": 1}), actor)
            )["reused"]
        async with timeline_db() as db:
            log = (await db.scalars(select(orm.LLMCallLog))).one()
            assert log.event_id == event_id and log.total_tokens == 50
            row = await db.get(orm.ProbeEvidenceReview, (event_id, 1))
            assert row.assessment["conclusion"] == "insufficient"
    finally:
        await redis.aclose()
