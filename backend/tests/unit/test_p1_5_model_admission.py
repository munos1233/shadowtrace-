"""Strong cases can be read by a mock model only after confirmation. Weak records never are."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.auth import Principal
from app.core.config import Settings, get_settings
from app.db import models
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.incident_model_review import (
    IncidentReviewConflict,
    ReviewSubject,
    admit,
    case_version,
    open_model_request,
    project_incident,
    review_incident,
)
from app.services.probe_incident_assembler import assemble_probe_incidents
from app.services.probe_review import Assessment, digest

START = datetime(2026, 12, 14, tzinfo=UTC)
BOOT = "11111111-2222-3333-4444-555555555555"
TENANT = "lab"
PATH = "/data/local/tmp/payload"
DEVICE = "lab-device"
SECRET = "RAW-SECRET-PAYLOAD"
ADDRESS = "192.0.2.10"
USER = "alice"
COMMAND = "secret-cmd"


def _obs(key, kind, path, seconds, *, remote=None, state=None):
    names = {"write": "FILE_CLOSE_WRITE", "exec": "PROC_EXEC", "connect": "TCP_CONNECTION"}
    actions = {"write": "close_write", "exec": "execute", "connect": "connect"}
    at = START + timedelta(seconds=seconds)
    digest_value = hashlib.sha256(key.encode()).hexdigest()
    attrs = {
        "source_event_name": names[kind],
        "file_path": path,
        "exe_path": path,
        "boot_id": BOOT,
        "pid": 40,
        "process_start_ticks": 100,
        "process_exec_generation": 1,
        "subject_observation": "kernel_event",
        "cmdline": COMMAND,
        "user": USER,
    }
    if remote:
        attrs["remote_ip"] = remote
    if state:
        attrs["state"] = state
    return models.BehaviorObservation(
        observation_id=key,
        source_tenant_id=TENANT,
        detection_scope_id="lab",
        source_product="fixture",
        connector_id=DEVICE,
        source_kind="alert",
        source_object_id=key,
        source_revision=1,
        source_ref={
            "source_product": "fixture", "connector_id": DEVICE, "source_kind": "alert",
            "source_object_id": key, "source_revision": 1,
        },
        observed_at=at,
        ingested_at=at,
        entity_refs=[{"entity_type": "user", "entity_id": USER, "role": "subject"}],
        action=actions[kind],
        category="process" if kind != "write" else "file",
        normalized_attributes=attrs,
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash=digest_value,
        observation_hash=digest_value,
        idempotency_key=key,
        provenance={"source_record_id": key, "raw": SECRET},
    )


def _client(refs):
    parsed = Assessment(
        conclusion="suspicious",
        explanation="写入和执行属于同一执行代次",
        alternative="也可能是一次正常的临时任务",
        next_check="核对这次执行之后有没有新的独立证据",
        references=refs,
    )
    return SimpleNamespace(
        chat=AsyncMock(return_value=SimpleNamespace(parsed=parsed, model_name="fixture-model"))
    )


def _analyst():
    return Principal(subject="analyst", tenant_id=TENANT, roles=["analyst"])


def _weak_event():
    return SimpleNamespace(
        status="new",
        severity="critical",
        event_type="A1_PROCESS",
        source_type="ohos_probe",
        creation_source_ref={"source_product": "ohos_edr_probe"},
        raw_alert_snapshot={"normalized": {
            "source_event_name": "PROC_EXEC",
            "probe_policy_evidence": {"complete": False, "reason": "weak_attribution"},
        }},
    )


@pytest_asyncio.fixture
async def review_db(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the model admission fixture")
    admin = create_async_engine(url)
    schema = f"modeladm_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}})
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def _case(factory, *rows):
    async with factory() as db, db.begin():
        db.add_all(rows)
    await assemble_probe_incidents(factory)
    async with factory() as db:
        incident = await db.scalar(select(models.ProbeIncident))
        assert incident is not None
        db.expunge(incident)
        return incident


def test_closed_records_and_the_old_single_event_gate_do_not_call_a_model():
    client = _client([1])
    original = get_settings().auto_investigate_enabled
    disabled = Settings()
    disabled.auto_investigate_enabled = False
    enabled = Settings()
    enabled.auto_investigate_enabled = True
    event = _weak_event()
    assert AutoInvestigatePolicyService(disabled).evaluate(event, link_role="primary").reason == "disabled"
    assert AutoInvestigatePolicyService(enabled).evaluate(event, link_role="primary").reason == "weak_attribution"
    assert get_settings().auto_investigate_enabled is original
    decisions = [
        admit(ReviewSubject("telemetry", event_name="PROC_FORK")),
        admit(ReviewSubject("telemetry", event_name="PROC_EXIT")),
        admit(ReviewSubject("telemetry", event_name="COLLECTOR_GAP")),
        admit(ReviewSubject("telemetry", event_name="FILE_CLOSE_WRITE")),
        admit(ReviewSubject("pending")),
        admit(ReviewSubject("security_event", evidence_reason="weak_attribution", subject_observation="fd_candidate")),
        admit(ReviewSubject("security_event", timing="live_lookup", evidence_reason="insufficient_evidence")),
        admit(ReviewSubject("candidate")),
        admit(ReviewSubject("baseline")),
    ]
    assert [item.reason for item in decisions] == [
        "telemetry_only", "telemetry_only", "telemetry_only", "telemetry_only",
        "pending_correlation", "weak_attribution", "weak_attribution",
        "shadow_candidate", "shared_context",
    ]
    assert all(not item.eligible for item in decisions)
    client.chat.assert_not_called()


@pytest.mark.asyncio
async def test_confirmed_strong_case_is_sent_once_without_sensitive_fields(review_db):
    incident = await _case(
        review_db,
        _obs("connect", "connect", PATH, 50, remote=ADDRESS, state="ESTABLISHED"),
        _obs("write", "write", PATH, 0),
        _obs("exec", "exec", PATH, 30),
        models.SecurityEvent(
            event_id="evt-exec",
            event_type="A1_PROCESS",
            title="exec",
            status="new",
            raw_alert_snapshot={"raw": SECRET},
            creation_source_ref={"source_object_id": "exec", "source_tenant_id": TENANT, "connector_id": DEVICE},
        ),
        models.CandidateDetection(
            candidate_detection_id="cand-1",
            source_tenant_id=TENANT,
            detection_scope_id="lab",
            package_id="pkg",
            package_version=1,
            rule_id="rule",
            rule_version=1,
            operator="event_sequence",
            group_key={},
            cutoff_at=START,
            window_kind="7d",
            matched_value=1,
            severity="low",
            shadow_only=True,
            provenance={"observation_ids": ["exec"]},
            content_hash="c" * 64,
            idempotency_key="cand-1",
            schema_version="1.0",
        ),
    )
    before = (incident.evidence_strength, incident.timeline, incident.missing_steps, incident.updated_at)
    settings = get_settings()
    original_switch = settings.auto_investigate_enabled
    settings.auto_investigate_enabled = False
    client = _client([1, 2, 3])
    projection = project_incident(incident)
    fingerprint = digest(projection)
    body = None

    async def capture(messages, **kwargs):
        nonlocal body
        body = messages
        assert kwargs["event_id"] == incident.incident_id
        return SimpleNamespace(
            parsed=Assessment(
                conclusion="suspicious",
                explanation="写入和执行属于同一执行代次",
                alternative="也可能是一次正常的临时任务",
                next_check="核对这次执行之后有没有新的独立证据",
                references=[1, 2, 3],
            ),
            model_name="fixture-model",
        )

    client.chat.side_effect = capture
    subject = ReviewSubject("incident", incident=incident)
    try:
        assert AutoInvestigatePolicyService(settings).evaluate(
            _weak_event(), link_role="primary"
        ).reason == "disabled"
        first = await open_model_request(review_db, subject, _analyst(), client, fingerprint=fingerprint)
        second = await open_model_request(review_db, subject, _analyst(), client, fingerprint=fingerprint)
    finally:
        settings.auto_investigate_enabled = original_switch
    assert first["called"] is True and second["called"] is False and second["reused"] is True
    assert client.chat.await_count == 1
    assert first["review"]["model_name"] == "fixture-model"
    assert first["review"]["references"] == [1, 2, 3]
    assert first["review"]["evidence_fingerprint"] == fingerprint
    assert first["review"]["case_version"] == case_version(incident)
    sent = body[0].content + body[1].content
    for secret in (PATH, DEVICE, ADDRESS, BOOT, SECRET, USER, COMMAND):
        assert secret not in sent
    assert "数据外传" not in body[1].content
    assert "不能写成数据外传" in body[0].content
    assert "父子关系和时间接近不是因果" in body[0].content
    assert "重复信号不是独立证据" in body[0].content
    assert "缺失不能当成未发生" in body[0].content
    assert "不得建议自动处置" in body[0].content
    assert projection["network"] == "connect_confirmed"
    assert [step["category"] for step in projection["steps"]] == ["file_write", "execute", "connect"]
    async with review_db() as db:
        stored = await db.get(models.ProbeIncident, incident.incident_id)
        assert (stored.evidence_strength, stored.timeline, stored.missing_steps, stored.updated_at) == before
        assert (await db.get(models.SecurityEvent, "evt-exec")).status == "new"
        candidate = await db.get(models.CandidateDetection, "cand-1")
        assert candidate.shadow_only is True and candidate.severity == "low"
        assert await db.scalar(select(func.count()).select_from(models.ProbeIncidentReview)) == 1
        assert await db.scalar(select(func.count()).select_from(models.InvestigationIntent)) == 0
        assert await db.scalar(select(func.count()).select_from(models.Action)) == 0


@pytest.mark.asyncio
async def test_unverified_connect_is_named_and_incomplete_cases_are_refused(review_db):
    incident = await _case(
        review_db,
        _obs("solo-write", "write", "/data/local/tmp/solo", 0),
        _obs("solo-exec", "exec", "/data/local/tmp/solo", 20),
    )
    client = _client([1, 2])
    projection = project_incident(incident)
    network = [step["network"] for step in projection["steps"] if step["category"] == "missing"]
    assert network == ["connect_unverified"]
    assert projection["network"] == "connect_unverified"
    assert "/data/local/tmp/solo" not in str(projection)
    result = await review_incident(
        review_db, incident.incident_id, _analyst(), client, fingerprint=digest(projection),
    )
    assert result["called"] is True and result["network"] == "connect_unverified"
    incomplete = models.ProbeIncident(
        incident_id="pinc-incomplete",
        source_tenant_id=TENANT,
        device_id=DEVICE,
        boot_id=BOOT,
        file_path="/data/local/tmp/solo",
        pid=40,
        start_ticks=100,
        exec_gen=1,
        identity_key="incomplete",
        title="不完整",
        evidence_strength="connect_unverified",
        missing_steps=["外联未证实"],
        timeline=[{
            "source_id": None,
            "observed_at": None,
            "action": None,
            "object_path": "/data/local/tmp/solo",
            "subject_strength": None,
            "relation": "缺失步骤",
            "detail": "外联未证实",
        }],
        observation_ids=[],
        source_object_ids=[],
        security_event_ids=[],
        candidate_ids=[],
        first_seen=START,
        last_seen=START,
    )
    refused = await open_model_request(
        review_db, ReviewSubject("incident", incident=incomplete), _analyst(), client, fingerprint="a" * 64,
    )
    assert refused["eligible"] is False and refused["reason"] == "connect_unverified"
    assert client.chat.await_count == 1


@pytest.mark.asyncio
async def test_evidence_change_during_the_call_is_not_saved(review_db, monkeypatch):
    incident = await _case(
        review_db,
        _obs("late-connect", "connect", "/data/local/tmp/late", 40, remote=ADDRESS),
        _obs("late-write", "write", "/data/local/tmp/late", 0),
        _obs("late-exec", "exec", "/data/local/tmp/late", 10),
    )
    fingerprint = digest(project_incident(incident))
    calls = {"access": 0}

    def access(_principal, _incident):
        calls["access"] += 1
        return True

    monkeypatch.setattr("app.services.incident_model_review.can_confirm", access)

    async def change(*_args, **_kwargs):
        async with review_db() as db, db.begin():
            row = await db.get(models.ProbeIncident, incident.incident_id)
            row.timeline = [step for step in row.timeline if step["relation"] != "首次非回环连接"]
            row.evidence_strength = "connect_unverified"
            row.missing_steps = ["外联未证实"]
            row.timeline.append({
                "source_id": None,
                "observed_at": None,
                "action": None,
                "object_path": row.file_path,
                "subject_strength": None,
                "relation": "缺失步骤",
                "detail": "外联未证实",
            })
        return SimpleNamespace(
            parsed=Assessment(
                conclusion="insufficient",
                explanation="证据已变化",
                alternative="需要重新读取",
                next_check="刷新案件后再确认",
                references=[1],
            ),
            model_name="fixture-model",
        )

    client = _client([1])
    client.chat.side_effect = change
    with pytest.raises(IncidentReviewConflict) as conflict:
        await review_incident(review_db, incident.incident_id, _analyst(), client, fingerprint=fingerprint)
    assert conflict.value.reason == "changed"
    async with review_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.ProbeIncidentReview)) == 0

    calls["access"] = 0

    def deny_after(_principal, _incident):
        calls["access"] += 1
        return calls["access"] == 1

    monkeypatch.setattr("app.services.incident_model_review.can_confirm", deny_after)
    restored = await _case(
        review_db,
        _obs("perm-connect", "connect", "/data/local/tmp/perm", 40, remote=ADDRESS),
        _obs("perm-write", "write", "/data/local/tmp/perm", 0),
        _obs("perm-exec", "exec", "/data/local/tmp/perm", 10),
    )
    # The helper returns the first incident. Load the permission case explicitly.
    async with review_db() as db:
        rows = list(await db.scalars(select(models.ProbeIncident)))
        target = next(row for row in rows if row.file_path == "/data/local/tmp/perm")
        db.expunge(target)
    client.chat.side_effect = None
    client.chat.return_value = SimpleNamespace(
        parsed=Assessment(
            conclusion="suspicious",
            explanation="权限在调用期间取消",
            alternative="结论不能留下",
            next_check="重新授权后再确认",
            references=[1, 2, 3],
        ),
        model_name="fixture-model",
    )
    with pytest.raises(IncidentReviewConflict):
        await review_incident(
            review_db, target.incident_id, _analyst(), client, fingerprint=digest(project_incident(target)),
        )
    async with review_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.ProbeIncidentReview)) == 0

@pytest.mark.asyncio
@pytest.mark.parametrize("state", [None, "SYN_SENT", "FAILED"])
async def test_model_never_turns_an_address_or_attempt_into_a_connection(review_db, state):
    incident = await _case(
        review_db,
        _obs("write", "write", PATH, 0),
        _obs("exec", "exec", PATH, 30),
        _obs("connect", "connect", PATH, 50, remote=ADDRESS, state=state),
    )
    projection = project_incident(incident)
    assert projection["network"] == "connect_unverified"
    assert all(row["category"] != "connect" for row in projection["steps"])
