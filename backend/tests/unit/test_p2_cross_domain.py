"""Cross-domain cases follow account sessions. Probe telemetry does not become those actions."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    GEO_SENSITIVE_SEQUENCE_V1,
    IDENTITY_EXFIL_SEQUENCE_V1,
)
from app.ingestion.probe_telemetry import apply_probe_semantics
from app.ingestion.source_ingester import SourceIngester
from app.models.enums import SourceObjectKind
from app.models.source import SourceAlert, SourceReference
from app.services.behavior_observation_projection import BehaviorObservationProjection
from app.services.cross_domain_case import assemble_cross_domain
from app.db import models

START = datetime(2026, 12, 14, tzinfo=UTC)
TENANT = "lab"
OTHER = "other"
ACCOUNT = "acct-1"
SESSION = "sess-1"
DEVICE = "handset-1"
DESTINATION = "203.0.113.50"
OBJECT = "ledger-row"
PATH = "/data/secret-body"


def _when(seconds: int) -> str:
    return (START + timedelta(seconds=seconds)).isoformat()


def _login(seconds, *, account=ACCOUNT, session=SESSION, tenant=TENANT, exception=None, accounts=None):
    body = {
        "audit_action": "anomalous_login",
        "login_result": "success",
        "session_id": session,
        "trusted_device": DEVICE,
        "ohos_user_id": 100,
        "coarse_location": "region-east",
        "new_device": True,
        "occurred_at": _when(seconds),
    }
    if accounts is None:
        body["account"] = account
    else:
        body["accounts"] = accounts
    if exception:
        body["audit_exception"] = exception
    return tenant, "account_audit", body


def _read(action, seconds, *, account=ACCOUNT, session=SESSION, tenant=TENANT, exception=None, quantity=4):
    body = {
        "audit_action": action,
        "account": account,
        "session_id": session,
        "read_object": OBJECT,
        "result": "success",
        "quantity": quantity,
        "occurred_at": _when(seconds),
    }
    if exception:
        body["audit_exception"] = exception
    return tenant, "business_audit", body


def _upload(seconds, *, account=ACCOUNT, session=SESSION, tenant=TENANT, exception=None, quantity=128):
    body = {
        "audit_action": "egress",
        "account": account,
        "session_id": session,
        "destination": DESTINATION,
        "direction": "upload",
        "upload_bytes": quantity,
        "result": "success",
        "occurred_at": _when(seconds),
    }
    if exception:
        body["audit_exception"] = exception
    return tenant, "upload_audit", body


def _probe(name, seconds, *, session=None):
    body = {
        "source_event_name": name,
        "device_id": DEVICE,
        "file_path": PATH,
        "remote_ip": DESTINATION,
        "occurred_at": _when(seconds),
    }
    if session:
        body["account_session_id"] = session
        body["user_id"] = 100
    apply_probe_semantics(body)
    return TENANT, "ohos_edr_probe", body


@pytest_asyncio.fixture
async def audit_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the cross-domain fixture")
    admin = create_async_engine(url)
    schema = f"crossdom_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}})
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with factory() as db, db.begin():
            db.add(models.SourceConnector(
                connector_id="audit", source_product="account_audit", display_name="audit",
            ))
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def _project(factory, tenant, product, body, key):
    async with factory() as db, db.begin():
        db.add(models.SourceObject(
            source_record_id=key,
            source_product=product,
            source_tenant_id=tenant,
            connector_id="audit",
            source_kind="alert",
            source_object_id=key,
            normalized=body,
            raw_payload={"destination": DESTINATION, "body": OBJECT, "path": PATH},
            current_state_version=1,
            ingested_at=START,
        ))
    assert await BehaviorObservationProjection(factory).on_source_record_persisted(key)


def test_existing_sequences_keep_their_hashes_and_probe_words_stay_closed():
    assert IDENTITY_EXFIL_SEQUENCE_V1.sequence_hash == (
        "5681ece999fc2d63fcb49419c0cfad7160d900cb8e1fea31ccad914922795aad"
    )
    assert GEO_SENSITIVE_SEQUENCE_V1.sequence_hash == (
        "3ea3aed5f144f81a77f25060f48e3f3016b3fe7a005f5c75a9678b5b7e864cb7"
    )
    assert [step["action"] for step in ACCOUNT_EXFIL_SEQUENCE_V1.sequence_steps] == ["anomalous_login", "egress"]
    assert ACCOUNT_EXFIL_SEQUENCE_V1.max_step_gap_seconds == 86_400
    for name in ("PROC_EXEC", "FILE_MODIFY", "NET_CONNECT", "DEVICE_UNLOCK"):
        payload = {"source_event_name": name, "file_path": PATH, "remote_ip": DESTINATION}
        apply_probe_semantics(payload)
        assert payload.get("action") not in {
            "login", "anomalous_login", "privilege_change", "sensitive_access", "bulk_read", "egress",
        }
        assert payload.get("category") not in {"identity", "data_access", "data_exfiltration"}


@pytest.mark.asyncio
async def test_one_session_becomes_one_case_and_replay_does_not_duplicate(audit_db):
    records = [
        ("upload", _upload(30)),
        ("read", _read("sensitive_access", 10)),
        ("bulk", _read("bulk_read", 20, quantity=200)),
        ("login", _login(0)),
        ("exec", _probe("PROC_EXEC", 40, session=SESSION)),
        ("tcp", _probe("NET_CONNECT", 50)),
    ]
    for key, (tenant, product, body) in records:
        await _project(audit_db, tenant, product, body, key)
    first = await assemble_cross_domain(audit_db)
    second = await assemble_cross_domain(audit_db)
    assert first["created"] == 1 and second["created"] == 0 and second["updated"] == 1
    async with audit_db() as db:
        case = await db.scalar(select(models.CrossDomainIncident))
        assert case is not None
        assert case.account_id == ACCOUNT and case.session_id == SESSION
        assert set(case.sequence_ids) == {"geo-sensitive-v1", "account-exfil-v1"}
        assert "identity-exfil-v1" not in case.sequence_ids
        actions = [step["action"] for step in case.timeline]
        assert "anomalous_login" in actions and "sensitive_access" in actions and "bulk_read" in actions
        assert "egress" in actions and "execute" in actions
        assert any(step["relation"] == "端侧同会话" and step["action"] == "execute" for step in case.timeline)
        assert all(step["relation"] != "弱上下文" for step in case.timeline)
        assert case.weak_context and case.weak_context[0]["action"] == "connect"
        rendered = str(case.title) + str(case.timeline) + str(case.weak_context)
        for secret in (DESTINATION, OBJECT, PATH, "数据外传完成", "读取了敏感数据"):
            assert secret not in rendered
        baselines = list(await db.scalars(select(models.AuditAccountBaseline)))
        assert baselines and all(item.established is False for item in baselines)
        assert all(DESTINATION not in item.fingerprint and OBJECT not in item.fingerprint for item in baselines)
        source = await db.get(models.SourceObject, "upload")
        assert source.raw_payload["destination"] == DESTINATION
        assert await db.scalar(select(func.count()).select_from(models.InvestigationIntent)) == 0
        assert await db.scalar(select(func.count()).select_from(models.Action)) == 0
        assert await db.scalar(select(func.count()).select_from(models.SecurityEvent)) == 0


@pytest.mark.asyncio
async def test_account_exfil_does_not_hit_the_four_step_rule(audit_db):
    await _project(audit_db, *_upload(20), "up")
    assert (await assemble_cross_domain(audit_db))["created"] == 0
    await _project(audit_db, *_login(0), "login")
    assert (await assemble_cross_domain(audit_db))["created"] == 1
    async with audit_db() as db:
        case = await db.scalar(select(models.CrossDomainIncident))
        assert case.sequence_ids == ["account-exfil-v1"]
        assert [step["action"] for step in case.timeline] == ["anomalous_login", "egress"]


@pytest.mark.asyncio
async def test_split_accounts_exceptions_and_thin_history_do_not_merge(audit_db):
    await _project(audit_db, *_login(0, account="alice", session="sa"), "a-login")
    await _project(audit_db, *_upload(10, account="alice", session="sa"), "a-up")
    await _project(audit_db, *_login(0, account="bob", session="sb"), "b-login")
    await _project(audit_db, *_upload(10, account="bob", session="sb"), "b-up")
    await _project(audit_db, *_login(0, account="vpn", session="sv", exception="vpn"), "v-login")
    await _project(audit_db, *_upload(10, account="vpn", session="sv"), "v-up")
    await _project(audit_db, *_login(0, tenant=OTHER, account="cross", session="sc"), "c-login")
    await _project(audit_db, *_upload(10, tenant=TENANT, account="cross", session="sc"), "c-up")
    await _project(audit_db, *_login(0, account="new", session="sn"), "n-login")
    for name in ("shared_egress", "legitimate_roam", "authorized_backup", "software_upgrade"):
        await _project(audit_db, *_login(0, account=name, session=name, exception=name), name)
        await _project(audit_db, *_upload(5, account=name, session=name, exception=name), name + "-up")
    await assemble_cross_domain(audit_db)
    async with audit_db() as db:
        cases = list(await db.scalars(select(models.CrossDomainIncident)))
        assert {case.account_id for case in cases} == {"alice", "bob"}
        assert all(case.source_tenant_id == TENANT for case in cases)
        notes = list(await db.scalars(select(models.AuditBaselineNote)))
        assert any(note.status == "baseline_unavailable" and note.account_id == "new" for note in notes)
        established = list(await db.scalars(
            select(models.AuditAccountBaseline).where(models.AuditAccountBaseline.established.is_(True))
        ))
        assert established == []
        incomplete = await db.scalar(
            select(models.BehaviorObservation).where(models.BehaviorObservation.source_object_id == "v-login")
        )
        assert incomplete.action is None and incomplete.category is None


@pytest.mark.asyncio
async def test_missing_fields_stay_blank_and_source_commit_survives_follow_up(audit_db, monkeypatch):
    await _project(audit_db, TENANT, "account_audit", {
        "audit_action": "anomalous_login", "account": ACCOUNT, "occurred_at": _when(0),
    }, "partial")
    await _project(audit_db, TENANT, "business_audit", {
        "audit_action": "sensitive_access", "account": ACCOUNT, "session_id": SESSION, "occurred_at": _when(1),
    }, "noread")
    await _project(audit_db, TENANT, "upload_audit", {
        "audit_action": "egress", "account": ACCOUNT, "session_id": SESSION,
        "destination": DESTINATION, "direction": "upload", "occurred_at": _when(2),
    }, "nobody")
    async with audit_db() as db:
        rows = list(await db.scalars(select(models.BehaviorObservation)))
        assert rows and all(row.action is None and row.category is None for row in rows)
    def explode(_factory):
        raise RuntimeError("baseline failed")
    monkeypatch.setattr("app.services.cross_domain_case.schedule_cross_domain", explode)

    class Events:
        async def ingest_source_object(self, source, fail_soft=False):
            async with audit_db() as db, db.begin():
                db.add(models.SourceObject(
                    source_record_id="committed",
                    source_product=source.reference.source_product,
                    source_tenant_id=source.reference.source_tenant_id,
                    connector_id="audit",
                    source_kind="alert",
                    source_object_id=source.reference.source_object_id,
                    normalized=source.normalized,
                    raw_payload=source.raw_payload,
                    current_state_version=1,
                    ingested_at=START,
                ))
            return SimpleNamespace(source_record_id="committed", accepted=True, idempotent=False)

    alert = SourceAlert(
        reference=SourceReference(
            source_kind=SourceObjectKind.ALERT,
            source_product="account_audit",
            source_tenant_id=TENANT,
            connector_id="audit",
            source_object_id="committed",
            source_updated_at=START,
        ),
        normalized={"audit_action": "login", "account": ACCOUNT, "session_id": SESSION, "login_result": "success"},
        raw_payload={"kept": True},
    )
    result = await SourceIngester(Events(), audit_db).ingest_source_alert(alert, source_type="account_audit")
    assert result.accepted is True
    async with audit_db() as db:
        assert await db.get(models.SourceObject, "committed") is not None
        assert await db.scalar(select(func.count()).select_from(models.CrossDomainIncident)) == 0
