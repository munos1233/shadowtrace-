"""核心分支从 main 同步后的选证、调查和去适配回归。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text

from app.detection.operators.event_sequence import selected_sequences
from app.detection.sequences.releases import ALL_SEQUENCES, SENSITIVE_UPLOAD_SEQUENCE_V1
from app.detection.sequences.risk import score_chain
from app.services.incident_work import Decision, transition
from tests.unit.core_db_fixtures import TENANT

START = datetime(2026, 12, 1, tzinfo=UTC)


_CATEGORIES = {
    "anomalous_login": "identity",
    "sensitive_access": "data_access",
    "bulk_read": "data_access",
    "egress": "data_exfiltration",
}


def _obs(key, seconds, action, **attrs):
    return SimpleNamespace(
        observation_id=key,
        observed_at=START + timedelta(seconds=seconds),
        action=action,
        category=_CATEGORIES[action],
        source_tenant_id=TENANT,
        source_revision=1,
        normalized_attributes=attrs,
        source_ref=SimpleNamespace(source_product="business_audit", source_revision=1),
    )


def test_core_tree_has_no_ohos_adapter_imports():
    from pathlib import Path

    import app

    root = Path(app.__file__).resolve().parent
    assert (root / "main.py").is_file()
    leftovers = []
    for path in root.rglob("*.py"):
        text = path.read_text()
        if "ohos_probe" in text or "probe_access" in text or "from app.adapters.ohos" in text:
            leftovers.append(str(path.relative_to(root)))
    assert leftovers == []


def test_ordered_selector_keeps_later_strong_upload():
    rule = SENSITIVE_UPLOAD_SEQUENCE_V1
    rows = [
        _obs("login", 0, "anomalous_login", account_id="a", session_id="s"),
        _obs(
            "tiny", 10, "egress", account_id="a", session_id="s", upload_bytes=2, result="success"
        ),
        _obs("read", 20, "sensitive_access", account_id="a", session_id="s", quantity=8),
        _obs(
            "upload",
            30,
            "egress",
            account_id="a",
            session_id="s",
            upload_bytes=100_000_000,
            result="success",
        ),
    ]
    selected = list(selected_sequences(rows, rule))
    assert selected
    ids = [item.observation_id for item in selected[0][0]]
    assert "upload" in ids
    assert "read" in ids


def test_risk_score_uses_selected_chain_not_background_noise():
    rule = SENSITIVE_UPLOAD_SEQUENCE_V1
    rows = [
        _obs("login", 0, "anomalous_login", account_id="a", session_id="s"),
        _obs("read", 20, "sensitive_access", account_id="a", session_id="s", quantity=8),
        _obs(
            "upload",
            30,
            "egress",
            account_id="a",
            session_id="s",
            upload_bytes=100_000_000,
            result="success",
            destination_trust="new",
        ),
    ]
    selected = list(selected_sequences(rows, rule))
    assert selected
    score, level, reasons, _baseline = score_chain(selected[0][0], rule, trusted=True)
    assert score >= 60
    assert level in {"medium", "high", "critical"}
    assert reasons
    assert ALL_SEQUENCES[rule.sequence_id] is rule


@pytest.mark.asyncio
async def test_investigation_reason_and_outcome_are_required(audit_db):
    from app.core.auth import Principal
    from app.db import models as m

    async with audit_db() as db, db.begin():
        db.add(
            m.CrossDomainIncident(
                incident_id="cdinc-core-1",
                source_tenant_id=TENANT,
                account_id="acct-1",
                session_id="sess-1",
                identity_key="k1",
                title="core case",
                first_seen=START,
                last_seen=START,
                observation_ids=[],
                source_object_ids=[],
                candidate_ids=[],
                timeline=[],
                weak_context=[],
                sequence_ids=[],
                sequence_hashes=[],
            )
        )
    principal = Principal(subject="analyst", tenant_id=TENANT, roles=["analyst"])
    async with audit_db() as db, db.begin():
        claimed = await transition(
            db,
            principal,
            "cdinc-core-1",
            Decision(publication_version=1, revision=0, operation="claim"),
        )
        assert claimed["state"] == "investigating"
        with pytest.raises(Exception) as short:
            await transition(
                db,
                principal,
                "cdinc-core-1",
                Decision(
                    publication_version=1,
                    revision=1,
                    operation="review",
                    reason=".",
                    outcome="no_action",
                ),
            )
        assert getattr(short.value, "status_code", None) == 422
        reviewed = await transition(
            db,
            principal,
            "cdinc-core-1",
            Decision(
                publication_version=1,
                revision=1,
                operation="review",
                reason="核对登录与上传顺序",
                outcome="no_action",
            ),
        )
        assert reviewed["state"] == "reviewed"
        resolved = await transition(
            db,
            principal,
            "cdinc-core-1",
            Decision(
                publication_version=1,
                revision=2,
                operation="resolve",
                reason="确认无需处置",
            ),
        )
        assert resolved["state"] == "resolved"


@pytest.mark.asyncio
async def test_core_schema_has_investigation_tables_without_probe_tables(audit_db):
    async with audit_db() as db:
        names = set(
            await db.scalars(
                text("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
            )
        )
    assert "queue_snapshot" in names
    assert "incident_background" in names
    assert "sequence_weak_member" in names
    assert "shadow_retry" in names
    assert "probe_incident" not in names
    assert "probe_file_activity_case" not in names
    async with audit_db() as db:
        version = await db.scalar(select(m_investigation_version()))
    assert version is None or version >= 1


def m_investigation_version():
    from app.db.models import SecurityEvent

    return SecurityEvent.investigation_version
