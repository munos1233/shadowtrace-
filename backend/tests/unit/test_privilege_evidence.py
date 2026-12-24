"""双板第三批。签发、权限状态、正式选证、影子分页及历史重建的一致性。"""

from datetime import timedelta
from importlib import import_module
from itertools import permutations

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import select

from app.audit_export.contract import Authority, Record
from app.audit_export.producer import adapt
from app.db import models as m
from app.detection.operators.base import OperatorExecutionContext
from app.detection.operators.event_sequence import EventSequenceOperator
from app.detection.sequences.releases import ACCESS_PRIVILEGES, IDENTITY_EXFIL_SEQUENCE_V1
from app.ingestion import trusted_audit
from app.ingestion.audit_sources import project_audit_source
from app.services import cross_domain_case as cross
from app.services.incident_publication import current_candidate
from tests.unit import test_business_audit_export as producer
from tests.unit import test_ordered_evidence as signed
from tests.unit.test_behavior_coverage import audit_db as audit_db
from tests.unit.test_behavior_coverage import cases, send
from tests.unit.test_transfer_scope import MIB, TASK, fact, verdict


def at(t):
    return signed.START + timedelta(seconds=t)


GRANT = dict(
    action="privilege_change",
    privilege="read-invoice",
    privilege_direction="grant",
    privilege_level="admin",
    task_id=TASK,
    grant_id="private-grant",
    privilege_resource="invoice",
    privilege_valid_from=at(4),
    privilege_valid_until=at(30),
)
USE = dict(grant_id="private-grant", privilege="read-invoice", decision_id="private-decision")
STOP = dict(action="privilege_change", privilege="read-invoice", privilege_direction="revoke")


def chain(*extra, grant=None, read=None, login=None):
    return [
        fact("login", 0, **(login or {})),
        fact("grant", 4, **(GRANT | (grant or {}))),
        fact("read", 10, **(dict(authorization_use=USE,attest=True) | (read or {}))),
        fact("upload", 30, upload_bytes=MIB),
        *extra,
    ]


def check(rows, reason, effective, *, score=74):
    result = verdict(*rows)
    assert result and result[0] == score
    proof = result[3]["privilege_check"]
    assert proof["reason"] == reason and proof["effective_at_read"] is effective
    used = reason == "used"
    assert proof["use_proven"] is used
    assert ("privilege_used" in result[2]) is used
    assert ("admin_granted" in result[2]) is used
    assert "private-" not in str(result)
    return proof


@pytest.mark.parametrize("action", ["sensitive_access", "bulk_read"])
def test_scope_and_proof_are_required(action):
    read = dict(action=action)
    check(chain(read=read), "used", True, score=91)
    check(chain(read=dict(read, authorization_use=None)), "no_decision", True)
    check(chain(read=dict(read, attest=False)), "issuer_not_authorized", True)
    check(chain(read=read, grant=dict(privilege="print")), "privilege_mismatch", False)
    check(chain(read=read, grant=dict(privilege_resource="print")), "resource_mismatch", False)
    check(chain(read=read, grant=dict(privilege_resource=None)), "resource_unknown", None)
    check(chain(read=read, grant=dict(privilege_valid_until=at(10))), "expired", False)
    check(chain(read=read, grant=dict(privilege_valid_from=at(11))), "not_yet_valid", False)
    check(chain(read=read, grant=dict(privilege_valid_from=at(10))), "used", True, score=91)
    check(chain(read=read, grant=dict(privilege_valid_until=None)), "scope_incomplete", None)
    check(chain(read=read, grant=dict(grant_id="another")), "grant_mismatch", False)
    for change in (
        dict(task_id="other"),
        dict(device="other"),
        dict(account="other"),
        dict(session_instance="other"),
        dict(tenant_id="other"),
        dict(result="denied"),
    ):
        result = verdict(*chain(grant=change, read=read))
        assert result[0] == 74 and "privilege_check" not in result[3]


@pytest.mark.parametrize("direction", ["revoke", "reduce"])
def test_late_counterevidence_and_proof_in_paged_shadow(direction):
    stop = fact("stop", 7, **dict(STOP, privilege_direction=direction))
    events = chain(stop)
    reason = "revoked" if direction == "revoke" else "reduced"
    proof = check(events, reason, False)
    assert proof["counter_ref"] == {"observation_id": "stop", "source_revision": 1}
    for order in permutations(events):
        assert check(order, reason, False) == proof
    rule = signed.shadow._rule(ACCESS_PRIVILEGES[0], scope="signed-audit/issuer/main", max_scan=2)
    for batch in [events, events[::-1]]:
        operator = EventSequenceOperator()
        for i in range(0, len(batch), 2):
            hits = operator.evaluate(
                rule,
                OperatorExecutionContext("lab", at(32), batch[i : i + 2], []),
                more_pages=i + 2 < len(batch),
            )
        (hit,) = hits
        assert hit.sequence_provenance["sequence_step_matches"][1]["privilege_check"] == proof
        assert hit.observation_ids == ["login", "grant", "read", "upload"]


def test_stop_scope_and_new_grant():
    for changed in [
        dict(task_id="other"),
        dict(privilege="print"),
        dict(privilege_resource="other"),
        dict(grant_id="other"),
        dict(device="B"),
        dict(session_instance="other"),
        dict(result="denied"),
        dict(withdrawn=True),
    ]:
        check(chain(fact("stop", 7, **(STOP | changed))), "used", True, score=91)
    for t in [4, 7, 10]:
        check(chain(fact("stop", t, **STOP, exception="permission_revocation")), "revoked", False)
    for t in [3, 11]:
        check(chain(fact("stop", t, **STOP)), "used", True, score=91)
    later = fact("other", 8, **dict(GRANT, grant_id="later", privilege="print"))
    check(chain(later), "used", True, score=91)
    check(chain(fact("again", 6, **GRANT)), "ambiguous_grant", None)
    check(
        chain(
            fact("stop", 7, **STOP),
            fact("g2", 8, **dict(GRANT, grant_id="new")),
            read=dict(authorization_use=dict(USE, grant_id="new")),
        ),
        "used",
        True,
        score=91,
    )


@pytest.mark.parametrize("action", ["sensitive_access", "bulk_read"])
def test_explicit_untrusted_not_less_than_new(action):
    history = [
        fact("login", 0, action="anomalous_login", new_device=True),
        fact("read", 10, action=action, object_class="sensitive"),
    ]
    for trust, expected in [("untrusted", 87), ("new", 85)]:
        result = verdict(*history, fact("upload", 30, destination_trust=trust, upload_bytes=MIB))
        assert result[0] == expected and "sensitive_object" in result[2]
        assert result[3]["unique_facts"] == 3


@pytest.mark.parametrize("exception", ["authorized_backup", "software_upgrade"])
def test_exception_compatibility_requires_issuer_and_expiry(exception):
    policy = Authority(
        tenant_id="lab",
        key_hex="ab" * 32,
        products=["upload_audit"],
        devices=["A"],
        exceptions=[exception],
        legacy_exception_until={exception: at(31)},
    )
    record = Record(
        tenant_id="lab",
        device="A",
        session_id="same",
        account="alice",
        object_id="u",
        version=1,
        occurred_at=at(30),
        action="egress",
        product="upload_audit",
        result="success",
        upload_bytes=MIB,
        destination="new",
        destination_trust="new",
        exception=exception,
    )

    def attrs(authority, received, **updates):
        source = trusted_audit._normalized(
            "main", record.model_copy(update=updates), authority, at(received)
        )
        return project_audit_source(record.product, source, verified=True)

    assert attrs(None, 30)["action"] == "egress"
    assert attrs(policy, 30)["audit_exception"] == exception
    assert attrs(policy, 30)["legacy_exception_until"] == at(31).isoformat()
    assert attrs(policy, 31)["exception_reason"] == "legacy_expired"
    assert attrs(policy, 30, occurred_at=at(31))["action"] == "egress"
    assert attrs(policy, 30, task_id=TASK)["action"] == "egress"
    with pytest.raises(ValueError):
        Record.model_validate(
            {**record.model_dump(exclude_unset=True), "legacy_exception_until": at(50)}
        )


def test_producer_roundtrip_and_no_claim_from_wrong_product():
    base = producer.BASE | dict(completed_at=at(4).isoformat())
    grant = adapt(
        producer.event(
            dict(
                base,
                kind="privilege",
                outcome="success",
                **{
                    k: v.isoformat() if k.startswith("privilege_valid_") else v
                    for k, v in GRANT.items()
                    if k != "action"
                },
            )
        )
    )
    read = adapt(
        producer.event(
            dict(
                base,
                kind="read",
                outcome="success",
                task_id=TASK,
                resource_id="invoice",
                returned_rows=50000,
                authorization_use=USE,
                classification="restricted",
            )
        )
    )
    assert grant.grant_id == read.authorization_use.grant_id
    assert grant.privilege_valid_until == at(30)
    for row, patch in [
        (grant, dict(authorization_use=USE)),
        (read, dict(grant_id="x")),
        (grant, dict(privilege_valid_until=at(4))),
    ]:
        with pytest.raises(ValueError):
            Record.model_validate(row.model_dump(exclude_unset=True) | patch)


def migrate(conn):
    with Operations.context(MigrationContext.configure(conn)):
        release = import_module("migrations.versions.0077_privilege_proof")
        release.upgrade()
        release.upgrade()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "action,release",
    [("sensitive_access", ACCESS_PRIVILEGES[0]), ("bulk_read", IDENTITY_EXFIL_SEQUENCE_V1)],
)
async def test_database_restart_late_revoke_and_archive(audit_db, action, release):
    async with audit_db() as db, db.begin():
        db.add(
            signed.shadow._package(
                "signed",
                [signed.shadow._rule(release, scope="signed-audit/issuer/main", max_scan=2)],
            )
        )
    await send(audit_db, "login", 0, action="login", new_device=False)
    await send(audit_db, "grant", 4, **GRANT, new_device=False)
    await send(
        audit_db,
        "read",
        10,
        action=action,
        task_id=TASK,
        read_object="invoice",
        authorization_use=USE,
        attest=True,
    )
    await send(audit_db, "upload", 30, upload_bytes=MIB, task_id=TASK)
    (before,) = await cases(audit_db)
    assert before.risk_score == 91 and before.baseline_state["privilege_check"]["use_proven"]
    await send(audit_db, "stop", 7, **STOP, new_device=False)
    (after,) = await cases(audit_db)
    assert after.risk_score == 74 and after.incident_id == before.incident_id
    assert after.baseline_state["privilege_check"]["reason"] == "revoked"
    query = select(m.CandidateDetection).where(
        current_candidate(), m.CandidateDetection.rule_id == release.sequence_id
    )
    async with audit_db() as db:
        proofs = [
            c.provenance["sequence_step_matches"][1]["privilege_check"]
            for c in await db.scalars(query)
        ]
    assert len(proofs) == 2 and proofs[0] == proofs[1] == after.baseline_state["privilege_check"]
    archive = (await signed.history(audit_db, before.incident_id, "A"))[0]
    assert archive["risk_score"] == 91
    assert any(
        e["ordered_steps"][1].get("privilege_check", {}).get("use_proven")
        for e in archive["candidate_evidence"].values()
    )
    async with audit_db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    await audit_db.kw["bind"].dispose()
    await signed.sessions.drain(audit_db)
    await cross.assemble_cross_domain(audit_db)
    (rebuilt,) = await cases(audit_db)
    assert (
        rebuilt.baseline_state == after.baseline_state
        and rebuilt.publication_version == after.publication_version
    )
    await send(audit_db, "stop", 7, version=2, withdrawn=True, **STOP, new_device=False)
    (restored,) = await cases(audit_db)
    assert restored.risk_score == 91 and restored.incident_id == before.incident_id
    async with audit_db() as db:
        assert not await db.scalar(select(m.Action)) and not await db.scalar(
            select(m.DispositionOutbox)
        )
