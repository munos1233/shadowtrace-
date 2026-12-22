"""跨设备调查工作台的冻结身份和优先级契约。"""

from types import SimpleNamespace

from app.services.case_risk import project
from app.services.cross_domain_case import _identity_scope


def _observation(action, *, product="account_audit", device="device-a"):
    return SimpleNamespace(
        action=action,
        observation_id=action,
        normalized_attributes={
            "device_id": device,
            "trusted_device_fingerprint": f"fp-{device}",
            "destination_trust": "new" if action == "egress" else None,
            "result": "success" if action == "egress" else None,
            "object_class": "restricted" if action == "bulk_read" else None,
        },
        source_ref=SimpleNamespace(source_product=product),
    )


def _match(sequence_id="account-exfil-v1"):
    return {
        "partition": ("trusted", "realm/east", "instance-a", "fp-device-a"),
        "release": SimpleNamespace(sequence_id=sequence_id),
    }


def test_case_identity_scope_freezes_session_and_device_fingerprint():
    scope = _identity_scope(_match(), [_observation("anomalous_login"), _observation("egress")])
    assert scope["authority"] == "realm/east"
    assert scope["session_instance"] == "instance-a"
    assert scope["trusted_device_fingerprint"] == "fp-device-a"
    assert scope["strength"] == "trusted_partition"


def test_risk_projection_is_explainable_and_does_not_duplicate_reasons():
    facts = [_observation("anomalous_login"), _observation("bulk_read"), _observation("egress")]
    facts[1].normalized_attributes["quantity"] = 50000
    matches = [dict(_match(), observations=facts), dict(_match(), observations=facts)]
    score, level, reasons, baseline = project(matches, prior=[10, 20, 30])
    assert project(matches[:1], prior=[10, 20, 30]) == (score, level, reasons, baseline)
    assert level == "critical"
    assert "above_read_baseline" in reasons
    assert "content_link_unconfirmed" in reasons
    assert "trusted_audit_partition" in reasons
    assert baseline["unique_facts"] == 3 and baseline["median_read_quantity"] == 20
    assert baseline["status"] == "cold_start" and baseline["sample_count"] == 0


def test_signed_revocation_must_be_scoped_to_one_privilege_record():
    from datetime import UTC, datetime

    import pytest
    from pydantic import ValidationError

    from app.audit_export.contract import Record
    from app.ingestion.audit_sources import project_audit_source

    common = dict(
        tenant_id="t",
        object_id="r",
        version=1,
        device="a",
        account="u",
        occurred_at=datetime.now(UTC),
        session_id="s",
        result="success",
        exception="permission_revocation",
    )
    record = Record(**common, product="account_audit", action="privilege_change", privilege="data")
    assert record.exception == "permission_revocation"
    with pytest.raises(ValidationError):
        Record(**common, product="upload_audit", action="egress", destination="new")
    sample = dict(
        account="u",
        session_id="s",
        privilege="data",
        result="success",
        audit_action="privilege_change",
    )
    assert "action" not in project_audit_source(
        "account_audit",
        dict(sample, audit_issuer="issuer", audit_exception="permission_revocation"),
        verified=True,
    )
    assert (
        project_audit_source(
            "account_audit", dict(sample, audit_exception="permission_revocation")
        )["action"]
        == "privilege_change"
    )
    assert project_audit_source("account_audit", sample)["action"] == "privilege_change"
