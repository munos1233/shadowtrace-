"""B8。真实路由、授权与 PostgreSQL 验证三种同时间记录均能翻页。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.api.v1 import deps
from app.core.errors import ValidationError
from app.db import models as m
from app.db.orm.detection_promotion import DetectionPromotionORM
from app.main import app
from app.models.detection_governance import DetectionGovernancePromotionGateResult
from app.models.detection_promotion import DetectionPromotionRequest
from app.services.detection_governance_service import (
    DetectionGovernanceService,
    _resolve_active_approval,
    _row_to_decision,
)
from app.services.detection_promotion_service import DetectionPromotionService
from app.services.detection_rule_runtime import DetectionRuleRuntimeService
from tests.unit.test_core_release import release_api as release_api

STAMP = datetime(2026, 12, 17, tzinfo=UTC)
HASH = "a" * 64


def records(tenant, package, count):
    for i in range(1, count + 1):
        suffix = f"{tenant}-{package}-{i:02d}"
        yield m.CandidateDetection(
            candidate_detection_id=f"c-{suffix}",
            source_tenant_id=tenant,
            package_id=package,
            package_version=1,
            detection_scope_id="scope",
            cutoff_at=STAMP,
            rule_id="rule",
            rule_version=1,
            operator="event_count",
            window_kind="hour",
            matched_value=1,
            severity="high",
            provenance={},
            content_hash=HASH,
            idempotency_key=suffix,
            schema_version="1.0",
        )
        if i > 21:
            continue
        decision_id = f"d-{suffix}"
        refs = dict(
            package_id=package,
            package_version=1,
            package_content_hash=HASH,
            detection_scope_id="scope",
            feature_contract_version="1",
        )
        payload = dict(
            decision_id=decision_id,
            tenant_id=tenant,
            decision="approve",
            binding_hash=HASH,
            decision_hash=HASH,
            reviewer_subject="reviewer",
            decided_at=STAMP.isoformat(),
            policy_version="test",
            candidate_binding=dict(
                candidate_set_hash=HASH,
                candidate_refs=refs,
                detection_scope_id="scope",
                feature_contract_version="1",
            ),
            evaluation_binding=dict(
                evaluation_id="eval",
                dataset_id="dataset",
                dataset_version="1",
                dataset_content_hash=HASH,
                artifact_hash=HASH,
                code_sha="a" * 7,
            ),
            threshold_binding=dict(manifest_version="1"),
        )
        yield m.DetectionGovernanceDecisionORM(
            decision_id=decision_id,
            tenant_id=tenant,
            decision="approve",
            binding_hash=HASH,
            decision_hash=HASH,
            reviewer_subject="reviewer",
            decided_at=STAMP,
            payload=payload,
        )
        yield DetectionPromotionORM(
            promotion_id=f"p-{suffix}",
            tenant_id=tenant,
            promotion_key=suffix,
            status="pending",
            decision_id=decision_id,
            candidate_detection_id=f"c-{suffix}",
            candidate_content_hash=HASH,
            package_id=package,
            package_version=1,
            package_content_hash=HASH,
            detection_scope_id="scope",
            updated_at=STAMP,
        )


@pytest.mark.asyncio
async def test_governance_paging_same_timestamp_and_scope(audit_db, release_api, monkeypatch):
    actor, _ = release_api
    async with audit_db.begin() as db:
        db.add_all(records("lab", "pkg", 51))
        db.add_all(records("lab", "other", 2))
        db.add_all(records("blocked", "pkg", 4))
    services = {
        deps.get_detection_governance_service: DetectionGovernanceService(audit_db),
        deps.get_detection_rule_runtime_service: DetectionRuleRuntimeService(audit_db),
        deps.get_detection_promotion_service: DetectionPromotionService(
            audit_db,
            event_service=MagicMock(),
            source_ingester=MagicMock(),
        ),
    }

    def provider(instance):
        return lambda: instance

    for dependency, service in services.items():
        monkeypatch.setitem(app.dependency_overrides, dependency, provider(service))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test/api/v1/detection/"
    ) as client:
        stamps = set()
        for path, field, prefix, size in (
            ("governance/decisions", "decision_id", "d", 20),
            ("candidates", "candidate_detection_id", "c", 50),
            ("promotions", "promotion_id", "p", 20),
        ):
            params = dict(tenant_id="lab", package_id="pkg")
            ids = []
            for page in (1, 2):
                response = await client.get(path, params=params | {"page": page})
                assert response.status_code == 200, response.text
                stamps.add(response.headers["x-soc-scope"])
                assert "no-store" in response.headers["cache-control"]
                body = response.json()
                assert (body["total"], body["page"], body["page_size"]) == (size + 1, page, size)
                ids.extend(item[field] for item in body["items"])
            assert ids == [f"{prefix}-lab-pkg-{i:02d}" for i in range(size + 1, 0, -1)]
            assert (await client.get(path, params=params | {"page": 10**21})).json()["items"] == []
            assert (await client.get(path, params={"tenant_id": "lab"})).json()["total"] == size + 3
            assert (
                await client.get(path, params=params | {"tenant_id": "blocked"})
            ).status_code == 404
            actor.device_ids = frozenset({"device"})
            assert (await client.get(path, params=params)).status_code == 404
            actor.device_ids = None
        assert len(stamps) == 1
        actor.subject = "another"
        changed = await client.get("candidates", params=params)
        assert changed.headers["x-soc-scope"] not in stamps


def decision(identity, kind, supersedes=None, stamp=STAMP):
    row = next(
        item
        for item in records("lab", "pkg", 1)
        if isinstance(item, m.DetectionGovernanceDecisionORM)
    )
    row.decision_id = identity
    row.decision = kind
    row.supersedes_decision_id = supersedes
    row.decided_at = stamp
    row.payload.update(
        decision_id=identity,
        decision=kind,
        supersedes_decision_id=supersedes,
        decided_at=stamp.isoformat(),
    )
    return row


def test_same_timestamp_revoke_is_independent_of_display_order():
    approve = _row_to_decision(decision("old", "approve"))
    revoke = _row_to_decision(decision("withdraw", "revoke", "old"))
    other = _row_to_decision(decision("new", "approve"))
    reject = _row_to_decision(decision("reject", "reject"))
    for chain in ([approve, revoke], [revoke, approve]):
        assert _resolve_active_approval(chain, now=STAMP) is None
        assert _resolve_active_approval([other, *chain], now=STAMP) == other
        assert _resolve_active_approval([reject, *chain, other], now=STAMP) is None


@pytest.mark.asyncio
async def test_gate_is_independent_of_the_200_row_display_limit(audit_db):
    service = DetectionGovernanceService(audit_db, now=lambda: STAMP + timedelta(minutes=1))

    async def active():
        return await service.resolve_active_approval(tenant_id="lab", binding_hash=HASH)

    async with audit_db.begin() as db:
        db.add(decision("z-current", "approve"))
        db.add_all(decision(f"y-{i}", "expire", f"historic-{i}") for i in range(201))
    assert (await active()).decision_id == "z-current"
    async with audit_db.begin() as db:
        db.add(decision("a-withdraw", "revoke", "z-current"))
    assert await active() is None
    async with audit_db.begin() as db:
        db.add(decision("a-renew", "approve"))
    assert (await active()).decision_id == "a-renew"
    async with audit_db.begin() as db:
        db.add(decision("a-deny", "reject"))
    assert await active() is None
    async with audit_db.begin() as db:
        db.add(decision("next", "approve", stamp=STAMP + timedelta(seconds=1)))
    assert (await active()).decision_id == "next"


@pytest.mark.asyncio
async def test_explicit_promotion_must_match_the_current_approval():
    governance = AsyncMock(spec=DetectionGovernanceService)
    governance.evaluate_promotion_gate.return_value = DetectionGovernancePromotionGateResult(
        allowed=True, decision_id="current"
    )
    promotion = DetectionPromotionService(
        MagicMock(), governance=governance, event_service=MagicMock(), source_ingester=MagicMock()
    )
    with pytest.raises(ValidationError, match="active approval"):
        await promotion.promote_candidate(
            SimpleNamespace(tenant_id="lab"),
            DetectionPromotionRequest(
                tenant_id="lab", candidate_detection_id="candidate", decision_id="old"
            ),
        )
    governance.get_decision.assert_not_awaited()
