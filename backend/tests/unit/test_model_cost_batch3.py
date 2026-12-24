"""第三批：价格、用量记账、并发预留、出站最小化和人工复核。"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.core.config import Settings
from app.core.errors import BudgetExceededError
from app.core.llm.base import LLMMessage, ProviderResponse
from app.services.budget_service import (
    BudgetService,
    compute_llm_cost_usd,
    lookup_model_price,
    paid_models_priced,
)
from app.services.probe_review import assert_minimized_outbound, assess, model_facts


def _settings(**overrides) -> Settings:
    values = dict(
        llm_mode="openai_compatible",
        llm_primary_model="vendor-unknown",
        llm_fallback_models="vendor-fallback",
        event_token_budget=1000,
        per_agent_token_cap=1000,
        global_token_budget=10_000,
        event_cost_budget_usd=5.0,
        budget_enabled=True,
    )
    values.update(overrides)
    return Settings(**{k: v for k, v in values.items()})


def test_unknown_model_is_not_zero_cost():
    quote = lookup_model_price("vendor-unknown")
    assert quote["known"] is False
    assert quote["status"] == "价格未知"
    with pytest.raises(ValueError, match="价格未知"):
        compute_llm_cost_usd("vendor-unknown", 10_000, 5_000)
    assert compute_llm_cost_usd("mock-model", 10_000, 5_000) == 0.0
    assert paid_models_priced(_settings()) is False
    assert paid_models_priced(_settings(llm_mode="mock", llm_primary_model="mock-model")) is True


@pytest.mark.asyncio
async def test_invalid_json_still_charges_provider_usage():
    from app.core.errors import LLMError
    from app.core.llm.base import InMemoryLLMCallAuditRecorder
    from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient

    budget = BudgetService(settings=_settings(llm_primary_model="mock-model", llm_mode="mock"))
    charges: list[tuple[int, int]] = []
    original = budget.charge_llm

    async def tracking(*args, **kwargs):
        charges.append((args[3], args[4]))
        return await original(*args, **kwargs)

    budget.charge_llm = tracking  # type: ignore[method-assign]
    client = OpenAICompatibleLLMClient(
        base_url="http://127.0.0.1:9",
        api_key="test",
        primary_model="mock-model",
        budget_service=budget,
        timeout_seconds=2,
        audit_recorder=InMemoryLLMCallAuditRecorder(),
    )

    async def fake_request(messages, **kwargs):
        del messages, kwargs
        return ProviderResponse(
            content="{not-json",
            model_name="mock-model",
            prompt_tokens=100,
            completion_tokens=20,
            total_tokens=120,
            finish_reason="stop",
        )

    client._request = fake_request  # type: ignore[method-assign]
    with pytest.raises(LLMError):
        await client.chat(
            [LLMMessage(role="user", content="ping")],
            event_id="evt-cost",
            agent_name="probe_evidence_review",
            prompt_key="probe_evidence_review_v2",
            json_mode=True,
            max_tokens=32,
        )
    assert charges[0] == (100, 20)
    assert len(charges) >= 1
    usage = await budget.get_usage("evt-cost")
    assert usage.event_tokens == 120 * len(charges)


@pytest.mark.asyncio
async def test_concurrent_reserve_allows_only_one_when_quota_fits_once():
    budget = BudgetService(
        settings=_settings(
            llm_mode="mock",
            llm_primary_model="mock-model",
            event_token_budget=100,
            per_agent_token_cap=100,
        )
    )
    await budget.charge_llm("evt-cap", "probe_evidence_review", "mock-model", 40, 0)

    async def attempt(name: str):
        try:
            await budget.reserve_llm(
                "evt-cap", "probe_evidence_review", "mock-model", 20, 40, name, purpose="manual"
            )
            return "ok"
        except BudgetExceededError:
            return "denied"

    results = await asyncio.gather(attempt("a1"), attempt("a2"))
    assert results.count("ok") == 1
    assert results.count("denied") == 1


@pytest.mark.asyncio
async def test_timeout_without_usage_stays_pending_reconcile():
    budget = BudgetService(settings=_settings(llm_mode="mock", llm_primary_model="mock-model"))
    await budget.reserve_llm(
        "evt-to", "probe_evidence_review", "mock-model", 10, 10, "att-1", purpose="manual"
    )
    await budget.mark_pending_reconcile("att-1", "llm_timeout")
    assert budget._pending_reconcile["att-1"]["status"] == "待对账"
    usage = await budget.get_usage("evt-to")
    assert usage.event_tokens == 0


@pytest.mark.asyncio
async def test_outbound_projection_rejects_secrets_and_paths():
    with pytest.raises(ValueError, match="forbidden"):
        assert_minimized_outbound({"cmdline": "cat /data/secret", "token": "abc"})
    current = {
        "facts": [{
            "time": "2026-12-24T00:00:00+00:00",
            "name": "FILE_WRITE",
            "category": "A2_FILE",
            "relation": "anchor",
            "dimensions": [],
            "observations": [],
        }],
        "gaps": [],
        "collections": [],
    }
    client = SimpleNamespace(chat=AsyncMock(return_value=SimpleNamespace(
        parsed={
            "conclusion": "insufficient",
            "explanation": "缺口仍在",
            "alternative": "正常写入",
            "next_check": "核对对象",
            "references": [1],
        },
        model_name="mock-model",
    )))
    # Assessment model is required by assess(); use the real schema via parsed object.
    from app.services.probe_review import Assessment

    client.chat.return_value.parsed = Assessment(
        conclusion="insufficient",
        explanation="缺口仍在",
        alternative="正常写入",
        next_check="核对对象",
        references=[1],
    )
    result = await assess("evt", current, None, client)
    sent = client.chat.await_args.args[0][-1].content
    assert "cmdline" not in sent and "/data/" not in sent
    assert result["conclusion"] == "insufficient"
    assert "device_id" not in str(model_facts(current))


def test_paid_auto_dispatch_pauses_when_price_unknown():
    from app.services.auto_investigate_policy import AutoInvestigatePolicyService

    settings = _settings(auto_investigate_enabled=True, llm_mode="openai_compatible")
    decision = AutoInvestigatePolicyService(settings).evaluate(
        SimpleNamespace(
            status="new",
            severity="critical",
            event_type="a2_file",
            creation_source_ref={"source_product": "ohos_edr_probe"},
            source_type=None,
        ),
        link_role="primary",
        source_product="ohos_edr_probe",
    )
    assert decision.eligible is False
    assert decision.reason == "price_unknown"


@pytest.mark.asyncio
async def test_revoked_reviewer_cannot_publish_stale_assessment(monkeypatch):
    from fastapi import HTTPException

    from app.api.v1 import probe_reviews as api
    from app.core.auth import Principal

    actor = Principal(subject="analyst", tenant_id="ohos", roles=["analyst"])
    current = {"facts": [], "gaps": [], "collections": []}
    states = [
        {"current": current, "fingerprint": "a" * 64, "can_review": True, "attestable": []},
        {"current": current, "fingerprint": "a" * 64, "can_review": False, "attestable": []},
    ]

    async def fake_current(*_args, **_kwargs):
        return states.pop(0) if states else {
            "current": current, "fingerprint": "a" * 64, "can_review": False, "attestable": []
        }

    monkeypatch.setattr(api, "_history", AsyncMock(return_value=[]))
    monkeypatch.setattr(api, "_current", fake_current)
    body = api.ReviewRequest(revision=0, fingerprint="a" * 64, mode="analyse")
    with pytest.raises(HTTPException) as denied:
        await api._save("evt", actor, body)
    assert denied.value.status_code == 403


@pytest.mark.asyncio
async def test_mock_manual_review_uses_golden_and_charges_tokens():
    from app.core.config import get_settings
    from app.core.llm.base import InMemoryLLMCallAuditRecorder
    from app.core.llm.mock_client import MockLLMClient

    budget = BudgetService(settings=get_settings())
    client = MockLLMClient(
        audit_recorder=InMemoryLLMCallAuditRecorder(),
        budget_service=budget,
    )
    current = {
        "facts": [{
            "time": "2026-12-24T00:00:00+00:00",
            "name": "FILE_WRITE",
            "category": "A2_FILE",
            "relation": "anchor",
            "dimensions": [],
            "observations": [],
        }],
        "gaps": ["single"],
        "collections": [],
    }
    result = await assess("evt-mock-review", current, None, client)
    assert result["model"] == "mock-model"
    assert result["conclusion"] == "insufficient"
    usage = await budget.get_usage("evt-mock-review")
    assert usage.event_tokens > 0


@pytest.mark.asyncio
async def test_auto_cannot_consume_manual_review_reserve():
    budget = BudgetService(
        settings=_settings(
            llm_mode="mock",
            llm_primary_model="mock-model",
            event_token_budget=100,
            per_agent_token_cap=100,
            manual_review_reserve_tokens=40,
        )
    )
    with pytest.raises(BudgetExceededError):
        await budget.reserve_llm(
            "evt-hold", "triage", "mock-model", 30, 40, "auto-1", purpose="auto"
        )
    held = await budget.reserve_llm(
        "evt-hold", "probe_evidence_review", "mock-model", 30, 40, "manual-1", purpose="manual"
    )
    assert held["tokens"] == 70
