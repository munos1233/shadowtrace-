"""案件复核只读评估。替身仅提供进程内响应、预算读写与审计记录。"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.api.v1 import deps
from app.core.config import Settings
from app.core.errors import BudgetExceededError
from app.core.llm.base import LLMAuditError, ProviderResponse
from app.core.llm.mock_client import MockLLMClient
from app.services.incident_assessment import AGENT, PROMPT_KEY, assess, build_client

_PROJECTION = {
    "steps": [
        {"index": 1, "seconds": 0.0, "category": "anomalous_login"},
        {"index": 2, "seconds": 20.0, "category": "sensitive_access"},
        {"index": 3, "seconds": 40.0, "category": "egress"},
    ],
    "gaps": ["content_link_unconfirmed"],
}
_REPORT = {
    "conclusion": "suspicious",
    "explanation": "access_transfer",
    "alternative": "authorized_activity",
    "next_check": "trace_content",
    "references": [3, 2],
}


def _client(**fields):
    return SimpleNamespace(
        chat=AsyncMock(
            return_value=SimpleNamespace(model_name="example-v1", parsed=_REPORT | fields)
        )
    )


def _services(monkeypatch):
    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    backend = redis.get_client.return_value
    backend.hgetall = AsyncMock(return_value={})
    backend.get = AsyncMock(return_value=None)
    backend.pipeline.return_value.execute = AsyncMock()
    monkeypatch.setattr(deps, "_get_redis", lambda: redis)
    session = MagicMock()
    session.commit = AsyncMock()
    factory = MagicMock()
    factory.return_value.__aenter__.return_value = session
    return redis, session, factory


def _live():
    return Settings(
        _env_file=None,
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL="https://example.invalid/v1",
        LLM_PRIMARY_MODEL="site-model",
        LLM_API_KEY="unused-placeholder",
    )


@pytest.mark.asyncio
async def test_only_projected_steps_cross_model_boundary():
    client = _client()
    report = await assess("cdinc-private", _PROJECTION, client)
    assert report["conclusion"] == "suspicious" and report["references"] == [2, 3]
    assert "无法证明" in report["explanation"]
    assert not report["simulated"]
    request = client.chat.await_args
    messages = request.args[0]
    assert [item.role for item in messages] == ["system", "user"]
    assert all("cdinc-private" not in item.content for item in messages)
    assert json.loads(messages[1].content) == _PROJECTION
    assert request.kwargs["agent_name"] == AGENT
    assert request.kwargs["prompt_key"] == PROMPT_KEY


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra",
    [
        {"raw_payload": "private"},
        {
            "steps": [
                *_PROJECTION["steps"],
                {"index": 4, "seconds": 60.0, "category": "raw command"},
            ]
        },
        {"steps": [*_PROJECTION["steps"], {"index": 4, "seconds": 39.0, "category": "egress"}]},
        {"steps": [*_PROJECTION["steps"], {"index": 3, "seconds": 60.0, "category": "egress"}]},
        {
            "steps": [
                *_PROJECTION["steps"],
                {"index": 4, "seconds": float("nan"), "category": "egress"},
            ]
        },
        {"gaps": ["credential=secret"]},
    ],
)
async def test_unknown_projection_rejected_before_model(extra):
    client = _client()
    with pytest.raises(ValueError):
        await assess("case", _PROJECTION | extra, client)
    client.chat.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fields",
    [
        {"conclusion": "confirmed"},
        {"references": [True, 3]},
        {"references": ["2", 3]},
        {"references": [2, 2, 3]},
        {"references": [1, 3]},
        {"references": [2, 4]},
        {"references": []},
        {"explanation": "needs_context"},
        {"alternative": "https://example.invalid"},
        {"next_check": "自动下发处置"},
        {"action": "close"},
    ],
)
async def test_invalid_conclusion_or_unrelated_citation_is_rejected(fields):
    with pytest.raises(ValueError):
        await assess("case", _PROJECTION, _client(**fields))


@pytest.mark.asyncio
async def test_real_mock_client_marks_simulation_and_audits_budget(monkeypatch):
    redis, session, factory = _services(monkeypatch)
    client = await build_client(factory, Settings(_env_file=None, LLM_MODE="mock"))
    assert isinstance(client, MockLLMClient)
    try:
        result = await assess("case", _PROJECTION, client)
    finally:
        await client.aclose()
    assert result["simulated"] and result["conclusion"] == "insufficient"
    assert result["references"] == [1]
    row = session.add.call_args.args[0]
    assert row.agent_name == AGENT and row.prompt_key == PROMPT_KEY
    assert row.status == "success" and row.event_id == "case" and row.total_tokens > 0
    assert not {"messages", "raw_payload", "content", "reason"} & row.__dict__.keys()
    session.commit.assert_awaited_once()
    redis.get_client.return_value.pipeline.return_value.execute.assert_awaited_once()


@pytest.mark.asyncio
async def test_no_paid_request_if_redis_is_unavailable(monkeypatch):
    redis, session, factory = _services(monkeypatch)
    redis.ping.return_value = False
    client = await build_client(factory, _live())
    request = AsyncMock()
    monkeypatch.setattr(client, "_request", request)
    try:
        with pytest.raises(BudgetExceededError):
            await assess("case", _PROJECTION, client)
    finally:
        await client.aclose()
    request.assert_not_awaited()
    assert session.add.call_args.args[0].status == "budget_store_unavailable"


@pytest.mark.asyncio
async def test_paid_client_respects_manual_budget_and_audit_failure(monkeypatch):
    _, session, factory = _services(monkeypatch)
    cfg = _live().model_copy(update={"manual_review_reserve_tokens": 100_000})
    client = await build_client(factory, cfg)
    result = ProviderResponse(
        content=json.dumps(_REPORT),
        model_name="site-model",
        prompt_tokens=210,
        completion_tokens=66,
    )
    request = AsyncMock(return_value=result)
    monkeypatch.setattr(client, "_request", request)
    try:
        assert not (await assess("case", _PROJECTION, client))["simulated"]
        request.assert_awaited_once()
        session.commit.side_effect = RuntimeError("audit unavailable")
        with pytest.raises(LLMAuditError):
            await assess("another-case", _PROJECTION, client)
        assert request.await_count == 2
    finally:
        await client.aclose()
