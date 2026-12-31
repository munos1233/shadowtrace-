"""仅在独立库回放。真实签发、入库、关联、API、Redis 锁、模拟模型及持久审计。"""

import asyncio
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import func, select

from app.api.v1 import deps, incident_reviews
from app.audit_export.producer import AuditExporter, ExportConfig, parse_event
from app.core.auth import Principal, get_principal
from app.core.config import Settings, get_settings
from app.core.redis_client import RedisClient
from app.db import models as m
from app.main import app
from app.services import incident_assessment as assessment
from app.services import incident_model_review as reviews
from app.services.correlation_worker import drain_once
from tests.unit.test_core_release import events


@pytest_asyncio.fixture
async def desk(audit_db, monkeypatch, tmp_path):
    cfg = dict(
        key_hex=secrets.token_hex(32),
        tenant_id="lab",
        devices=["station"],
        products=["account_audit", "business_audit", "upload_audit"],
    )
    path = tmp_path / "issuers.json"
    path.write_text(json.dumps({"suite": cfg}))
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(path))
    settings = Settings(
        _env_file=None,
        SOURCE_MODE="trusted_audit",
        DISPOSITION_MODE="disabled",
        DISPOSITION_ADAPTER_KIND="disabled",
        SIMULATION_ENABLED=True,
        LLM_MODE="mock",
        TOOL_MODE="live",
    )
    actor = Principal(subject="reviewer", tenant_id="lab", roles=["analyst"])
    redis = RedisClient(url=os.environ["REDIS_URL"])
    monkeypatch.setattr(deps, "_get_redis", lambda: redis)
    monkeypatch.setattr(incident_reviews, "_get_redis", lambda: redis)
    for dependency, provider in (
        (get_principal, lambda: actor),
        (get_settings, lambda: settings),
        (deps._get_session_factory, lambda: audit_db),
    ):
        monkeypatch.setitem(app.dependency_overrides, dependency, provider)
    login, read, upload = events("case-" + secrets.token_hex(6))
    withdrawal = dict(
        session=upload["session"],
        kind="withdraw",
        event_id=upload["event_id"],
        completed_at=upload["completed_at"],
        previous_action="egress",
        revision=2,
    )
    ctx = SimpleNamespace(
        actor=actor,
        login=login,
        read=read,
        upload=upload,
        withdrawal=withdrawal,
        settings=settings,
        redis=redis,
        db=audit_db,
    )

    async def checkpoint(score):
        for _ in range(10):
            if not await drain_once(audit_db):
                break
        async with audit_db() as db:
            row = (await db.scalars(select(m.CrossDomainIncident))).one()
            assert row.risk_score == score
            ctx.case_id = row.incident_id
            ctx.version = row.publication_version
            ctx.path = f"/api/v1/incidents/{row.incident_id}/model-review"

    try:
        async with AuditExporter(
            ExportConfig(**cfg, issuer="suite", origin="https://local.test")
        ) as exporter:
            await exporter._client.aclose()
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://local.test"
            ) as local:
                exporter._client = local

                async def send(*items):
                    for item in items:
                        await exporter.send(parse_event(json.dumps(item).encode()))

                async def high():
                    read.update(returned_rows=2000, classification="restricted", task_id="backup-1")
                    upload.update(task_id="backup-1")
                    await send(login, read, upload)
                    await checkpoint(92)

                async def preview():
                    response = await local.get(ctx.path)
                    assert response.status_code == 200, response.text
                    assert "no-store" in response.headers["cache-control"]
                    return response.json()

                ctx.high = high
                ctx.preview = preview
                ctx.send = send
                ctx.checkpoint = checkpoint
                ctx.http = local
                yield ctx
    finally:
        await redis.aclose()
    async with audit_db() as db:
        for table in (m.Action, m.InvestigationIntent, m.SecurityEvent, m.DispositionOutbox):
            assert not await db.scalar(select(table))


def confirm(preview):
    return dict(
        confirm=True,
        reason="核对签发的会话证据",
        fingerprint=preview["fingerprint"],
        case_version=preview["case_version"],
    )


@pytest.mark.asyncio
async def test_signed_release_sequence_version_replay_and_history(desk):
    ctx = desk
    await ctx.send(ctx.upload, ctx.login, ctx.upload)
    await ctx.checkpoint(69)
    assert not (await ctx.preview())["eligible"]
    await ctx.send(ctx.read)
    await ctx.checkpoint(77)
    initial = await ctx.preview()
    assert initial["eligible"] and initial["can_confirm"] and not initial["called"], initial
    assert initial["case_version"] == "2" and not initial["review"]
    assert "content_link_unconfirmed" in initial["projection"]["gaps"]
    async with ctx.db() as db:
        assert not await db.scalar(select(m.LLMCallLog))
    data = confirm(initial)
    response = await ctx.http.post(ctx.path, json=data)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["called"] and not result["reused"]
    assert result["review"]["references"] == [1] and result["review"]["simulated"]
    assert result["review"]["reason"] == data["reason"]
    assert (await ctx.preview())["review"] == result["review"]
    again = await ctx.http.post(ctx.path, json=data)
    assert again.json()["reused"] and not again.json()["called"]
    async with ctx.db() as db:
        log = (await db.scalars(select(m.LLMCallLog))).one()
        assert log.agent_name == "incident_model_review" and log.event_id == ctx.case_id
        record = (await db.scalars(select(m.IncidentModelReview))).one()
        assert record.state == "completed" and record.actor == "reviewer"
        assert len(record.evidence["observation_ids"]) == 3
        assert record.evidence_fingerprint == data["fingerprint"]
        assert not await db.scalar(select(m.IncidentWorkLog))
    await ctx.send(ctx.withdrawal)
    assert not (await ctx.preview())["review"]
    assert (await ctx.http.post(ctx.path, json=data)).status_code == 409
    await ctx.checkpoint(44)
    after = await ctx.preview()
    assert after["publication_version"] == 3 and not after["eligible"] and not after["review"]
    history = await ctx.http.get(f"/api/v1/incidents/{ctx.case_id}/revisions")
    assert history.status_code == 200, history.text
    rows = history.json()["history"]
    assert [row["review_conclusion"] for row in rows] == ["insufficient", None]
    assert rows[0]["review_simulated"] and "fingerprint" not in history.text


@pytest.mark.asyncio
async def test_92_authorization_fresh_preview_and_pending(desk):
    ctx = desk
    await ctx.high()
    preview = await ctx.preview()
    assert preview["eligible"] and preview["can_confirm"], preview
    assert [step["seconds"] for step in preview["projection"]["steps"]] == [0, 20, 40]
    body = confirm(preview)
    for patch, status in (
        ({"reason": "  "}, 422),
        ({"reason": "token=abc123456"}, 422),
        ({"confirm": 1}, 422),
        ({"confirm": False}, 422),
        ({"case_version": "2"}, 409),
        ({"fingerprint": "0" * 64}, 409),
        ({"action": "close"}, 422),
    ):
        reply = await ctx.http.post(ctx.path, json=body | patch)
        assert reply.status_code == status, reply.text
    ctx.actor.roles = ["approver"]
    assert not (await ctx.preview())["can_confirm"]
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 403
    ctx.actor.roles = ["analyst"]
    ctx.actor.tenant_id = "another"
    assert (await ctx.http.get(ctx.path)).status_code == 404
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 404
    ctx.actor.tenant_id = "lab"
    ctx.settings.llm_primary_model = "changed"
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 409
    ctx.settings.llm_primary_model = "mock-model"
    await ctx.send(ctx.read | {"event_id": "another-read", "returned_rows": 1234})
    blocked = await ctx.preview()
    assert blocked["reason"] == "pending_correlation" and not blocked["eligible"], blocked
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 409
    async with ctx.db() as db:
        assert not await db.scalar(select(m.LLMCallLog))
        assert not await db.scalar(select(m.IncidentModelReview))


@pytest.mark.asyncio
async def test_92_double_confirmation_and_correction_during_model(desk, monkeypatch):
    ctx = desk
    await ctx.high()
    body = confirm(await ctx.preview())
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []
    original = assessment.assess

    async def slow(incident_id, projection, client):
        calls.append(projection)
        entered.set()
        await release.wait()
        return await original(incident_id, projection, client)

    monkeypatch.setattr(assessment, "assess", slow)
    first = asyncio.create_task(ctx.http.post(ctx.path, json=body))
    try:
        await asyncio.wait_for(entered.wait(), 10)
        assert (await ctx.preview())["in_progress"]
        assert (await ctx.http.post(ctx.path, json=body)).status_code == 409
        # 丢失 Redis 占位或换进程后，数据库仍阻止第二次委托。
        with pytest.raises(reviews.IncidentReviewConflict, match="running"):
            await reviews.review_incident(
                ctx.db,
                ctx.case_id,
                ctx.actor,
                ctx.settings,
                expected_version=body["case_version"],
                fingerprint=body["fingerprint"],
                reason=body["reason"],
            )
        await ctx.send(ctx.withdrawal)
    finally:
        release.set()
        result = await first
    assert result.status_code == 409, result.text
    assert len(calls) == 1
    for secret in (
        "account1",
        "station",
        "payroll",
        "offsite",
        "backup-1",
        "reviewer",
        body["reason"],
    ):
        assert secret not in json.dumps(calls, ensure_ascii=False)
    async with ctx.db() as db:
        attempt = (await db.scalars(select(m.IncidentModelReview))).one()
        assert (
            attempt.state == "failed"
            and attempt.result is None
            and attempt.error_code == "evidence_changed"
        )


@pytest.mark.asyncio
async def test_92_lease_recovery_after_failure(desk, monkeypatch):
    ctx = desk
    await ctx.high()
    body = confirm(await ctx.preview())
    with monkeypatch.context() as patch:
        patch.setattr(
            assessment, "assess", AsyncMock(side_effect=TimeoutError("sensitive raw error"))
        )
        failed = await ctx.http.post(ctx.path, json=body)
        assert failed.status_code == 502 and "sensitive" not in failed.text
    async with ctx.db() as db, db.begin():
        row = (await db.scalars(select(m.IncidentModelReview))).one()
        assert row.state == "failed" and row.error_code == "model_failed"
        row.state = "running"
        row.error_code = None
        row.finished_at = None
        row.lease_until = datetime.now(UTC) - timedelta(seconds=1)
    response = await ctx.http.post(ctx.path, json=body)
    assert response.status_code == 200 and response.json()["called"], response.text
    async with ctx.db() as db:
        records = (
            await db.scalars(
                select(m.IncidentModelReview).order_by(m.IncidentModelReview.created_at)
            )
        ).all()
        assert len(records) == 2 and records[0].error_code == "lease_expired"
        assert records[0].dedupe_key == records[1].dedupe_key
        assert records[1].state == "completed"
        assert await db.scalar(select(func.count()).select_from(m.LLMCallLog)) == 1


@pytest.mark.asyncio
async def test_registered_price_real_client_reuse_and_changed_assignment(desk, monkeypatch):
    from app.core.config import SiteModelPrice
    from app.core.llm.base import ProviderResponse
    from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient
    from app.services import incident_work
    from app.services.budget_service import BudgetService

    ctx = desk
    await ctx.high()
    cfg = ctx.settings
    cfg.llm_mode = "openai_compatible"
    cfg.simulation_enabled = False
    cfg.llm_primary_model = "site-model"
    cfg.llm_api_key = "fixture"
    cfg.llm_api_base_url = "https://model.invalid/v1"
    assert (await ctx.preview())["reason"] == "model_unavailable"
    price = SiteModelPrice(prompt_per_1k=0.1, completion_per_1k=0.2, price_version="lab-v1")
    cfg.llm_model_prices = {"site-model": price}
    cfg.llm_fallback_models = "unpriced"
    assert not (await ctx.preview())["can_confirm"]
    cfg.llm_fallback_models = ""
    body = confirm(await ctx.preview())
    submitted = []

    async def reply(_self, messages, **kwargs):
        assert kwargs["model_name"] == "site-model"
        submitted.append(json.loads(messages[1].content))
        return ProviderResponse(
            content=json.dumps(
                dict(
                    conclusion="suspicious",
                    explanation="access_transfer",
                    alternative="authorized_activity",
                    next_check="trace_content",
                    references=[2, 3],
                )
            ),
            model_name="site-model-2026",
            prompt_tokens=210,
            completion_tokens=65,
        )

    monkeypatch.setattr(OpenAICompatibleLLMClient, "_request", reply)
    response = await ctx.http.post(ctx.path, json=body)
    assert response.status_code == 200, response.text
    report = response.json()["review"]
    assert not report["simulated"] and report["conclusion"] == "suspicious"
    assert report["references"] == [2, 3]
    assert (await ctx.http.post(ctx.path, json=body)).json()["reused"]
    assert submitted == [(await ctx.preview())["projection"]]
    usage = await BudgetService(redis=ctx.redis, settings=cfg).get_usage(ctx.case_id)
    assert usage.event_cost_usd == pytest.approx(0.034)
    # 站点切换部署后，旧预览必须重取。处理中被他人领取时也不能落为当前建议。
    cfg.llm_api_base_url = "https://new.invalid/v1"
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 409
    new_body = confirm(await ctx.preview())

    async def concurrent_claim(self, messages, **kwargs):
        async with ctx.db() as db, db.begin():
            await incident_work.transition(
                db,
                Principal(subject="other", tenant_id="lab", roles=["analyst"]),
                ctx.case_id,
                incident_work.Decision(
                    publication_version=ctx.version, revision=0, operation="claim"
                ),
            )
        return await reply(self, messages, **kwargs)

    monkeypatch.setattr(OpenAICompatibleLLMClient, "_request", concurrent_claim)
    assert (await ctx.http.post(ctx.path, json=new_body)).status_code == 409
    blocked = await ctx.preview()
    assert blocked["reason"] == "assigned_elsewhere" and not blocked["review"]
    async with ctx.db() as db:
        failed = (
            await db.scalars(
                select(m.IncidentModelReview).where(m.IncidentModelReview.state == "failed")
            )
        ).one()
        assert failed.error_code == "evidence_changed" and failed.result is None
