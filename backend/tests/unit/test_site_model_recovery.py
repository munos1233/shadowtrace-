"""签名审计到人工复核。仅在独立库与本机临时 HTTP 站点运行。"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.core.config import Settings, SiteModelPrice
from app.core.llm.base import InMemoryLLMCallAuditRecorder
from app.core.llm.factory import get_llm_client
from app.db import models as m
from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient
from app.services.budget_service import BudgetService
from tests.unit import test_incident_review as incident

desk = incident.desk


@pytest.fixture
def site(monkeypatch):
    # 临时端点不经过站点代理。只接收本用例构造的封闭投影。
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    ctx = SimpleNamespace(mode="ok", submitted=[], release=threading.Event())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            packet = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            ctx.submitted.append((self.path, packet))
            mode = ctx.mode
            if mode == "timeout":
                # 站点上限为 1 秒。若客户端错用固定的 55 秒，就会接受迟到的答复。
                ctx.release.wait(timeout=3)
            answer = {
                "conclusion": "suspicious",
                "explanation": "access_transfer",
                "alternative": "authorized_activity",
                "next_check": "trace_content",
                "references": [1, 3] if mode == "wrong_reference" else [2, 3],
            }
            response = {
                "choices": [{"message": {"content": json.dumps(answer)}, "finish_reason": "stop"}],
                "model": "site-2026",
                "usage": {"prompt_tokens": 210, "completion_tokens": 65, "total_tokens": 275},
            }
            if mode == "unavailable":
                self.send_error(503, "fixture-internal-message")
                return
            if mode == "missing_usage":
                del response["usage"]
            if mode == "invalid_usage":
                response["usage"]["total_tokens"] = 1
            if mode == "no_total":
                del response["usage"]["total_tokens"]
            payload = json.dumps(response).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                # 超时已经关闭连接。
                pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        ctx.url = f"http://127.0.0.1:{server.server_port}/v1"
        runner = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        runner.start()
        try:
            yield ctx
        finally:
            ctx.release.set()
            server.shutdown()
            runner.join()


@pytest.mark.parametrize(
    ("strict", "mode", "tokens"),
    [(False, "missing_usage", 0), (True, "no_total", 275)],
)
async def test_factory_preserves_probe_and_partial_usage_compatibility(site, strict, mode, tokens):
    # 无计量探活仍可调用。开启付费核算时，输入与输出均完整就能补算合计。
    settings = Settings(
        _env_file=None,
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL=site.url,
        LLM_PRIMARY_MODEL="site-model",
        LLM_API_KEY="local-fixture",
    )
    site.mode = mode
    options = {"require_usage": True} if strict else {}
    client = get_llm_client(
        settings=settings, audit_recorder=InMemoryLLMCallAuditRecorder(), **options
    )
    try:
        assert isinstance(client, OpenAICompatibleLLMClient)
        assert (await client.probe_chat()).total_tokens == tokens
    finally:
        await client.aclose()
    assert len(site.submitted) == 1


@pytest.mark.parametrize(
    ("fault", "status", "billed"),
    [
        ("unavailable", "llm_provider_error", False),
        ("timeout", "llm_timeout", False),
        ("missing_usage", "llm_usage_unconfirmed", False),
        ("invalid_usage", "llm_usage_unconfirmed", False),
        # 成功返回且引用不匹配仍应计费，但不能成为有效研判。
        ("wrong_reference", "success", True),
    ],
)
async def test_site_model_fault_recovery_and_exactly_once_billing(
    desk, site, fault, status, billed
):
    await desk.high()
    config = desk.settings
    config.llm_mode = "openai_compatible"
    config.simulation_enabled = False
    config.llm_api_key = "local-fixture"
    config.llm_primary_model = "site-model"
    config.llm_fallback_models = ""
    config.llm_api_base_url = site.url
    config.llm_timeout_seconds = 1 if fault == "timeout" else 30
    price = SiteModelPrice(prompt_per_1k=0.1, completion_per_1k=0.2, price_version="lab-v1")
    config.llm_model_prices = {"site-model": price}
    budget = BudgetService(redis=desk.redis, settings=config)
    before = await desk.preview()
    assert before["eligible"] and before["can_confirm"] and not before["simulated"]
    body = incident.confirm(before)
    assert (await desk.http.post(desk.path, json=body | {"confirm": False})).status_code == 422
    assert not site.submitted

    site.mode = fault
    failed = await desk.http.post(desk.path, json=body)
    site.release.set()
    assert failed.status_code == 502, failed.text
    assert "fixture-internal-message" not in failed.text
    retry = await desk.preview()
    assert not retry["review"] and not retry["in_progress"] and retry["can_confirm"]
    assert len(site.submitted) == 1
    first = await budget.get_usage(desk.case_id)
    assert first.event_tokens == (275 if billed else 0)
    assert first.event_cost_usd == pytest.approx(0.034 if billed else 0)
    async with desk.db() as db:
        record = (await db.scalars(select(m.IncidentModelReview))).one()
        assert record.state == "failed" and record.result is None
        log = (await db.scalars(select(m.LLMCallLog))).one()
        assert log.status == status and log.event_id == desk.case_id
        assert "fixture-internal-message" not in (log.error_detail or "")

    # 重建数据库连接后由人重试。复用完成结果时，不允许再次调用或扣费。
    await desk.db.kw["bind"].dispose()
    site.mode = "ok"
    config.llm_timeout_seconds = 30
    payload = incident.confirm(await desk.preview())
    ok = await desk.http.post(desk.path, json=payload)
    assert ok.status_code == 200, ok.text
    result = ok.json()["review"]
    assert result["references"] == [2, 3] and not result["simulated"]
    assert result["evidence_fingerprint"] == before["fingerprint"]
    assert (await desk.http.post(desk.path, json=payload)).json()["reused"]
    assert len(site.submitted) == 2
    for path, packet in site.submitted:
        assert path == "/v1/chat/completions" and packet["model"] == "site-model"
        assert [part["role"] for part in packet["messages"]] == ["system", "user"]
        assert json.loads(packet["messages"][1]["content"]) == before["projection"]
        sent = json.dumps(packet, ensure_ascii=False)
        for private in (desk.case_id, "payroll", "backup-1", "reviewer", body["reason"]):
            assert private not in sent

    usage = await budget.get_usage(desk.case_id)
    assert usage.event_tokens == first.event_tokens + 275
    assert usage.event_cost_usd == pytest.approx(first.event_cost_usd + 0.034)
    async with desk.db() as db:
        logs = list(await db.scalars(select(m.LLMCallLog).order_by(m.LLMCallLog.id)))
        assert [log.status for log in logs] == [status, "success"]
        assert logs[-1].total_tokens == 275
        completed = await db.scalar(
            select(m.IncidentModelReview).where(m.IncidentModelReview.state == "completed")
        )
        assert len(completed.evidence["observation_ids"]) == 3
        assert completed.result["references"] == [2, 3]
        assert completed.evidence_fingerprint == payload["fingerprint"]
    print(
        f"SITE_MODEL fault={fault} audit={status} calls=2 reused=1 "
        f"tokens={usage.event_tokens} priced_usd={usage.event_cost_usd:.3f} references=2,3"
    )
