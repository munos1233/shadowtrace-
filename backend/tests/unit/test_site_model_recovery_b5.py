"""受控回环 HTTP 站点模型故障恢复、短时限生效与用量核算回归。"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from app.core.config import Settings
from app.core.llm.base import InMemoryLLMCallAuditRecorder, LLMProviderError, LLMTimeoutError
from app.core.llm.factory import get_llm_client
from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient
from app.services import probe_review
from app.services.budget_service import BudgetService

pytestmark = pytest.mark.asyncio


class _MemoryRedis:
    def __init__(self) -> None:
        self._store: dict[str, int] = {}

    async def ping(self) -> bool:
        return True

    async def get(self, key: str):
        val = self._store.get(key)
        return str(val) if val is not None else None

    async def incrby(self, key: str, amount: int) -> int:
        val = self._store.get(key, 0) + amount
        self._store[key] = val
        return val

    async def expire(self, key: str, seconds: int) -> bool:
        return True

    async def eval(self, script: str, numkeys: int, *keys_and_args):
        if "incrby" in script.lower() and numkeys >= 1:
            key = keys_and_args[0]
            delta = int(keys_and_args[numkeys])
            val = self._store.get(key, 0) + delta
            self._store[key] = val
            return val
        return 0


@pytest.fixture
def site(monkeypatch):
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
                # 站点超时设为 1 秒，若误用固定 55 秒则会接受迟到回复。
                ctx.release.wait(timeout=3)
            answer = {
                "conclusion": "suspicious",
                "explanation": "进程执行后存在关联证据",
                "alternative": "可能是正常运维行为",
                "next_check": "核查父子进程与签名来源",
                "references": [2, 3] if mode == "wrong_reference" else [1, 2],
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


def _snapshot() -> dict:
    return {
        "facts": [
            {
                "id": "obs-1",
                "time": "2026-12-20T00:00:00+00:00",
                "name": "PROC_EXEC",
                "category": "process",
                "relation": "anchor",
                "dimensions": ["process"],
                "observations": ["kernel_event"],
            },
            {
                "id": "obs-2",
                "time": "2026-12-20T00:00:02+00:00",
                "name": "FILE_MODIFY",
                "category": "file",
                "relation": "same_execution",
                "dimensions": ["process", "file"],
                "observations": ["kernel_event"],
            },
        ],
        "collections": [],
        "gaps": [],
    }


def _client(url: str, *, require_usage: bool, timeout_seconds: int, budget=None):
    settings = Settings(
        _env_file=None,
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL=url,
        LLM_PRIMARY_MODEL="site-model",
        LLM_FALLBACK_MODELS="",
        LLM_API_KEY="local-fixture",
        LLM_TIMEOUT_SECONDS=timeout_seconds,
    )
    options = {"require_usage": True} if require_usage else {}
    return get_llm_client(
        settings=settings,
        audit_recorder=InMemoryLLMCallAuditRecorder(),
        budget_service=budget,
        **options,
    ), settings


@pytest.mark.parametrize(
    ("strict", "mode", "tokens"),
    [(False, "missing_usage", 0), (True, "no_total", 275)],
)
async def test_factory_preserves_probe_and_partial_usage_compatibility(site, strict, mode, tokens):
    site.mode = mode
    client, _ = _client(site.url, require_usage=strict, timeout_seconds=30)
    try:
        assert isinstance(client, OpenAICompatibleLLMClient)
        assert (await client.probe_chat()).total_tokens == tokens
    finally:
        await client.aclose()
    assert len(site.submitted) == 1


@pytest.mark.parametrize(
    ("fault", "exc_type", "error_code", "billed"),
    [
        ("unavailable", LLMProviderError, "llm_provider_error", False),
        ("timeout", LLMTimeoutError, "llm_timeout", False),
        ("missing_usage", LLMProviderError, "llm_usage_unconfirmed", False),
        ("invalid_usage", LLMProviderError, "llm_usage_unconfirmed", False),
        ("wrong_reference", ValueError, None, True),
        ("ok", None, None, True),
    ],
)
async def test_probe_review_fault_recovery_timeout_and_usage_billing(
    site, fault, exc_type, error_code, billed
):
    site.mode = fault
    recorder = InMemoryLLMCallAuditRecorder()
    settings = Settings(
        _env_file=None,
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL=site.url,
        LLM_PRIMARY_MODEL="site-model",
        LLM_FALLBACK_MODELS="",
        LLM_API_KEY="local-fixture",
        LLM_TIMEOUT_SECONDS=1 if fault == "timeout" else 30,
    )
    budget = BudgetService(redis=_MemoryRedis(), settings=settings)
    client = get_llm_client(
        settings=settings,
        require_usage=True,
        audit_recorder=recorder,
        budget_service=budget,
    )
    try:
        if exc_type is not None:
            with pytest.raises(exc_type) as exc_info:
                await probe_review.assess("evt-b5", _snapshot(), None, client)
            site.release.set()
            if error_code is not None:
                assert getattr(exc_info.value, "error_code", None) == error_code
        else:
            result = await probe_review.assess("evt-b5", _snapshot(), None, client)
            assert result["references"] == [1, 2]
            assert result["model"] == "site-2026"
    finally:
        await client.aclose()

    expected_tokens = 275 if billed else 0
    assert (await budget.get_usage("evt-b5")).event_tokens == expected_tokens
    assert len(recorder.entries) == 1
    if error_code is not None:
        assert recorder.entries[0].status == error_code
    elif fault == "ok":
        assert recorder.entries[0].total_tokens == 275
