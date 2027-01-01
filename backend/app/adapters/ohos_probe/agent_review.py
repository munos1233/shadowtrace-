"""Bounded advisory review over an existing authenticated probe connection."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections import deque
from collections.abc import Callable
from time import monotonic
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.adapters.ohos_probe.translator import PROBE_CATEGORIES, TIMELINE_ONLY_CATEGORIES
from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)
_CATEGORIES = PROBE_CATEGORIES | TIMELINE_ONLY_CATEGORIES
_NON_LIVE_MODELS = {"", "mock", "mock-model", "fixture-model"}
_TIMEOUT = 12.0  # Probe abandons the request after 15 seconds.
_PROMPT = (
    "复核 OpenHarmony 安全探针的脱敏观测。severity 和 confidence 是端侧初判，"
    "signals 是位掩码。1 临时路径执行、2 同一执行代次有外联、4 可写文件关闭、"
    "8 内存异常、16 持久化、32 可信离线阻断哈希命中、64 采集器中高危、"
    "128 编码命令、256 进程身份冲突。相关性不能证明因果。缺失信号不代表安全。"
    "证据不足或身份冲突时选 uncertain。只返回 JSON 对象，字段仅有 verdict"
    "（suspicious、benign 或 uncertain）及 confidence（0 到 100 的整数）。"
)


def bounded_request(result: dict[str, Any]) -> str | None:
    """仅接收复核缺口枚举。设备、路径和参数均不取自模型输出。"""
    from app.adapters.ohos_probe.operation_catalog import READONLY, REVERSIBILITY

    op = {"processes": "COLLECT_EVIDENCE", "isolation": "GET_HOST_ISOLATION"}.get(
        result.get("request", "")
    )
    return op if op and REVERSIBILITY.get(op) == READONLY else None


class Summary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    category: str
    severity: Literal["MEDIUM", "HIGH", "CRITICAL"]
    confidence: int = Field(ge=0, le=100)
    signals: int = Field(ge=1, le=511)

    @field_validator("category")
    @classmethod
    def valid_category(cls, value: str) -> str:
        if value not in _CATEGORIES:
            raise ValueError("unknown probe category")
        return value


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    msgType: Literal["AGENT_REVIEW"]
    deviceId: str = Field(min_length=1, max_length=128)
    requestId: str = Field(pattern=r"^[a-f0-9]{32}$")
    summary: Summary
    mac: str
    deviceMac: str
    wireVersion: int | str = 1


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    verdict: Literal["suspicious", "benign", "uncertain"]
    confidence: int = Field(ge=0, le=100)


async def _analyse(settings: Settings, audit_id: str, summary: Summary) -> Verdict:
    # Keep optional LLM and API dependencies off the normal probe ingestion path.
    from app.api.v1.deps import _get_redis
    from app.core.llm.base import LLMMessage
    from app.core.llm.factory import get_llm_client
    from app.orchestration.convergence_guard import ConvergenceGuard
    from app.services.budget_service import BudgetService, LocalModelPrice, lookup_model_price

    model = settings.llm_primary_model
    price = None
    if not lookup_model_price(model)["known"]:
        price = LocalModelPrice.model_validate_json(settings.ohos_probe_agent_review_price)
        if price.model != model:
            raise ValueError("review price does not match the configured model")
    # No failover to a second model with a different price or disclosure boundary.
    client = get_llm_client(
        settings=settings.model_copy(update={"llm_fallback_models": ""}),
        require_usage=settings.llm_mode.strip().lower() != "mock",
        budget_service=BudgetService(
            redis=_get_redis(), settings=settings, local_price=price,
            event_ttl_seconds=86400, require_redis_reservation=True,
        ),
        convergence_guard=ConvergenceGuard(),
    )
    try:
        response = await client.chat(
            [
                LLMMessage(role="system", content=_PROMPT),
                LLMMessage(role="user", content=summary.model_dump_json()),
            ],
            event_id=f"probe-review-{audit_id}",
            agent_name="probe_agent_review",
            prompt_key="probe_agent_review_v1",
            temperature=0.0,
            max_tokens=128,
            response_model=Verdict,
            timeout=min(9, settings.llm_timeout_seconds),
        )
        return Verdict.model_validate(response.parsed)
    finally:
        await client.aclose()


class AgentReviews:
    """Event-loop confined. No review queue, spool, ACK or command processing."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._starts: deque[tuple[float, str]] = deque()
        self._seen: deque[tuple[str, str]] = deque(maxlen=1024)

    def submit(
        self, msg: dict[str, Any], conn: str, writer: asyncio.StreamWriter,
        current: Callable[[], bool],
    ) -> dict[str, str]:
        try:
            request = ReviewRequest.model_validate(msg)
        except ValidationError:
            return {"status": "rejected", "reason": "invalid_review"}
        device, rid = request.deviceId, request.requestId
        key = (device, rid)
        if key in self._seen:
            return {"status": "ignored", "reason": "duplicate_review"}

        def reply(status: str, result: Verdict | None = None) -> None:
            # A late response never crosses a connection epoch. Shed optional responses
            # on backpressure instead of queueing tasks or delaying durable ACKs.
            if not current() or writer.transport.get_write_buffer_size() > 65536:
                return
            frame: dict[str, str | int] = {
                "msgType": "AGENT_REVIEW_RESULT", "deviceId": device,
                "requestId": rid, "status": status,
            }
            if result is not None:
                frame.update(verdict=result.verdict, confidence=result.confidence)
            try:
                writer.write((json.dumps(frame, separators=(",", ":")) + "\n").encode())
            except (OSError, RuntimeError):
                logger.debug("Probe review connection closed")

        settings = get_settings()
        if (
            not settings.ohos_probe_agent_review_enabled
            or not settings.budget_enabled
            or settings.llm_mode.strip().lower() != "openai_compatible"
            or not settings.llm_api_base_url.strip()
            or settings.llm_primary_model.strip().lower() in _NON_LIVE_MODELS
        ):
            reply("unavailable")
            return {"status": "unavailable"}
        now = monotonic()
        while self._starts and now - self._starts[0][0] >= 60:
            self._starts.popleft()
        if (
            len(self._tasks) >= 4 or conn in self._tasks or len(self._starts) >= 30
            or any(did == device and now - start < 55 for start, did in self._starts)
        ):
            reply("busy")
            return {"status": "busy"}
        self._starts.append((now, device))
        self._seen.append(key)
        summary = request.summary
        # Match the per-device replay key without putting device names in model audits.
        audit_id = hashlib.sha256(f"{device}\0{rid}".encode()).hexdigest()

        async def run() -> None:
            if not current():
                return
            try:
                async with asyncio.timeout(_TIMEOUT):
                    result = await _analyse(settings, audit_id, summary)
            except Exception as exc:
                # CancelledError propagates. No model content or credentials in logs.
                logger.warning("Probe agent review unavailable (%s)", type(exc).__name__)
                reply("unavailable")
                return
            reply("ok", result)

        def finished(done: asyncio.Future[None]) -> None:
            if self._tasks.get(conn) is done:
                self._tasks.pop(conn)

        task = asyncio.create_task(run())
        self._tasks[conn] = task
        task.add_done_callback(finished)
        return {"status": "accepted"}

    async def disconnect(self, conn: str) -> None:
        if task := self._tasks.get(conn):
            task.cancel()
            # Cancellation can trigger a final provider audit. A slow audit store must
            # not hold the socket open. Keep the slot occupied until cleanup finishes.
            _, pending = await asyncio.wait({task}, timeout=1)
            if pending:
                task.cancel()

    def reset(self) -> None:
        for task in self._tasks.values():
            task.cancel()
        self._tasks.clear()
        self._seen.clear()
        self._starts.clear()
