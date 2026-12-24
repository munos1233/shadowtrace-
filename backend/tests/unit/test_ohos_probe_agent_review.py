"""Advisory review contract. No socket, credentials, external model or database required."""

import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from app.adapters.ohos_probe import agent_review as review
from app.adapters.ohos_probe.command import device_mac, message_mac
from app.adapters.ohos_probe.protocol import parse_ndjson_line
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.core.config import Settings
from app.core.errors import BudgetExceededError
from app.services.budget_service import BudgetService, LocalModelPrice, lookup_model_price

SUMMARY = {"category": "A1_PROCESS", "severity": "HIGH", "confidence": 85, "signals": 3}
RID = "a" * 32
PRICE = {"model": "unit-probe", "prompt_per_1k": 0.005, "completion_per_1k": 0.01}


def signed(kind="AGENT_REVIEW", device="board", **fields):
    msg = {"msgType": kind, "deviceId": device}
    if kind == "AGENT_REVIEW":
        msg.update(requestId=RID, summary=SUMMARY)
    msg.update(fields)
    msg["deviceMac"] = device_mac("unit-device", msg)
    msg["mac"] = message_mac("unit-token", msg)
    return msg


class Writer:
    def __init__(self):
        self.transport = SimpleNamespace(get_write_buffer_size=lambda: 0)
        self.frames = []
        self.raw = []
        self.tls = object()
        self.closed = False

    def get_extra_info(self, key):
        return self.tls if key == "ssl_object" else None

    def is_closing(self):
        return self.closed

    def write(self, frame):
        self.raw.append(frame)
        self.frames.append(json.loads(frame))


@pytest.fixture
def gateway(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    monkeypatch.setenv("OHOS_PROBE_TOKEN", "unit-token")
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"board": "unit-device"}))
    settings = Settings(
        _env_file=None,
        ohos_probe_agent_review_enabled=True,
        ohos_probe_agent_review_price=json.dumps(PRICE),
        llm_mode="openai_compatible",
        llm_api_base_url="https://unit.invalid",
        llm_primary_model=PRICE["model"],
        budget_enabled=True,
    )
    monkeypatch.setattr(review, "get_settings", lambda: settings)
    return OhosProbeSessionManager(state_path=""), Writer(), settings


async def test_auth_heartbeat_and_exact_shape(gateway, monkeypatch):
    manager, writer, _ = gateway
    analyse = AsyncMock()
    monkeypatch.setattr(review, "_analyse", analyse)
    assert parse_ndjson_line(json.dumps(signed())) == signed()
    assert (await manager.handle_message(signed(), writer=writer))["status"] == "rejected"
    await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    for msg in [
        signed(requestId=RID.upper()), signed(requestId="abc"), signed(deliveryId="1" * 64),
        signed(prompt="forbidden"), {**signed(), "mac": "invalid"},
        signed(summary={**SUMMARY, "category": "arbitrary"}),
        signed(summary={**SUMMARY, "severity": "LOW"}),
        signed(summary={**SUMMARY, "command": "forbidden"}),
        signed(summary={**SUMMARY, "confidence": True}),
        signed(summary={**SUMMARY, "confidence": -1}),
        signed(summary={**SUMMARY, "confidence": 101}),
        signed(summary={**SUMMARY, "signals": True}),
        signed(summary={**SUMMARY, "signals": 512}),
        signed(summary={**SUMMARY, "signals": 0}),
    ]:
        assert (await manager.handle_message(msg, writer=writer))["status"] == "rejected"
    for kwargs in ({"conn_token": "wrong"}, {"replay_envelope": True}):
        result = await manager.handle_message(signed(), writer=writer, **kwargs)
        assert result["status"] == "rejected"
    writer.tls = None
    assert (await manager.handle_message(signed(), writer=writer))["status"] == "rejected"
    writer.tls = object()
    manager.get_session("board").heartbeat_received_at -= timedelta(seconds=100)
    assert (await manager.handle_message(signed(), writer=writer))["status"] == "rejected"
    analyse.assert_not_called()
    assert not writer.frames and not manager._agent_reviews._tasks


@pytest.mark.parametrize("confidence,signals", [(0, 1), (100, 511)])
async def test_device_and_result_boundaries(gateway, monkeypatch, confidence, signals):
    manager, writer, _ = gateway
    device = "\U0001f680" * 128  # 512 UTF-8 bytes, 1536 bytes after JSON ASCII escaping.
    too_long = "x" * 128 + "\U0001f680"  # 129 code points, still far below 512 bytes.
    devices = {name: "unit-device" for name in (device, too_long, "board")}
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps(devices))
    client = AsyncMock()
    client.chat.return_value = SimpleNamespace(
        parsed={"verdict": "suspicious", "confidence": confidence}
    )
    monkeypatch.setattr("app.api.v1.deps._get_redis", lambda: None)
    monkeypatch.setattr("app.core.llm.factory.get_llm_client", lambda **kw: client)
    summary = {**SUMMARY, "confidence": confidence, "signals": signals}

    async def submit(name, conn, peer):
        await manager.handle_message(signed("HEARTBEAT", name), writer=peer, conn_token=conn)
        return await manager.handle_message(
            signed(device=name, summary=summary), writer=peer, conn_token=conn,
        )

    assert (await submit(too_long, "invalid", writer))["reason"] == "invalid_review"
    assert not writer.frames and not manager._agent_reviews._tasks
    for name, conn in [(device, "long"), ("board", "short")]:
        peer = Writer()
        assert (await submit(name, conn, peer))["status"] == "accepted"
        await manager._agent_reviews._tasks[conn]
        assert peer.frames == [{
            "msgType": "AGENT_REVIEW_RESULT", "deviceId": name, "requestId": RID,
            "status": "ok", "verdict": "suspicious", "confidence": confidence,
        }]
        assert peer.raw[0].endswith(b"\n") and len(peer.raw[0]) <= 2048
        if name == device:
            assert len(peer.raw[0]) > 512
        assert json.loads(client.chat.call_args.args[0][-1].content) == summary
        assert name not in client.chat.call_args.kwargs["event_id"]
    # The wire request ID is the same on both devices. Audit and budget keys are distinct.
    assert len({call.kwargs["event_id"] for call in client.chat.await_args_list}) == 2


@pytest.mark.parametrize("invalid", [-1, 101, True, 0.5])
def test_reject_invalid_verdict_confidence(invalid):
    with pytest.raises(ValidationError):
        review.Verdict(verdict="benign", confidence=invalid)


@pytest.mark.parametrize("field,value", [
    ("ohos_probe_agent_review_enabled", False), ("llm_mode", "mock"),
    ("llm_primary_model", "fixture-model"), ("budget_enabled", False),
])
async def test_disabled_is_explicitly_unavailable(gateway, monkeypatch, field, value):
    manager, writer, settings = gateway
    setattr(settings, field, value)
    analyse = AsyncMock()
    monkeypatch.setattr(review, "_analyse", analyse)
    await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    await manager.handle_message(signed(), writer=writer)
    analyse.assert_not_called()
    assert writer.frames == [{
        "msgType": "AGENT_REVIEW_RESULT", "deviceId": "board",
        "requestId": RID, "status": "unavailable",
    }]


async def test_async_bounded_review_and_replay(gateway, monkeypatch):
    manager, writer, _ = gateway
    ready = asyncio.Event()

    async def wait_for_model(settings, audit_id, summary):
        assert audit_id != RID and summary.model_dump() == SUMMARY
        await ready.wait()
        return review.Verdict(verdict="suspicious", confidence=90)

    monkeypatch.setattr(review, "_analyse", wait_for_model)
    await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    assert (await manager.handle_message(signed(), writer=writer))["status"] == "accepted"
    task = manager._agent_reviews._tasks["default"]
    assert (await manager.handle_message(signed(), writer=writer))["status"] == "ignored"
    hb = await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    assert hb["status"] == "ok" and not writer.frames
    ready.set()
    await task
    assert writer.frames == [{
        "msgType": "AGENT_REVIEW_RESULT", "deviceId": "board", "requestId": RID,
        "status": "ok", "verdict": "suspicious", "confidence": 90,
    }]
    await manager.release_connection("default")
    await manager.handle_message(signed("HEARTBEAT"), writer=writer, conn_token="new")
    await manager.handle_message(signed(requestId="b" * 32), writer=writer, conn_token="new")
    assert writer.frames[-1]["status"] == "busy"
    assert (await manager.handle_message(signed(), writer=writer, conn_token="new"))[
        "status"
    ] == "ignored"


@pytest.mark.parametrize("disconnect", [True, False])
async def test_disconnect_or_timeout(gateway, monkeypatch, disconnect):
    manager, writer, _ = gateway
    started = asyncio.Event()

    async def slow(*args):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(review, "_analyse", slow)
    if not disconnect:
        monkeypatch.setattr(review, "_TIMEOUT", 0.01)
    await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    await manager.handle_message(signed(), writer=writer)
    task = manager._agent_reviews._tasks["default"]
    await asyncio.wait_for(started.wait(), 1)
    if disconnect:
        await manager.release_connection("default")
        assert task.cancelled() and not writer.frames
    else:
        await asyncio.wait_for(task, 1)
        assert writer.frames[-1]["status"] == "unavailable"
    assert not manager._agent_reviews._tasks


async def test_concurrency_and_session_binding(gateway, monkeypatch):
    manager, _, _ = gateway
    pool = manager._agent_reviews
    ready = asyncio.Event()

    async def slow(*args):
        await ready.wait()
        return review.Verdict(verdict="uncertain", confidence=0)

    monkeypatch.setattr(review, "_analyse", slow)
    sockets = [Writer() for _ in range(5)]
    for index, writer in enumerate(sockets):
        device = f"board-{index}"
        pool.submit(signed(device=device), device, writer, lambda peer=writer: not peer.closed)
    assert len(pool._tasks) == 4
    assert sockets[-1].frames[-1]["status"] == "busy"
    sockets[0].closed = True
    ready.set()
    await asyncio.gather(*pool._tasks.values())
    assert not sockets[0].frames
    assert sockets[1].frames[0]["status"] == "ok"


async def test_model_projection_and_local_price(gateway, monkeypatch):
    _, _, settings = gateway
    client = AsyncMock()
    client.chat.return_value = SimpleNamespace(parsed={"verdict": "uncertain", "confidence": 25})
    monkeypatch.setattr("app.api.v1.deps._get_redis", lambda: None)
    monkeypatch.setattr("app.core.llm.factory.get_llm_client", lambda **kw: client)
    summary = review.Summary.model_validate(SUMMARY)
    result = await review._analyse(settings, RID, summary)
    assert result.verdict == "uncertain"
    assert json.loads(client.chat.call_args.args[0][-1].content) == SUMMARY
    client.aclose.assert_awaited_once()
    client.chat.return_value.parsed.update(command="forbidden")
    with pytest.raises(ValidationError):
        await review._analyse(settings, RID, summary)
    settings.ohos_probe_agent_review_price = json.dumps({**PRICE, "model": "different"})
    with pytest.raises(ValueError):
        await review._analyse(settings, RID, summary)
    assert client.chat.await_count == 2 and client.aclose.await_count == 2

    price = LocalModelPrice.model_validate(PRICE)
    meter = BudgetService(settings=settings, local_price=price)
    await meter.reserve_llm("review", "agent", price.model, 100, 50, "attempt")
    await meter.charge_llm("review", "agent", "provider-alias", 100, 50, "attempt")
    assert (await meter.get_usage("review")).event_cost_usd == pytest.approx(0.001)
    assert not lookup_model_price(price.model)["known"]
    settings.event_cost_budget_usd = 0.0001
    with pytest.raises(BudgetExceededError):
        await meter.reserve_llm("another", "agent", price.model, 100, 50, "over")


async def test_review_fails_closed_if_second_budget_read_fails(gateway, monkeypatch):
    manager, writer, settings = gateway
    storage = SimpleNamespace(
        hgetall=AsyncMock(side_effect=[{}, ConnectionError("second read failed")]),
        get=AsyncMock(return_value=None),
    )
    redis = SimpleNamespace(ping=AsyncMock(return_value=True), get_client=lambda: storage)
    monkeypatch.setattr("app.api.v1.deps._get_redis", lambda: redis)
    client = AsyncMock()
    provider = AsyncMock()
    errors = []

    def factory(*, budget_service, **kwargs):
        async def chat(messages, *, event_id, agent_name, max_tokens, **options):
            await budget_service.check(event_id, agent_name)
            try:
                await budget_service.reserve_llm(
                    event_id, agent_name, settings.llm_primary_model, 100, max_tokens, "attempt",
                )
            except BudgetExceededError as exc:
                errors.append(exc.error_code)
                raise
            return await provider(messages)

        client.chat.side_effect = chat
        return client

    monkeypatch.setattr("app.core.llm.factory.get_llm_client", factory)
    await manager.handle_message(signed("HEARTBEAT"), writer=writer)
    await manager.handle_message(signed(), writer=writer)
    await manager._agent_reviews._tasks["default"]
    assert storage.hgetall.await_count == 2
    assert errors == ["budget_store_unavailable"]
    provider.assert_not_called()
    client.aclose.assert_awaited_once()
    assert writer.frames[-1]["status"] == "unavailable"
