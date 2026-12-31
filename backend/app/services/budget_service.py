"""Global Token/Cost budget service (ISSUE-029 / intro §4.10)."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.core.errors import BudgetExceededError
from app.core.metrics import (
    record_budget_redis_fallback,
    record_budget_redis_recovery,
    set_budget_redis_degraded,
)
from app.core.redis_client import RedisClient
from app.models.budget import BudgetScope, BudgetSnapshot
from app.models.enums import Severity
from app.models.workflow import (
    EVENT_BUDGET_SEVERITY_MULTIPLIER,
    EVENT_COST_BUDGET_USD,
    EVENT_TOKEN_BUDGET,
    GLOBAL_TOKEN_BUDGET,
    MODEL_PRICE_CATALOG,
    PER_AGENT_TOKEN_CAP,
)

logger = logging.getLogger(__name__)

SYSTEM_BUDGET_KEY = "shadowtrace:budget:system"
EVENT_BUDGET_KEY_PREFIX = "shadowtrace:budget:event:"
BUDGET_RECOVERY_PROBE_KEY = "shadowtrace:budget:recovery_probe"
DEFAULT_BUDGET_REDIS_RECOVERY_INTERVAL_SECONDS = 5.0

_FIELD_TOKENS = "tokens"
_FIELD_COST_USD = "cost_usd"
_FIELD_TOOL_CALLS = "tool_calls"


class BudgetUsage(BaseModel):
    """Aggregated budget counters for one event plus the system total."""

    model_config = ConfigDict(extra="forbid")

    event_tokens: int = Field(default=0, ge=0)
    event_cost_usd: float = Field(default=0.0, ge=0.0)
    tool_calls: int = Field(default=0, ge=0)
    per_agent: dict[str, dict[str, int | float]] = Field(default_factory=dict)
    system_tokens: int = Field(default=0, ge=0)


class LocalModelPrice(BaseModel):
    """USD per 1,000 tokens, scoped to one budget meter and one model."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)
    model: str = Field(min_length=1, max_length=256)
    prompt_per_1k: float = Field(ge=0)
    completion_per_1k: float = Field(ge=0)


@runtime_checkable
class BudgetUsageWriter(Protocol):
    """Optional sink that mirrors usage into EventContext.budget_usage."""

    async def write_budget_usage(self, event_id: str, usage: BudgetUsage) -> None: ...


@dataclass
class _EventCounters:
    tokens: int = 0
    cost_usd: float = 0.0
    tool_calls: int = 0
    per_agent_tokens: dict[str, int] = field(default_factory=dict)
    per_agent_tool_calls: dict[str, int] = field(default_factory=dict)


@dataclass
class _MemoryStore:
    system_tokens: int = 0
    events: dict[str, _EventCounters] = field(default_factory=dict)


def _event_key(event_id: str) -> str:
    return f"{EVENT_BUDGET_KEY_PREFIX}{event_id}"


def _agent_tokens_field(agent_name: str) -> str:
    return f"agent:{agent_name}:tokens"


def _agent_tools_field(agent_name: str) -> str:
    return f"agent:{agent_name}:tool_calls"


def _decode_int(raw: Any) -> int:
    if raw is None:
        return 0
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw).decode()
    return int(float(raw))


def _decode_float(raw: Any) -> float:
    if raw is None:
        return 0.0
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw).decode()
    return float(raw)


def lookup_model_price(model_name: str) -> dict[str, Any]:
    """Resolve a model or alias. Unknown prices stay unknown instead of becoming zero."""

    name = (model_name or "").strip()
    entry = MODEL_PRICE_CATALOG.get(name)
    if entry is None:
        for candidate in MODEL_PRICE_CATALOG.values():
            if name in {str(alias) for alias in candidate["aliases"]}:
                entry = candidate
                break
    if entry is None:
        return {
            "known": False,
            "status": "价格未知",
            "model_name": name,
            "billing": "unknown",
            "currency": None,
            "price_version": None,
        }
    return {
        "known": True,
        "status": "已登记",
        "model_name": name,
        "provider": entry["provider"],
        "billing": entry["billing"],
        "currency": entry["currency"],
        "price_version": entry["price_version"],
        "prompt_per_1k": float(entry["prompt_per_1k"]),
        "completion_per_1k": float(entry["completion_per_1k"]),
    }


def site_quote(settings: Settings, model_name: str) -> dict[str, Any]:
    price = settings.llm_model_prices.get(model_name.strip())
    if price is not None:
        return {
            "known": True,
            "provider": "site",
            "currency": "USD",
            "billing": "paid",
            "model_name": model_name,
            **price.model_dump(),
        }
    return lookup_model_price(model_name)


def paid_models_priced(settings: Settings) -> bool:
    mode = (settings.llm_mode or "mock").strip().lower()
    if mode == "mock":
        return True
    names = [settings.llm_primary_model, *(settings.llm_fallback_models or "").split(",")]
    return bool(names[0].strip()) and all(
        site_quote(settings, name)["known"] for name in names if name.strip()
    )


def compute_llm_cost_usd(
    model_name: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    force_zero: bool = False,
) -> float:
    """Convert token counts to USD using the registered catalog (per 1k tokens)."""

    if force_zero:
        return 0.0
    quote = lookup_model_price(model_name)
    if not quote["known"]:
        raise ValueError("价格未知")
    return _quoted_cost_usd(quote, prompt_tokens, completion_tokens)


def _quoted_cost_usd(quote: dict[str, Any], prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1000.0) * float(quote["prompt_per_1k"]) + (
        completion_tokens / 1000.0
    ) * float(quote["completion_per_1k"])
    return round(cost, 8)


class BudgetService:
    """system / event / agent token+cost meter with Redis counters and memory fallback."""

    def __init__(
        self,
        redis: RedisClient | None = None,
        *,
        usage_writer: BudgetUsageWriter | None = None,
        settings: Settings | None = None,
        enabled: bool | None = None,
        attempt_redis_recovery: bool = True,
        recovery_interval_seconds: float = DEFAULT_BUDGET_REDIS_RECOVERY_INTERVAL_SECONDS,
        local_price: LocalModelPrice | None = None,
        event_ttl_seconds: int | None = None,
        require_redis_reservation: bool = False,
    ) -> None:
        self._local_price = local_price
        self._event_ttl_seconds = event_ttl_seconds
        self._require_redis_reservation = require_redis_reservation
        self._lock = asyncio.Lock()
        self._reservations: dict[str, dict[str, Any]] = {}
        self._settled_attempts: set[str] = set()
        self._pending_reconcile: dict[str, dict[str, Any]] = {}
        self._unknown_cost_calls = 0
        self._tenant_tokens = 0
        self._device_tokens: dict[str, int] = {}
        self._redis = redis
        self._usage_writer = usage_writer
        self._settings = settings or get_settings()
        self._enabled = self._settings.budget_enabled if enabled is None else enabled
        self._memory = _MemoryStore()
        self._redis_degraded = False
        self._memory_pinned_events: set[str] = set()
        self._last_recovery_probe_at = 0.0
        self._attempt_redis_recovery = attempt_redis_recovery
        self._recovery_interval_seconds = recovery_interval_seconds

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _quote(self, model_name: str) -> dict[str, Any]:
        quote = site_quote(self._settings, model_name)
        if not quote["known"] and self._local_price and self._local_price.model == model_name:
            return {"known": True, "currency": "USD", **self._local_price.model_dump()}
        return quote

    def allocate_event_budget(self, severity: Severity | str) -> int:
        """Scale EVENT_TOKEN_BUDGET by severity for adaptive investigation."""

        value = severity.value if isinstance(severity, Severity) else str(severity).strip().lower()
        multiplier = EVENT_BUDGET_SEVERITY_MULTIPLIER.get(value, 1.0)
        base = int(self._settings.event_token_budget or EVENT_TOKEN_BUDGET)
        return max(1, int(math.floor(base * multiplier)))

    async def charge_llm(
        self,
        event_id: str,
        agent_name: str,
        model_name: str,
        prompt_tokens: int,
        completion_tokens: int,
        attempt_id: str | None = None,
    ) -> BudgetSnapshot:
        if attempt_id and attempt_id in self._settled_attempts:
            usage = await self.get_usage(event_id)
            return self._snapshot(event_id, agent_name, usage, scope=BudgetScope.EVENT)
        prompt_tokens = max(0, int(prompt_tokens))
        completion_tokens = max(0, int(completion_tokens))
        total_tokens = prompt_tokens + completion_tokens
        force_zero = self._settings.llm_mode.strip().lower() == "mock"
        # A provider can return a versioned model ID for the reserved deployment alias.
        if (
            (self._local_price or self._settings.llm_model_prices)
            and attempt_id
            and attempt_id in self._reservations
        ):
            model_name = self._reservations[attempt_id]["model_name"]
        quote = self._quote(model_name)
        if force_zero:
            cost = 0.0
        elif quote["known"]:
            cost = _quoted_cost_usd(quote, prompt_tokens, completion_tokens)
        else:
            cost = 0.0
            self._unknown_cost_calls += 1
        reserved = self._reservations.pop(attempt_id, None) if attempt_id else None
        if reserved:
            await self._release_reserved(event_id, int(reserved["tokens"]))
        await self._apply_llm_charge(
            event_id=event_id,
            agent_name=agent_name,
            tokens=total_tokens,
            cost_usd=cost,
        )
        if attempt_id:
            self._settled_attempts.add(attempt_id)
            self._pending_reconcile.pop(attempt_id, None)
        self._tenant_tokens += total_tokens
        device_key = (reserved or {}).get("device_id") or event_id
        self._device_tokens[device_key] = self._device_tokens.get(device_key, 0) + total_tokens
        usage = await self.get_usage(event_id)
        await self._mirror_usage(event_id, usage)
        return self._snapshot(event_id, agent_name, usage, scope=BudgetScope.EVENT)

    async def reserve_llm(
        self,
        event_id: str,
        agent_name: str,
        model_name: str,
        prompt_tokens: int,
        max_completion_tokens: int,
        attempt_id: str,
        *,
        purpose: str = "auto",
        tenant_id: str | None = None,
        device_id: str | None = None,
    ) -> dict[str, Any]:
        estimate = max(0, int(prompt_tokens)) + max(0, int(max_completion_tokens))
        quote = self._quote(model_name)
        mode = self._settings.llm_mode.strip().lower()
        if purpose == "auto" and mode != "mock" and not quote["known"]:
            raise BudgetExceededError(
                "价格未知，已暂停付费自动派发",
                error_code="price_unknown",
                details={"model_name": model_name, "status": "价格未知"},
            )
        store_down = self._redis is not None and self._redis_degraded
        if purpose == "auto" and mode != "mock" and store_down:
            raise BudgetExceededError(
                "预算存储失联，已暂停自动付费调用",
                error_code="budget_store_unavailable",
                details={"status": "预算存储失联"},
            )
        async with self._lock:
            if attempt_id in self._reservations or attempt_id in self._settled_attempts:
                return {"attempt_id": attempt_id, "reused": True, "tokens": estimate}
            if self._require_redis_reservation:
                # A successful check() can be followed by a failed reservation read.
                persisted = await self._read_redis_usage(event_id)
                if persisted is None:
                    raise BudgetExceededError(
                        "预算存储失联，已暂停自动付费调用",
                        error_code="budget_store_unavailable",
                        details={"status": "预算存储失联"},
                    )
                usage = persisted
            else:
                usage = await self.get_usage(event_id)
            reserved = sum(
                int(item["tokens"])
                for item in self._reservations.values()
                if item["event_id"] == event_id
            )
            event_budget = int(self._settings.event_token_budget or EVENT_TOKEN_BUDGET)
            agent_cap = int(self._settings.per_agent_token_cap or PER_AGENT_TOKEN_CAP)
            global_budget = int(self._settings.global_token_budget or GLOBAL_TOKEN_BUDGET)
            tenant_budget = int(getattr(self._settings, "tenant_daily_token_budget", 5_000_000))
            device_budget = int(getattr(self._settings, "device_burst_token_budget", 200_000))
            manual_hold = int(getattr(self._settings, "manual_review_reserve_tokens", 20_000))
            agent_tokens = int(usage.per_agent.get(agent_name, {}).get("tokens", 0))
            auto_limit = event_budget - manual_hold if purpose == "auto" else event_budget
            if (self._local_price and self._local_price.model == model_name) or quote.get(
                "provider"
            ) == "site":
                expected = _quoted_cost_usd(quote, prompt_tokens, max_completion_tokens)
                held = sum(
                    item.get("cost", 0.0)
                    for item in self._reservations.values()
                    if item["event_id"] == event_id
                )
                if usage.event_cost_usd + held + expected > self._settings.event_cost_budget_usd:
                    raise BudgetExceededError("event cost budget exceeded")
            if usage.event_tokens + reserved + estimate > auto_limit:
                raise BudgetExceededError(
                    "event token budget exceeded",
                    error_code="budget_exceeded",
                    details={
                        "scope": "event",
                        "current": usage.event_tokens + reserved,
                        "limit": event_budget,
                        "metric": "tokens",
                    },
                )
            if agent_tokens + estimate > agent_cap:
                raise BudgetExceededError(
                    "per-agent token budget exceeded",
                    error_code="budget_exceeded",
                    details={"scope": "agent", "current": agent_tokens, "limit": agent_cap},
                )
            if usage.system_tokens + reserved + estimate > global_budget:
                raise BudgetExceededError(
                    "system token budget exceeded",
                    error_code="budget_exceeded",
                    details={
                        "scope": "system",
                        "current": usage.system_tokens + reserved,
                        "limit": global_budget,
                    },
                )
            if self._tenant_tokens + estimate > tenant_budget:
                raise BudgetExceededError(
                    "tenant daily token budget exceeded",
                    error_code="budget_exceeded",
                    details={"scope": "tenant", "tenant_id": tenant_id, "limit": tenant_budget},
                )
            device_key = device_id or event_id
            if self._device_tokens.get(device_key, 0) + estimate > device_budget:
                raise BudgetExceededError(
                    "device burst token budget exceeded",
                    error_code="budget_exceeded",
                    details={"scope": "device", "device_id": device_key, "limit": device_budget},
                )
            self._reservations[attempt_id] = {
                "event_id": event_id,
                "agent_name": agent_name,
                "tokens": estimate,
                "cost": _quoted_cost_usd(quote, prompt_tokens, max_completion_tokens)
                if quote["known"]
                else 0.0,
                "model_name": model_name,
                "device_id": device_key,
            }
            return {"attempt_id": attempt_id, "reused": False, "tokens": estimate, "price": quote}

    async def mark_pending_reconcile(self, attempt_id: str, reason: str) -> None:
        reserved = self._reservations.get(attempt_id)
        if reserved is None:
            return
        self._pending_reconcile[attempt_id] = {**reserved, "reason": reason, "status": "待对账"}

    async def _release_reserved(self, event_id: str, tokens: int) -> None:
        del event_id, tokens

    async def charge_tool(
        self,
        event_id: str,
        agent_name: str,
        tool_name: str,
    ) -> BudgetSnapshot:
        del tool_name  # counted in aggregate tool_calls only
        await self._apply_tool_charge(event_id=event_id, agent_name=agent_name)
        usage = await self.get_usage(event_id)
        await self._mirror_usage(event_id, usage)
        return self._snapshot(event_id, agent_name, usage, scope=BudgetScope.EVENT)

    async def check(self, event_id: str, agent_name: str) -> None:
        if not self._enabled:
            return
        usage = await self.get_usage(event_id)
        self._raise_if_exceeded(event_id, agent_name, usage)

    async def get_usage(self, event_id: str) -> BudgetUsage:
        if self._uses_redis_for_event(event_id):
            redis_usage = await self._read_redis_usage(event_id)
            if redis_usage is not None:
                return redis_usage
        return self._read_memory_usage(event_id)

    async def reset_event(self, event_id: str) -> None:
        self._memory.events.pop(event_id, None)
        self._memory_pinned_events.discard(event_id)
        if not self._uses_redis_for_event(event_id):
            return
        client = await self._redis_client()
        if client is None:
            return
        try:
            await client.delete(_event_key(event_id))
        except Exception:  # noqa: BLE001 — degrade path must not raise
            self._mark_redis_degraded("reset_event", event_id)

    def _snapshot(
        self,
        event_id: str,
        agent_name: str | None,
        usage: BudgetUsage,
        *,
        scope: BudgetScope | None,
    ) -> BudgetSnapshot:
        return BudgetSnapshot(
            scope=scope,
            event_id=event_id,
            agent_name=agent_name,
            event_tokens=usage.event_tokens,
            event_cost_usd=usage.event_cost_usd,
            tool_calls=usage.tool_calls,
            system_tokens=usage.system_tokens,
            per_agent=dict(usage.per_agent),
            event_token_budget=int(self._settings.event_token_budget or EVENT_TOKEN_BUDGET),
            event_cost_budget_usd=float(
                self._settings.event_cost_budget_usd or EVENT_COST_BUDGET_USD
            ),
            per_agent_token_cap=int(self._settings.per_agent_token_cap or PER_AGENT_TOKEN_CAP),
            global_token_budget=int(self._settings.global_token_budget or GLOBAL_TOKEN_BUDGET),
        )

    def _raise_if_exceeded(self, event_id: str, agent_name: str, usage: BudgetUsage) -> None:
        event_token_budget = int(self._settings.event_token_budget or EVENT_TOKEN_BUDGET)
        event_cost_budget = float(self._settings.event_cost_budget_usd or EVENT_COST_BUDGET_USD)
        per_agent_cap = int(self._settings.per_agent_token_cap or PER_AGENT_TOKEN_CAP)
        global_budget = int(self._settings.global_token_budget or GLOBAL_TOKEN_BUDGET)

        agent_tokens = int(usage.per_agent.get(agent_name, {}).get("tokens", 0))

        reserved = sum(
            int(item["tokens"])
            for item in self._reservations.values()
            if item["event_id"] == event_id
        )
        if usage.event_tokens + reserved >= event_token_budget:
            raise BudgetExceededError(
                "event token budget exceeded",
                error_code="budget_exceeded",
                details={
                    "scope": BudgetScope.EVENT.value,
                    "event_id": event_id,
                    "agent_name": agent_name,
                    "current": usage.event_tokens,
                    "limit": event_token_budget,
                    "metric": "tokens",
                },
            )
        if usage.event_cost_usd >= event_cost_budget:
            raise BudgetExceededError(
                "event cost budget exceeded",
                error_code="budget_exceeded",
                details={
                    "scope": BudgetScope.EVENT.value,
                    "event_id": event_id,
                    "agent_name": agent_name,
                    "current": usage.event_cost_usd,
                    "limit": event_cost_budget,
                    "metric": "cost_usd",
                },
            )
        if agent_tokens >= per_agent_cap:
            raise BudgetExceededError(
                "per-agent token budget exceeded",
                error_code="budget_exceeded",
                details={
                    "scope": BudgetScope.AGENT.value,
                    "event_id": event_id,
                    "agent_name": agent_name,
                    "current": agent_tokens,
                    "limit": per_agent_cap,
                    "metric": "tokens",
                },
            )
        if usage.system_tokens + reserved >= global_budget:
            raise BudgetExceededError(
                "system token budget exceeded",
                error_code="budget_exceeded",
                details={
                    "scope": BudgetScope.SYSTEM.value,
                    "event_id": event_id,
                    "agent_name": agent_name,
                    "current": usage.system_tokens,
                    "limit": global_budget,
                    "metric": "tokens",
                },
            )

    async def _apply_llm_charge(
        self,
        *,
        event_id: str,
        agent_name: str,
        tokens: int,
        cost_usd: float,
    ) -> None:
        client = await self._redis_client()
        if client is None or not self._uses_redis_for_event(event_id):
            self._ensure_event_pinned_for_degraded_fallback(event_id)
            self._apply_memory_llm_charge(event_id, agent_name, tokens, cost_usd)
            return
        try:
            pipe = client.pipeline()
            pipe.incrby(SYSTEM_BUDGET_KEY, tokens)
            event_key = _event_key(event_id)
            pipe.hincrby(event_key, _FIELD_TOKENS, tokens)
            if cost_usd:
                pipe.hincrbyfloat(event_key, _FIELD_COST_USD, cost_usd)
            pipe.hincrby(event_key, _agent_tokens_field(agent_name), tokens)
            # Short-lived task counters need no permanent event hash. System usage stays intact.
            if self._event_ttl_seconds:
                pipe.expire(event_key, self._event_ttl_seconds)
            await pipe.execute()
        except Exception:  # noqa: BLE001
            self._mark_redis_degraded("charge_llm", event_id)
            self._apply_memory_llm_charge(event_id, agent_name, tokens, cost_usd)

    async def _apply_tool_charge(self, *, event_id: str, agent_name: str) -> None:
        client = await self._redis_client()
        if client is None or not self._uses_redis_for_event(event_id):
            self._ensure_event_pinned_for_degraded_fallback(event_id)
            self._apply_memory_tool_charge(event_id, agent_name)
            return
        try:
            pipe = client.pipeline()
            event_key = _event_key(event_id)
            pipe.hincrby(event_key, _FIELD_TOOL_CALLS, 1)
            pipe.hincrby(event_key, _agent_tools_field(agent_name), 1)
            await pipe.execute()
        except Exception:  # noqa: BLE001
            self._mark_redis_degraded("charge_tool", event_id)
            self._apply_memory_tool_charge(event_id, agent_name)

    def _apply_memory_llm_charge(
        self,
        event_id: str,
        agent_name: str,
        tokens: int,
        cost_usd: float,
    ) -> None:
        counters = self._memory.events.setdefault(event_id, _EventCounters())
        counters.tokens += tokens
        counters.cost_usd = round(counters.cost_usd + cost_usd, 8)
        counters.per_agent_tokens[agent_name] = (
            counters.per_agent_tokens.get(agent_name, 0) + tokens
        )
        self._memory.system_tokens += tokens

    def _apply_memory_tool_charge(self, event_id: str, agent_name: str) -> None:
        counters = self._memory.events.setdefault(event_id, _EventCounters())
        counters.tool_calls += 1
        counters.per_agent_tool_calls[agent_name] = (
            counters.per_agent_tool_calls.get(agent_name, 0) + 1
        )

    def _read_memory_usage(self, event_id: str) -> BudgetUsage:
        counters = self._memory.events.get(event_id) or _EventCounters()
        agent_names = set(counters.per_agent_tokens) | set(counters.per_agent_tool_calls)
        per_agent: dict[str, dict[str, int | float]] = {}
        for name in sorted(agent_names):
            per_agent[name] = {
                "tokens": counters.per_agent_tokens.get(name, 0),
                "tool_calls": counters.per_agent_tool_calls.get(name, 0),
            }
        return BudgetUsage(
            event_tokens=counters.tokens,
            event_cost_usd=counters.cost_usd,
            tool_calls=counters.tool_calls,
            per_agent=per_agent,
            system_tokens=self._memory.system_tokens,
        )

    async def _read_redis_usage(self, event_id: str) -> BudgetUsage | None:
        if not self._uses_redis_for_event(event_id):
            return None
        client = await self._redis_client()
        if client is None:
            return None
        try:
            event_key = _event_key(event_id)
            mapping = await client.hgetall(event_key)
            system_raw = await client.get(SYSTEM_BUDGET_KEY)
        except Exception:  # noqa: BLE001
            self._mark_redis_degraded("get_usage", event_id)
            return None

        decoded: dict[str, str] = {}
        for raw_key, raw_value in mapping.items():
            key = raw_key.decode() if isinstance(raw_key, (bytes, bytearray)) else str(raw_key)
            value = (
                raw_value.decode() if isinstance(raw_value, (bytes, bytearray)) else str(raw_value)
            )
            decoded[key] = value

        per_agent: dict[str, dict[str, int | float]] = {}
        for key, value in decoded.items():
            if key.startswith("agent:") and key.endswith(":tokens"):
                agent_name = key[len("agent:") : -len(":tokens")]
                per_agent.setdefault(agent_name, {"tokens": 0, "tool_calls": 0})
                per_agent[agent_name]["tokens"] = _decode_int(value)
            elif key.startswith("agent:") and key.endswith(":tool_calls"):
                agent_name = key[len("agent:") : -len(":tool_calls")]
                per_agent.setdefault(agent_name, {"tokens": 0, "tool_calls": 0})
                per_agent[agent_name]["tool_calls"] = _decode_int(value)

        redis_system_tokens = _decode_int(system_raw)
        return BudgetUsage(
            event_tokens=_decode_int(decoded.get(_FIELD_TOKENS)),
            event_cost_usd=_decode_float(decoded.get(_FIELD_COST_USD)),
            tool_calls=_decode_int(decoded.get(_FIELD_TOOL_CALLS)),
            per_agent=per_agent,
            system_tokens=redis_system_tokens + self._memory.system_tokens,
        )

    async def _mirror_usage(self, event_id: str, usage: BudgetUsage) -> None:
        if self._usage_writer is None:
            return
        try:
            await self._usage_writer.write_budget_usage(event_id, usage)
        except Exception:  # noqa: BLE001 — budget metering must not fail the caller path
            logger.warning(
                "failed to mirror budget_usage into EventContext event_id=%s",
                event_id,
                exc_info=True,
            )

    def _uses_redis_for_event(self, event_id: str) -> bool:
        return event_id not in self._memory_pinned_events

    def _pin_event_to_memory(self, event_id: str | None) -> None:
        if event_id:
            self._memory_pinned_events.add(event_id)

    def _ensure_event_pinned_for_degraded_fallback(self, event_id: str) -> None:
        if self._redis_degraded:
            self._pin_event_to_memory(event_id)

    async def _maybe_attempt_redis_recovery(self) -> None:
        if not self._attempt_redis_recovery or not self._redis_degraded or self._redis is None:
            return
        now = time.monotonic()
        if now - self._last_recovery_probe_at < self._recovery_interval_seconds:
            return
        self._last_recovery_probe_at = now
        try:
            if not await self._redis.ping():
                return
            client = self._redis.get_client()
            await client.get(BUDGET_RECOVERY_PROBE_KEY)
            self._clear_redis_degraded()
        except Exception:
            return

    def _clear_redis_degraded(self) -> None:
        if not self._redis_degraded:
            return
        self._redis_degraded = False
        set_budget_redis_degraded(service="budget", active=False)
        record_budget_redis_recovery(service="budget")
        logger.info(
            "budget Redis recovered; new events resume Redis counters "
            "(%s event(s) remain memory-pinned until reset)",
            len(self._memory_pinned_events),
        )

    async def _redis_client(self) -> Any | None:
        if self._redis is None:
            return None
        try:
            if not await self._redis.ping():
                self._mark_redis_degraded("ping")
                return None
            if self._redis_degraded:
                await self._maybe_attempt_redis_recovery()
                if self._redis_degraded:
                    return None
            return self._redis.get_client()
        except Exception:  # noqa: BLE001
            self._mark_redis_degraded("ping")
            return None

    def _mark_redis_degraded(self, op: str, event_id: str | None = None) -> None:
        if not self._redis_degraded:
            logger.warning(
                "budget Redis unavailable; falling back to in-process counters op=%s event_id=%s",
                op,
                event_id,
            )
            set_budget_redis_degraded(service="budget", active=True)
            record_budget_redis_fallback(service="budget", op=op)
        self._redis_degraded = True
        self._pin_event_to_memory(event_id)


class WorkingMemoryBudgetUsageWriter:
    """Write EventContext.budget_usage via WorkingMemory as owner BudgetService."""

    def __init__(self, working_memory: Any) -> None:
        self._bound = working_memory.for_writer("BudgetService")

    async def write_budget_usage(self, event_id: str, usage: BudgetUsage) -> None:
        await self._bound.write(event_id, "budget_usage", usage.model_dump(mode="json"))


__all__ = [
    "BudgetService",
    "LocalModelPrice",
    "BudgetUsage",
    "BudgetUsageWriter",
    "WorkingMemoryBudgetUsageWriter",
    "SYSTEM_BUDGET_KEY",
    "EVENT_BUDGET_KEY_PREFIX",
    "compute_llm_cost_usd",
]
