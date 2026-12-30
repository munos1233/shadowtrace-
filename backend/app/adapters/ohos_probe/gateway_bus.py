"""Cross-process Redis pub/sub bus between API/workers and ``probe_gateway``.

PostgreSQL ``disposition_outbox`` remains the authoritative durable queue for
probe commands, and ``OHOS_PROBE_STATE_PATH`` persists gateway session state.
This bus provides sub-second outbox dispatch wakeup and sanitized session
lifecycle notifications so ``SERVICE_ROLE=api`` never depends on in-process
probe gateway memory.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from redis.asyncio import Redis

from app.core.redis_client import RedisClient

logger = logging.getLogger(__name__)

PROBE_OUTBOX_WAKEUP_CHANNEL = "shadowtrace:probe:outbox:wakeup"
PROBE_SESSION_EVENT_CHANNEL = "shadowtrace:probe:session:events"


async def publish_probe_outbox_wakeup(
    redis_client: RedisClient | None,
    *,
    device_id: str,
    command_id: str,
    outbox_id: str,
) -> bool:
    """Publish a fail-soft wakeup hint so ``probe_gateway`` polls PG outbox immediately."""
    if redis_client is None or not device_id:
        return False
    payload = {
        "kind": "outbox_queued",
        "device_id": device_id,
        "command_id": command_id,
        "outbox_id": outbox_id,
        "published_at": datetime.now(UTC).isoformat(),
    }
    try:
        client = redis_client.get_client()
        await client.publish(PROBE_OUTBOX_WAKEUP_CHANNEL, RedisClient.dumps(payload))
        return True
    except Exception:
        logger.debug(
            "probe outbox wakeup publish failed (PG poll fallback remains active) outbox=%s",
            outbox_id,
            exc_info=True,
        )
        return False


async def publish_probe_session_event(
    redis_client: RedisClient | None,
    *,
    event_kind: str,
    device_id: str,
    connected: bool,
    detail: dict[str, Any] | None = None,
) -> bool:
    """Publish sanitized probe session lifecycle summaries (never secrets/tokens)."""
    if redis_client is None or not device_id:
        return False
    payload: dict[str, Any] = {
        "kind": event_kind,
        "device_id": device_id,
        "connected": bool(connected),
        "timestamp": datetime.now(UTC).isoformat(),
    }
    if detail:
        payload["detail"] = {
            k: v
            for k, v in detail.items()
            if k not in {"token", "secret", "deviceMac", "mac", "password"}
        }
    try:
        client = redis_client.get_client()
        await client.publish(PROBE_SESSION_EVENT_CHANNEL, RedisClient.dumps(payload))
        return True
    except Exception:
        logger.debug(
            "probe session event publish failed kind=%s device=%s",
            event_kind,
            device_id,
            exc_info=True,
        )
        return False


async def run_outbox_wakeup_subscriber(
    redis_url: str,
    on_wakeup: Callable[[dict[str, Any]], None],
    *,
    reconnect_delay_s: float = 2.0,
) -> None:
    """Listen for outbox wakeup hints on Redis pub/sub and invoke ``on_wakeup``."""
    while True:
        client: Redis | None = None
        pubsub: Any = None
        try:
            client = Redis.from_url(redis_url, decode_responses=False)
            pubsub = client.pubsub(ignore_subscribe_messages=True)
            await pubsub.subscribe(PROBE_OUTBOX_WAKEUP_CHANNEL)
            async for message in pubsub.listen():
                if not isinstance(message, dict) or message.get("type") != "message":
                    continue
                raw = message.get("data")
                parsed: dict[str, Any] = {}
                if isinstance(raw, (bytes, bytearray, str)):
                    try:
                        loaded = json.loads(raw)
                        if isinstance(loaded, dict):
                            parsed = loaded
                    except Exception:
                        parsed = {}
                try:
                    on_wakeup(parsed)
                except Exception:
                    logger.warning("probe outbox wakeup handler failed", exc_info=True)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "probe outbox wakeup subscriber error; retrying in %.1fs "
                "(PG outbox poll remains active)",
                reconnect_delay_s,
                exc_info=True,
            )
            await asyncio.sleep(reconnect_delay_s)
        finally:
            if pubsub is not None:
                try:
                    await pubsub.unsubscribe(PROBE_OUTBOX_WAKEUP_CHANNEL)
                    await pubsub.aclose()
                except Exception:
                    pass
            if client is not None:
                try:
                    await client.aclose()
                except Exception:
                    pass


__all__ = [
    "PROBE_OUTBOX_WAKEUP_CHANNEL",
    "PROBE_SESSION_EVENT_CHANNEL",
    "publish_probe_outbox_wakeup",
    "publish_probe_session_event",
    "run_outbox_wakeup_subscriber",
]
