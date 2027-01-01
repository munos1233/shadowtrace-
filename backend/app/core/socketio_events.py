"""Socket.IO event handlers and room management (ISSUE-040 / ISSUE-258).

Connect/disconnect/subscribe handlers registered on ``socketio.AsyncServer``
for the ``/events`` namespace.  Handshake authentication reuses REST
``Principal`` resolution; room membership is granted only after auth and
resource checks succeed (fail-closed).

Naming
------
* Namespace: ``/events``
* Rooms: ``global`` (SOC/dashboard clients), ``event:{event_id}`` (per-event)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import socketio

from app.core.auth import (
    AuthenticationError,
    Principal,
    authorization_fingerprint,
    can_join_global_broadcast,
    headers_from_socketio_environ,
    resolve_principal,
    resolve_principal_from_socketio_handshake,
)
from app.core.config import get_settings
from app.core.probe_access import event_is_in_scope, probe_access_policy, subscription_sources

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SOCKETIO_NAMESPACE = "/events"
GLOBAL_ROOM = "global"
SCOPED_ROOM = "scoped"
EVENT_ROOM_PREFIX = "event:"


def _event_room(event_id: str) -> str:
    """Return the per-event room name for *event_id*."""
    return f"{EVENT_ROOM_PREFIX}{event_id}"


# ---------------------------------------------------------------------------
# Session registry (SID → Principal / rooms)
# ---------------------------------------------------------------------------


@dataclass
class _SocketSession:
    principal: Principal
    auth_fingerprint: str | None
    rooms: set[str] = field(default_factory=set)
    scoped: bool = False


class SocketIOSessionRegistry:
    """Track authenticated Socket.IO sessions for authz and cleanup (ISSUE-258)."""

    def __init__(self) -> None:
        self._sessions: dict[str, _SocketSession] = {}

    def register(
        self,
        sid: str,
        principal: Principal,
        auth_fingerprint: str | None,
    ) -> None:
        self._sessions[sid] = _SocketSession(
            principal=principal,
            auth_fingerprint=auth_fingerprint,
            scoped=probe_access_policy() is not None,
        )

    def remove(self, sid: str) -> None:
        self._sessions.pop(sid, None)

    def clear(self) -> None:
        self._sessions.clear()

    def get(self, sid: str) -> _SocketSession | None:
        return self._sessions.get(sid)

    def items(self) -> tuple[tuple[str, _SocketSession], ...]:
        """Return a stable snapshot for validation during broadcast."""
        return tuple(self._sessions.items())

    def track_room(self, sid: str, room: str) -> None:
        session = self._sessions.get(sid)
        if session is not None:
            session.rooms.add(room)

    def untrack_room(self, sid: str, room: str) -> None:
        session = self._sessions.get(sid)
        if session is not None:
            session.rooms.discard(room)

    def clear_rooms(self, sid: str) -> None:
        session = self._sessions.get(sid)
        if session is not None:
            session.rooms.clear()


def _session_still_valid(session: _SocketSession) -> bool:
    """Re-check bearer credentials; trusted-proxy sessions stay valid until disconnect."""
    if not session.auth_fingerprint:
        return True
    try:
        current_principal = resolve_principal(
            headers={"Authorization": session.auth_fingerprint},
            client_host="",
        )
    except AuthenticationError:
        return False
    return current_principal == session.principal


async def disconnect_invalid_sessions(
    sio: socketio.AsyncServer,
    sessions: SocketIOSessionRegistry,
    *,
    event_id: str | None = None,
) -> bool:
    """推送前校验目标房间，定时任务复查全部房间。身份仍有效也必须复核设备授权。"""
    snapshot = sessions.items()
    if not snapshot:
        return True
    revoked = set()
    checks = []
    try:
        policy = probe_access_policy()
        if policy is None and get_settings().is_production():
            raise ValueError("missing production policy")
        for sid, session in snapshot:
            principal = session.principal
            if not _session_still_valid(session) or not principal.has_read_access():
                revoked.add(sid)
                continue
            if policy is None:
                if session.scoped:
                    revoked.add(sid)
                continue
            session.scoped = True
            allowed = policy.grants_for(principal).read
            if not allowed or GLOBAL_ROOM in session.rooms:
                revoked.add(sid)
                continue
            for room in tuple(session.rooms):
                if room.startswith(EVENT_ROOM_PREFIX):
                    key = room[len(EVENT_ROOM_PREFIX) :]
                    if event_id is None or event_id == key:
                        checks.append((sid, key, allowed))
        if policy is not None and checks:
            sources = await subscription_sources({key for _, key, _ in checks})
            for sid, key, allowed in checks:
                if not event_is_in_scope(sources.get(key), policy, allowed):
                    revoked.add(sid)
    except Exception:
        logger.warning("实时授权校验不可用，暂停推送", exc_info=True)
        return False

    cleanup_ok = True
    for sid, session in snapshot:
        if sid not in revoked or sessions.get(sid) is not session:
            continue
        room_cleanup_ok = True
        for room in tuple(session.rooms):
            try:
                await sio.leave_room(sid, room, namespace=SOCKETIO_NAMESPACE)
            except Exception:
                room_cleanup_ok = False
                logger.warning(
                    "socketio revoked session room cleanup failed sid=%s room=%s",
                    sid,
                    room,
                    exc_info=True,
                )

        disconnect_ok = True
        try:
            await sio.disconnect(sid, namespace=SOCKETIO_NAMESPACE)
        except Exception:
            disconnect_ok = False
            logger.warning(
                "socketio revoked session disconnect failed sid=%s",
                sid,
                exc_info=True,
            )

        if disconnect_ok:
            sessions.remove(sid)
        elif room_cleanup_ok:
            sessions.clear_rooms(sid)
        else:
            cleanup_ok = False

    # 在异步查询和退房期间若策略被替换，丢弃本次广播，下一次重新计算。
    try:
        return cleanup_ok and probe_access_policy() is policy
    except (OSError, ValueError):
        return False


async def _event_readable(event_id: str, principal: Principal) -> bool:
    """Return whether the principal may read the event (REST GET /events/{id})."""
    if not principal.has_read_access():
        return False
    try:
        from app.api.v1.deps import get_event_service
        from app.core.probe_access import event_read_allowed

        if not await event_read_allowed(event_id, principal):
            return False
        event_service = await get_event_service()
        event = await event_service.get_event(event_id)
    except Exception:
        logger.warning(
            "socketio event lookup failed event_id=%s",
            event_id,
            exc_info=True,
        )
        return False
    from app.core.config import get_settings
    from app.services.business_scope import may_read_event

    return event is not None and may_read_event(principal, get_settings(), event)


async def authorized_sessions(event_id: str, targets: list[tuple[str, _SocketSession]]) -> set[str]:
    # 一次读取事件的当前授权依据，按会话校验。全局房间只代表订阅意愿。
    from fastapi import HTTPException
    from sqlalchemy import select

    from app.api.v1.deps import _get_session_factory
    from app.core import probe_access
    from app.core.config import get_settings
    from app.db.models import SecurityEvent as Event
    from app.services.business_scope import may_read_event, scope_for

    try:
        settings = get_settings()
        denied: set[str] = set()
        needs_db = False
        for sid, session in targets:
            try:
                if scope_for(session.principal, settings) is not None:
                    needs_db = True
            except HTTPException:
                denied.add(sid)
        if not needs_db:
            return {sid for sid, _session in targets if sid not in denied}
        session_factory = (
            probe_access.get_session_factory()
            if probe_access.probe_access_policy() is not None
            else _get_session_factory()
        )
        async with session_factory() as db:
            event = (
                await db.execute(
                    select(
                        Event.creation_source_ref,
                        Event.source_reference_snapshots,
                        Event.disposition_source_ref,
                    ).where(Event.event_id == event_id)
                )
            ).one_or_none()
        if event is None:
            return set()
        return {
            sid
            for sid, session in targets
            if sid not in denied and may_read_event(session.principal, settings, event)
        }
    except Exception:
        logger.warning("socketio event authorization unavailable", exc_info=True)
        return set()


async def _emit_subscription_status(
    sio: socketio.AsyncServer,
    sid: str,
    *,
    mode: str,
    scope: str,
    reason: str | None = None,
) -> None:
    payload: dict[str, Any] = {"mode": mode, "scope": scope}
    if reason:
        payload["reason"] = reason
    await sio.emit(
        "subscription_status",
        payload,
        to=sid,
        namespace=SOCKETIO_NAMESPACE,
    )


async def _emit_auth_error(
    sio: socketio.AsyncServer,
    sid: str,
    message: str,
    *,
    disconnect: bool = False,
) -> None:
    await sio.emit(
        "error",
        {"message": message},
        to=sid,
        namespace=SOCKETIO_NAMESPACE,
    )
    if disconnect:
        await sio.disconnect(sid, namespace=SOCKETIO_NAMESPACE)


async def _require_session(
    sio: socketio.AsyncServer,
    sid: str,
    sessions: SocketIOSessionRegistry,
) -> _SocketSession | None:
    session = sessions.get(sid)
    if session is None:
        await _emit_auth_error(sio, sid, "session not authenticated", disconnect=True)
        return None
    if not _session_still_valid(session):
        sessions.remove(sid)
        await _emit_auth_error(sio, sid, "session expired or revoked", disconnect=True)
        return None
    return session


# ---------------------------------------------------------------------------
# Handler registration
# ---------------------------------------------------------------------------


def register_handlers(
    sio: socketio.AsyncServer,
    *,
    sessions: SocketIOSessionRegistry,
) -> None:
    """Register connect, disconnect, and subscribe handlers on *sio*.

    Call once during application startup, before any client connections.
    """

    @sio.event(namespace=SOCKETIO_NAMESPACE)  # type: ignore[untyped-decorator]
    async def connect(
        sid: str,
        environ: dict[str, Any],
        auth: dict[str, Any] | None = None,
    ) -> bool:
        """Authenticate at handshake; join ``global`` only for authorized roles."""
        try:
            principal = resolve_principal_from_socketio_handshake(environ, auth)
        except AuthenticationError:
            logger.info("socketio connect rejected sid=%s — unauthenticated", sid)
            return False

        try:
            policy = probe_access_policy()
            if policy is None and get_settings().is_production():
                return False
            if policy is not None and (
                not principal.has_read_access() or not policy.grants_for(principal).read
            ):
                return False
        except (OSError, ValueError):
            return False
        fingerprint = authorization_fingerprint(headers_from_socketio_environ(environ, auth))
        sessions.register(sid, principal, fingerprint)

        if can_join_global_broadcast(principal):
            await sio.enter_room(sid, GLOBAL_ROOM, namespace=SOCKETIO_NAMESPACE)
            sessions.track_room(sid, GLOBAL_ROOM)
            await _emit_subscription_status(sio, sid, mode="realtime", scope="global")
            logger.debug(
                "socketio connect sid=%s subject=%s → room=%s",
                sid,
                principal.subject,
                GLOBAL_ROOM,
            )
        elif (
            policy is not None
            and principal.has_read_access()
            and policy.grants_for(principal).read
        ):
            await sio.enter_room(sid, SCOPED_ROOM, namespace=SOCKETIO_NAMESPACE)
            sessions.track_room(sid, SCOPED_ROOM)
            await _emit_subscription_status(sio, sid, mode="realtime", scope="scoped")
            logger.debug(
                "socketio connect sid=%s subject=%s → room=%s",
                sid,
                principal.subject,
                SCOPED_ROOM,
            )
        else:
            await _emit_subscription_status(
                sio,
                sid,
                mode="polling",
                scope="none",
                reason="not authorized for global broadcasts",
            )
            logger.debug(
                "socketio connect sid=%s subject=%s — no global/scoped room (missing role)",
                sid,
                principal.subject,
            )
        return True

    @sio.event(namespace=SOCKETIO_NAMESPACE)  # type: ignore[untyped-decorator]
    async def disconnect(sid: str, reason: str | None = None) -> None:  # noqa: ARG001
        """Drop session state; Engine.IO removes room membership on disconnect."""
        sessions.remove(sid)
        logger.debug("socketio disconnect sid=%s reason=%s", sid, reason)

    @sio.event(namespace=SOCKETIO_NAMESPACE)  # type: ignore[untyped-decorator]
    async def subscribe(sid: str, data: dict[str, Any]) -> None:
        """Client requests to follow a specific event after resource authorization."""
        session = await _require_session(sio, sid, sessions)
        if session is None:
            return

        event_id = data.get("event_id") if isinstance(data, dict) else None
        if not event_id or not isinstance(event_id, str):
            logger.warning(
                "socketio subscribe rejected sid=%s — missing or invalid event_id",
                sid,
            )
            await _emit_auth_error(sio, sid, "subscribe requires a valid event_id string")
            await _emit_subscription_status(
                sio, sid, mode="polling", scope="none", reason="invalid event_id"
            )
            return

        if not await _event_readable(event_id, session.principal):
            logger.info(
                "socketio subscribe rejected sid=%s subject=%s event_id=%s — not found",
                sid,
                session.principal.subject,
                event_id,
            )
            await _emit_auth_error(sio, sid, "event not found or not accessible")
            await _emit_subscription_status(
                sio, sid, mode="polling", scope="none", reason="event not accessible"
            )
            return

        room = _event_room(event_id)
        await sio.leave_room(sid, GLOBAL_ROOM, namespace=SOCKETIO_NAMESPACE)
        sessions.untrack_room(sid, GLOBAL_ROOM)
        await sio.leave_room(sid, SCOPED_ROOM, namespace=SOCKETIO_NAMESPACE)
        sessions.untrack_room(sid, SCOPED_ROOM)
        try:
            rooms = sio.rooms(sid, namespace=SOCKETIO_NAMESPACE)
        except KeyError:
            rooms = []
        for prior in list(rooms):
            if isinstance(prior, str) and prior.startswith(EVENT_ROOM_PREFIX) and prior != room:
                await sio.leave_room(sid, prior, namespace=SOCKETIO_NAMESPACE)
                sessions.untrack_room(sid, prior)
        await sio.enter_room(sid, room, namespace=SOCKETIO_NAMESPACE)
        sessions.track_room(sid, room)
        await _emit_subscription_status(sio, sid, mode="realtime", scope="event")
        logger.debug(
            "socketio subscribe sid=%s subject=%s → room=%s (left %s/%s)",
            sid,
            session.principal.subject,
            room,
            GLOBAL_ROOM,
            SCOPED_ROOM,
        )

    async def _enter_scoped_board(sid: str, session: _SocketSession) -> bool:
        try:
            policy = probe_access_policy()
        except (OSError, ValueError):
            policy = None
        if (
            policy is None
            or not session.principal.has_read_access()
            or not policy.grants_for(session.principal).read
        ):
            return False
        await sio.leave_room(sid, GLOBAL_ROOM, namespace=SOCKETIO_NAMESPACE)
        sessions.untrack_room(sid, GLOBAL_ROOM)
        try:
            rooms = sio.rooms(sid, namespace=SOCKETIO_NAMESPACE)
        except KeyError:
            rooms = []
        for room in list(rooms):
            if isinstance(room, str) and room.startswith(EVENT_ROOM_PREFIX):
                await sio.leave_room(sid, room, namespace=SOCKETIO_NAMESPACE)
                sessions.untrack_room(sid, room)
        await sio.enter_room(sid, SCOPED_ROOM, namespace=SOCKETIO_NAMESPACE)
        sessions.track_room(sid, SCOPED_ROOM)
        await _emit_subscription_status(sio, sid, mode="realtime", scope="scoped")
        return True

    @sio.event(namespace=SOCKETIO_NAMESPACE)  # type: ignore[untyped-decorator]
    async def join_scoped(sid: str, data: dict[str, Any] | None = None) -> None:  # noqa: ARG001
        """Join the device-scoped board notification room (filtered per emit)."""
        session = await _require_session(sio, sid, sessions)
        if session is None:
            return
        if not await _enter_scoped_board(sid, session):
            await _emit_auth_error(sio, sid, "not authorized for scoped broadcasts")
            await _emit_subscription_status(
                sio, sid, mode="polling", scope="none", reason="not authorized for scoped broadcasts"
            )

    @sio.event(namespace=SOCKETIO_NAMESPACE)  # type: ignore[untyped-decorator]
    async def join_global(sid: str, data: dict[str, Any] | None = None) -> None:  # noqa: ARG001
        """Re-enter the global room when allowed, or downgrade to device-scoped room."""
        session = await _require_session(sio, sid, sessions)
        if session is None:
            return

        if can_join_global_broadcast(session.principal):
            await sio.leave_room(sid, SCOPED_ROOM, namespace=SOCKETIO_NAMESPACE)
            sessions.untrack_room(sid, SCOPED_ROOM)
            try:
                rooms = sio.rooms(sid, namespace=SOCKETIO_NAMESPACE)
            except KeyError:
                rooms = []
            for room in list(rooms):
                if isinstance(room, str) and room.startswith(EVENT_ROOM_PREFIX):
                    await sio.leave_room(sid, room, namespace=SOCKETIO_NAMESPACE)
                    sessions.untrack_room(sid, room)
            await sio.enter_room(sid, GLOBAL_ROOM, namespace=SOCKETIO_NAMESPACE)
            sessions.track_room(sid, GLOBAL_ROOM)
            await _emit_subscription_status(sio, sid, mode="realtime", scope="global")
            logger.debug(
                "socketio join_global sid=%s subject=%s → room=%s",
                sid,
                session.principal.subject,
                GLOBAL_ROOM,
            )
            return

        if await _enter_scoped_board(sid, session):
            logger.debug(
                "socketio join_global sid=%s subject=%s → scoped room=%s",
                sid,
                session.principal.subject,
                SCOPED_ROOM,
            )
            return

        logger.info(
            "socketio join_global rejected sid=%s subject=%s — missing role",
            sid,
            session.principal.subject,
        )
        await _emit_auth_error(sio, sid, "not authorized for global broadcasts")
        await _emit_subscription_status(
            sio, sid, mode="polling", scope="none", reason="not authorized for global broadcasts"
        )


__all__ = [
    "GLOBAL_ROOM",
    "SCOPED_ROOM",
    "SOCKETIO_NAMESPACE",
    "SocketIOSessionRegistry",
    "_event_room",
    "disconnect_invalid_sessions",
    "register_handlers",
]
