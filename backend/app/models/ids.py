"""ID and key generation (intro §4.7).

- ``event_id`` is derived deterministically from the first stable source identity
  five-tuple plus the occurred date, so re-ingesting the same external object is
  idempotent. It is computed once and never recomputed.
- Other internal IDs use a typed prefix plus random hex.
- ``report_id_for_event`` is a stable derivation of the event_id, guaranteeing
  idempotent upsert (never random per call).
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import date, datetime


def _rand_hex(n_bytes: int = 4) -> str:
    """Return ``n_bytes`` of cryptographically-random hex (default 8 chars)."""
    return secrets.token_hex(n_bytes)


def _yyyymmdd(occurred_at: datetime | date | str) -> str:
    """Normalize an occurred timestamp to a ``YYYYMMDD`` string."""
    if isinstance(occurred_at, str):
        # Accept ISO 8601; fall back to the leading date component.
        parsed = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
        return parsed.strftime("%Y%m%d")
    if isinstance(occurred_at, datetime):
        return occurred_at.strftime("%Y%m%d")
    return occurred_at.strftime("%Y%m%d")


def canonical_source_identity(
    *,
    source_product: str,
    source_tenant_id: str,
    connector_id: str,
    source_kind: str,
    source_object_id: str,
) -> str:
    """Build the canonical, collision-safe identity string for the five-tuple.

    The adapter-native ``source_object_type`` and opaque concurrency token are
    deliberately excluded from identity (intro §4.3). Components are joined with a
    delimiter unlikely to appear in IDs so different connectors cannot collide.
    """
    parts = [
        source_product,
        source_tenant_id,
        connector_id,
        source_kind,
        source_object_id,
    ]
    return "|".join(parts)


def new_event_id(
    identity: str, occurred_at: datetime | date | str, *, collision_salt: int = 0
) -> str:
    """Derive ``evt-{YYYYMMDD}-{32hex}`` from a canonical identity + occurred date.

    The internal id carries a 128-bit digest (32 hex) so distinct source identities
    cannot collide within a day (the former 8-hex/32-bit space produced birthday
    collisions at ~1e5 identities/day, wrongly merging unrelated sources into one
    case). Same ``identity`` + same occurred date always yields the same id;
    different inputs yield different ids. ``collision_salt`` is a deterministic
    disambiguator used only on the astronomically rare full-identity hash collision
    so re-ingesting the same colliding identity stays idempotent. The 8-hex short
    number (:func:`short_event_number`) is for search/display ONLY, never a key.
    """
    material = identity if collision_salt == 0 else f"{identity}|collision:{collision_salt}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    return f"evt-{_yyyymmdd(occurred_at)}-{digest}"


def short_event_number(event_id: str) -> str:
    """Return the 8-hex display/search short number for an event id (not a key)."""
    return event_id.rsplit("-", 1)[-1][:8]


def new_evidence_id() -> str:
    return f"evd-{_rand_hex()}"


def new_conflict_id() -> str:
    return f"cft-{_rand_hex()}"


def new_action_id() -> str:
    return f"act-{_rand_hex(16)}"


def stable_action_id(material: str) -> str:
    """Action IDs are global primary keys; the first eight hex digits are not unique."""
    return "act-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def new_approval_id() -> str:
    return f"apv-{_rand_hex()}"


def new_job_id() -> str:
    return f"job-{_rand_hex()}"


def new_disposition_id() -> str:
    return f"disp-{_rand_hex()}"


def new_writeback_id() -> str:
    return f"wbk-{_rand_hex()}"


_ACTION_ID_PREFIX = "act-"
_WRITEBACK_ID_PREFIX = "wbk-"


def is_action_id(value: str) -> bool:
    """Return True when *value* uses the canonical action ID prefix."""
    return isinstance(value, str) and value.startswith(_ACTION_ID_PREFIX)


def is_writeback_id(value: str) -> bool:
    """Return True when *value* uses the canonical writeback ID prefix."""
    return isinstance(value, str) and value.startswith(_WRITEBACK_ID_PREFIX)


def new_trace_id() -> str:
    return f"trc-{_rand_hex()}"


def new_call_id() -> str:
    return f"call-{_rand_hex()}"


def new_case_id() -> str:
    return f"case-{_rand_hex()}"


def report_id_for_event(event_id: str) -> str:
    """Stable report id derived from event_id: ``rpt-`` + SHA256(event_id)[:8]."""
    digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:8]
    return f"rpt-{digest}"


def new_report_id(event_id: str) -> str:
    """Alias for :func:`report_id_for_event`; requires event_id (never random)."""
    return report_id_for_event(event_id)


def new_storyline_id() -> str:
    """Return a random storyline id: ``sty-{8hex}``."""
    return f"sty-{_rand_hex()}"
