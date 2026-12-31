"""签发会话内按事件时间核对授权。权限变化本身不能证明本次读取使用了该权限。"""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime
from itertools import product
from operator import attrgetter
from typing import Any

from app.detection.sequences.evidence import Point
from app.detection.sequences.volume import decorate, evidence_ref

FIELDS = (
    "privilege_alias",
    "privilege_resource_alias",
    "grant_alias",
    "privilege_valid_from",
    "privilege_valid_until",
    "used_grant_alias",
    "used_privilege_alias",
    "decision_alias",
    "use_attested",
)
_SCOPE = ("task_alias", "privilege_resource_alias", "grant_alias")
_clock = attrgetter("observed_at")


def resolve_grants(rows: Iterable[Point]) -> Iterator[Point]:
    # 先收齐分页数据。收权可限定授权、任务和资源，也可收回该主体的整项权限。
    stops: defaultdict[tuple[str | None, ...], list[Point]] = defaultdict(list)
    grants = {}
    duplicate = set()
    active = []
    for row in rows:
        a = row.normalized_attributes
        if row.action == "privilege_change":
            direction = a.get("privilege_direction")
            if direction in ("reduce", "revoke"):
                if (
                    a.get("audit_issuer")
                    and a.get("result") == "success"
                    and a.get("privilege_alias")
                ):
                    stops[(a["privilege_alias"],) + tuple(a.get(k) for k in _SCOPE)].append(row)
                continue
            if direction in ("grant", "elevate") and (key := a.get("grant_alias")):
                if key in grants:
                    duplicate.add(key)
                grants[key] = row
        active.append(row)
    for row in active:
        a = row.normalized_attributes
        if row.action != "privilege_change" or not a.get("audit_issuer"):
            yield row
            continue
        stop = None
        # 最多八个索引键，同刻收权优先。较早的收权不能取消另一次独立授权。
        for qualifiers in product(*[(None, a[k]) if a.get(k) else (None,) for k in _SCOPE]):
            history = stops.get((a.get("privilege_alias"),) + qualifiers, ())
            pos = bisect_left(history, row.observed_at, key=_clock)
            if pos < len(history) and (not stop or history[pos].observed_at < stop.observed_at):
                stop = history[pos]
        yield decorate(
            row,
            ambiguous_grant=a.get("grant_alias") in duplicate,
            privilege_stop=(
                {
                    "at": stop.observed_at.isoformat(),
                    "direction": stop.normalized_attributes["privilege_direction"],
                    "ref": evidence_ref(stop),
                }
                if stop
                else None
            ),
        )


def _assess(grant: Point, read: Point) -> dict[str, Any]:
    a = grant.normalized_attributes
    r = read.normalized_attributes
    granted = a.get("privilege_direction") in ("grant", "elevate") and a.get("result") == "success"
    check = {
        "granted": granted,
        "effective_at_read": None,
        "use_proven": False,
        "read_ref": evidence_ref(read),
        "grant_ref": evidence_ref(grant),
    }

    def result(reason: str, effective: bool | None = None, used: bool = False) -> dict[str, Any]:
        return {**check, "reason": reason, "effective_at_read": effective, "use_proven": used}

    if not granted:
        return result("unknown_direction")
    if (stop := a.get("privilege_stop")) and datetime.fromisoformat(stop["at"]) <= read.observed_at:
        check.update(counter_ref=stop["ref"], closed_at=stop["at"])
        return result("revoked" if stop["direction"] == "revoke" else "reduced", False)
    begin = a.get("privilege_valid_from")
    end = a.get("privilege_valid_until")
    if begin and read.observed_at < datetime.fromisoformat(begin):
        return result("not_yet_valid", False)
    if end and read.observed_at >= datetime.fromisoformat(end):
        return result("expired", False)
    if a.get("ambiguous_grant"):
        return result("ambiguous_grant")
    if (
        r.get("use_attested")
        and r.get("used_privilege_alias")
        and r["used_privilege_alias"] != a.get("privilege_alias")
    ):
        return result("privilege_mismatch", False)
    if (
        r.get("use_attested")
        and r.get("used_grant_alias")
        and a.get("grant_alias")
        and r["used_grant_alias"] != a["grant_alias"]
    ):
        return result("grant_mismatch", False)
    if not a.get("privilege_resource_alias"):
        return result("resource_unknown")
    if a["privilege_resource_alias"] != r.get("resource_alias"):
        return result("resource_mismatch", False)
    if not a.get("task_alias") or a["task_alias"] != r.get("task_alias"):
        return result("task_unknown")
    if not a.get("session_instance") or not a.get("grant_alias") or not end:
        return result("scope_incomplete")
    if r.get("decision_alias") and not r.get("use_attested"):
        return result("issuer_not_authorized", True)
    if (
        r.get("decision_alias")
        and r.get("used_grant_alias") == a["grant_alias"]
        and r.get("used_privilege_alias") == a.get("privilege_alias")
        and r.get("result") == "success"
    ):
        return result("used", True, True)
    return result("no_decision", True)


def assessed(chain: list[Point]) -> list[Point]:
    if len(chain) != 4 or not chain[1].normalized_attributes.get("audit_issuer"):
        return chain
    login, grant, read, upload = chain
    return [login, decorate(grant, privilege_check=_assess(grant, read)), read, upload]


def proof(row: Point) -> dict[str, Any]:
    if check := row.normalized_attributes.get("privilege_check"):
        return {"privilege_check": check}
    return {}
