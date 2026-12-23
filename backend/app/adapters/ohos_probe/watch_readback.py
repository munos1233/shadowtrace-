"""只复核冻结命令所指的显式根，不推断其子树或其他根的可见性。"""

from __future__ import annotations

import hashlib

from .command import canonical_json

MAX_ROOTS = 24


def target(operation: dict) -> tuple[str, bool, set[str]] | None:
    if not isinstance(operation, dict) or operation.get("op") != "UPDATE_WATCH_DIRS":
        return None
    params = operation.get("params")
    if not isinstance(params, dict) or params.get("mode") not in ("ADD", "REMOVE"):
        return None
    dirs = params.get("dirs")
    if not isinstance(dirs, list) or not 1 <= len(dirs) <= MAX_ROOTS:
        return None
    if not all(isinstance(d, str) and d.startswith("/") and len(d) <= 4096 for d in dirs):
        return None
    data = canonical_json({"op": operation["op"], "params": params})
    return (
        hashlib.sha256(data.encode()).hexdigest(),
        params["mode"] == "ADD",
        {d.rstrip("/") or "/" for d in dirs},
    )


def valid_version(value) -> bool:
    return (
        isinstance(value, str) and 1 <= len(value) <= 20 and value.isascii() and value.isdecimal()
    )


def proof_valid(evidence, operation) -> bool:
    binding = target(operation)
    if not binding or not isinstance(evidence, dict):
        return False
    _, expected, dirs = binding
    return (
        evidence.get("mode") == operation["params"]["mode"]
        and evidence.get("expectedPresent") is expected
        and evidence.get("actualPresent") is expected
        and type(evidence.get("checkedAtMs")) is int
        and 0 < evidence["checkedAtMs"] < 2**63
        and type(evidence.get("rootCount")) is int
        and (len(dirs) if expected else 0) <= evidence["rootCount"] <= MAX_ROOTS
        and valid_version(evidence.get("rootVersion"))
    )


def desired_roots(desired) -> set[str] | None:
    if not isinstance(desired, list) or len(desired) > 256:
        return None
    configs = [x for x in desired if isinstance(x, dict) and x.get("key") == "watch:roots"]
    if len(configs) != 1 or configs[0].get("op") != "UPDATE_WATCH_DIRS":
        return None
    params = configs[0].get("params")
    if not isinstance(params, dict) or params.get("mode") != "REPLACE":
        return None
    dirs = params.get("dirs")
    if (
        not isinstance(dirs, list)
        or not 1 <= len(dirs) <= MAX_ROOTS
        or not all(isinstance(d, str) and d.startswith("/") and len(d) <= 4096 for d in dirs)
    ):
        return None
    return set(dirs) if len(set(dirs)) == len(dirs) else None


def verified_roots(snapshot) -> dict[str, bool] | None:
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("available") is not True
        or snapshot.get("rootsComplete") is not True
        or not valid_version(snapshot.get("rootVersion"))
    ):
        return None
    rows = snapshot.get("roots")
    if (
        not isinstance(rows, list)
        or len(rows) > MAX_ROOTS
        or type(snapshot.get("rootCount")) is not int
        or len(rows) != snapshot["rootCount"]
    ):
        return None
    roots = {}
    for row in rows:
        if not isinstance(row, dict):
            return None
        path, live = row.get("root"), row.get("rootWatched")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > 4096
            or path in roots
            or type(live) is not bool
            or live
            and (row.get("openError") != 0 or row.get("permissionDenied"))
        ):
            return None
        roots[path] = live
    # 与 GetCoverage 使用相同的排序和内容版本，缺行、重复、混批均不确认。
    version = 14695981039346656037
    for path, live in sorted(roots.items()):
        for byte in path.encode() + bytes([live]):
            version = ((version ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return roots if str(version) == snapshot["rootVersion"] else None


def watch_review(step, operations, snapshot, roots, desired, executed, now, fresh) -> dict:
    result = {"status": "unknown", "checked_at_ms": None}
    for operation in operations:
        binding = target(operation)
        if binding and binding[0] == step.get("targetDigest"):
            break
    else:
        return result
    _, expected, dirs = binding
    result["expected_present"] = expected
    if roots is None or type(executed) is not int or executed <= 0:
        return result
    at = snapshot.get("sampledAtMs")
    proof = step.get("evidence")
    if proof is not None:
        if not proof_valid(proof, operation):
            return result
        executed = max(executed, proof["checkedAtMs"])
    if type(at) is not int:
        return result
    result.update(checked_at_ms=at, root_version=snapshot["rootVersion"], root_count=len(roots))
    if at <= executed or at > now:
        return result
    if not fresh or now - at > 90_000:
        return {**result, "status": "stale"}
    present = dirs.intersection(roots)
    active = sum(roots[path] for path in present)
    result.update(
        target_count=len(dirs),
        listed_count=len(present),
        live_count=active,
        actual_present=True if active == len(dirs) else False if not present else None,
    )
    if desired is None:
        return result
    if dirs.intersection(desired) != present:
        result["status"] = "unverified"
    elif expected and active == len(dirs) or not expected and not present:
        result["status"] = "effective"
    elif expected and not present or not expected and active == len(dirs):
        result["status"] = "superseded"
    else:
        result["status"] = "unverified"
    return result
