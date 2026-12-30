"""跨进程文件对象与迟到套接字归属。检索键只用于召回，关联时复核完整证据。"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from datetime import timedelta
from operator import itemgetter
from typing import Any

from app.adapters.contracts import get_telemetry_evidence_port

WINDOW = timedelta(seconds=60)
OBJECT_WINDOW = timedelta(minutes=5)
METADATA_BUDGET = 32


def failed_attempt(item):
    # 明确失败的文件操作没有完成写入、改名或删除，不能推翻另一条已确认的事实。
    return item["kind"] in ("write", "rename", "attribute", "remove") and (
        item.get("denial") == "exec_attempt_only"
    )


def _token(value, pattern):
    return (
        value
        if isinstance(value, str) and len(value) <= 128 and re.fullmatch(pattern, value)
        else ""
    )


def network_scope(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        return "local"
    if ip.is_link_local:
        return "link_local"
    return "global" if ip.is_global else "non_global"


def fields(data):
    obj = _token(data.get("fileObjectId"), r"[0-9]{1,20}:[1-9][0-9]{0,19}")
    stamp = _token(data.get("fileContentStamp"), r"[0-9]{1,20}:[0-9]{1,20}:[0-9]{1,9}")
    changed = _token(data.get("fileChangeStamp"), r"[0-9]{1,20}:[0-9]{1,9}")
    conn = data.get("conn_id")
    direction = data.get("direction") or (
        "outbound" if data.get("auditMatched") is True else "unknown"
    )
    denial = get_telemetry_evidence_port().projection_denial(data)
    return {
        "object": obj,
        "stamp": stamp,
        "changed": changed,
        "origin": data.get("fileIdentitySource"),
        "sha": _token(data.get("sha256"), r"[a-fA-F0-9]{64}").lower(),
        "bound_digest": data.get("sha256Source") in ("verified_fd", "version_cache"),
        "mode": data.get("fileMode"),
        "mask": data.get("raw_mask"),
        "layer": data.get("source_layer"),
        "attribute_verified": data.get("attribute_verified") is True,
        "connection": conn if isinstance(conn, str) and 0 < len(conn) <= 512 else "",
        "endpoint": tuple(
            data.get(k)
            for k in (
                "proto",
                "local_ip",
                "local_port",
                "remote_ip",
                "remote_port",
                "socket_inode",
                "inodeGen",
                "startMs",
            )
        ),
        "direction": direction if direction in ("inbound", "outbound") else "unknown",
        "attempt": bool(denial),
        "denial": denial,
        "rename_paired": data.get("rename_paired") is True,
        "move_id": data.get("inotify_move_id"),
    }


def key(fact: dict[str, Any]) -> tuple[str, str, str, str] | None:
    value = fact["connection"] if fact["kind"] in ("connect", "owner", "closed") else fact["object"]
    if not value or not fact["boot_id"] or "\x00" in value:
        return None
    return fact["tenant"], fact["device"], fact["boot_id"], value


def same_file(left, right, *, renamed=False):
    if left["sha"] and right["sha"] and left["sha"] != right["sha"]:
        return False
    if left["object"] and right["object"]:
        if left["object"] != right["object"] or left["stamp"] != right["stamp"]:
            return False
        if not renamed and left["changed"] != right["changed"]:
            return False
    return True


def reject_conflicting_moves(peers):
    """同一启动、对象、观察者的配对号若指向两个不同操作，不能择一成案。"""
    # 分别找前后最近的不同配对，覆盖 A,A,B 以及 A,B,B。重复 A 不能延长 B 的窗口。
    invalid = set()
    for indices in (range(len(peers)), reversed(range(len(peers)))):
        seen = {}
        for i in indices:
            item = peers[i]
            move_id = item.get("move_id")
            if item["kind"] != "rename" or type(move_id) is not int or failed_attempt(item):
                continue
            ident = item["observer"], move_id
            operation = tuple(
                item[k] for k in ("path", "from_path", "stamp", "changed", "rename_paired")
            )
            previous = seen.get(ident)
            other = None
            if previous:
                last, stamp, different = previous
                other = different if last == operation else stamp
                if other is not None and abs(item["observed_at"] - other) <= WINDOW:
                    invalid.add(i)
            seen[ident] = operation, item["observed_at"], other
    for i in invalid:
        peers[i] = {**peers[i], "rename_paired": False, "move_conflict": True}
    return {peers[i]["observation_id"] for i in invalid}


def path_key(fact: dict[str, Any]) -> tuple[str, str, str, str]:
    return fact["tenant"], fact["device"], fact["boot_id"], fact["path"]


def _stamp(fact):
    return tuple(map(int, fact["changed"].split(":")))


def _valid_attribute(item):
    return (
        item["attribute_verified"]
        and item["layer"] == "KERNEL_INOTIFY"
        and item["origin"] == "path_snapshot"
        and type(item["mask"]) is int
        and item["mask"] == 4  # Linux IN_ATTRIB，拒绝混合写入和目录记录
        and type(item["mode"]) is int
        and 0 <= item["mode"] <= 0o7777
    )


def interrupted(steps, paths):
    # 按每段当时有效的路径找反证。相同名字的其他 inode 不会被对象索引召回。
    for left, right in zip(steps, steps[1:], strict=False):
        rows = paths.get(path_key(left), [])
        end = bisect_right(rows, right["observed_at"], key=itemgetter("observed_at"))
        for index in range(end - 1, -1, -1):
            row = rows[index]
            if row["observed_at"] < left["observed_at"]:
                break
            if row["observation_id"] in (left["observation_id"], right["observation_id"]):
                continue
            if row["kind"] == "remove":
                return True
            anchor = left["object"] or right["object"]
            if not anchor:
                continue
            if row["object"] and row["object"] != anchor:
                return True
            if left["observed_at"] < row["observed_at"] < right["observed_at"]:
                if row["kind"] in ("rename", "attribute") or not row["object"]:
                    return True
                if left["object"] and not same_file(left, row):
                    return True
    return False


def object_chain(execution, peers, paths=None, conflicts=None, *, unknown=None, deferred=None):
    # 属性事实只解释特定版本间的 ctime 差异，不改变同一路径的普通比较规则。
    if execution["kind"] != "exec" or not (
        execution["object"]
        and execution["origin"] == "proc_exe_snapshot"
        and execution["stamp"]
        and execution["changed"]
    ):
        return None
    path = execution["path"]
    transitions = []
    metadata = 0

    def insufficient():
        if unknown is not None:
            unknown.add(execution["observation_id"])
        return None

    for item in reversed(peers):
        age = execution["observed_at"] - item["observed_at"]
        if age < timedelta(0):
            continue
        if age > OBJECT_WINDOW:
            break
        if (
            failed_attempt(item)
            or item["path"] != path
            or item["kind"] not in ("write", "rename", "attribute")
        ):
            continue
        tmp_root = get_telemetry_evidence_port().tmp_root()
        if (age > WINDOW or not execution["path"].startswith(tmp_root)) and not execution[
            "observer"
        ]:
            continue
        if item["observer"] != execution["observer"]:
            continue
        if item.get("move_conflict"):
            if conflicts is not None:
                conflicts.add((*path_key(execution)[:2], execution["observation_id"]))
            return None
        if (
            key(item) != key(execution)
            or not item["changed"]
            or not item["stamp"]
            or item.get("attempt")
        ):
            return insufficient()
        if not same_file(item, execution, renamed=bool(transitions)):
            if conflicts is not None:
                conflicts.add((*path_key(execution)[:2], execution["observation_id"]))
            return None
        if item["kind"] == "attribute":
            if not execution["observer"] or not _valid_attribute(item):
                return insufficient()
            metadata += 1
            if deferred is not None and metadata > METADATA_BUDGET:
                deferred.add(execution["observation_id"])
                return None
        elif item["kind"] == "rename":
            if (
                item["origin"] != "path_snapshot"
                or not item["from_path"]
                or not item["rename_paired"]
            ):
                return insufficient()
            path = item["from_path"]
        elif item["origin"] in ("path_snapshot", "kernel_object") and not item.get("attempt"):
            chain = list(reversed(transitions))
            steps = [item, *chain, execution]
            if metadata and any(
                y["kind"] == "attribute" and x["changed"] != y["changed"]
                for x, y in zip(steps, steps[1:], strict=False)
            ):
                if not (
                    item["bound_digest"]
                    and execution["bound_digest"]
                    and item["sha"]
                    and item["sha"] == execution["sha"]
                    and item["layer"] in ("KERNEL_INOTIFY", "KERNEL_AUDIT")
                    and execution["layer"] in ("KERNEL_NETLINK", "KERNEL_AUDIT")
                    and all(
                        x["observed_at"] < y["observed_at"] and _stamp(x) <= _stamp(y)
                        for x, y in zip(steps, steps[1:], strict=False)
                    )
                ):
                    return insufficient()
            if paths and interrupted(steps, paths):
                if conflicts is not None:
                    conflicts.add((*path_key(execution)[:2], execution["observation_id"]))
                return None
            return item, chain
        else:
            return insufficient()
        transitions.append(item)
    return None


def endpoint_valid(fact):
    proto, local, port, remote, dest, inode, epoch, start = fact["endpoint"]
    return (
        proto in ("TCP", "TCP6")
        and isinstance(remote, str)
        and remote == fact["remote"]
        and type(dest) is int
        and 0 < dest <= 65535
        and (local is None or isinstance(local, str))
        and (port is None or (type(port) is int and 0 < port <= 65535))
        and all(v is None or (type(v) is int and 0 <= v < 2**64) for v in (inode, epoch, start))
    )


def resolve(owner, peers, trust):
    if (
        not owner["path"]
        or not trust(owner)
        or not endpoint_valid(owner)
        or owner["connection_stage"] not in ("established", "unknown")
    ):
        return None
    # 缺 PID 首帧保留原时刻，补证不能单独证明曾经建立连接。
    first = None
    for item in peers:
        if item["observer"] != owner["observer"]:
            continue
        delta = owner["observed_at"] - item["observed_at"]
        if abs(delta) > WINDOW:
            continue
        if item["kind"] == "owner":
            if (
                trust(item)
                and trust(item) != trust(owner)
                and item["endpoint"] == owner["endpoint"]
            ):
                return None
            continue
        if delta < timedelta(0):
            continue
        if (
            item["kind"] == "closed"
            or item["endpoint"] != owner["endpoint"]
            or not endpoint_valid(item)
        ):
            return None
        if item["connection_stage"] == "failed" or item["direction"] == "inbound":
            return None
        if item["kind"] == "connect" and item["connection_stage"] == "established":
            if item["pid"] not in (None, -1, 0) or first is not None:
                return None
            if (
                item["endpoint"][-1] is not None
                and item["endpoint"][-1] > int(item["observed_at"].timestamp() * 1000) + 1
            ):
                return None
            first = item
    if first is None or owner["direction"] == "inbound":
        return None
    return {
        **owner,
        "observed_at": first["observed_at"],
        "connection_stage": "established",
        "direction": first["direction"] if first["direction"] != "unknown" else owner["direction"],
        "initial": first,
        "attributed_at": owner["observed_at"],
    }
