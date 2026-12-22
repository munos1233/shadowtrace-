"""执行修订的来源键、不可变身份与单调更新规则。投递号只用于传输和补证。"""

import re

from .execution_evidence import execution_denial

_REVISION = re.compile(r"([a-zA-Z0-9_.:-]{1,100})-rev-([1-9][0-9]?)")
_BOOT = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_OBJECT = ("fileObjectId", "fileContentStamp", "fileChangeStamp", "fileIdentitySource")


def candidate_root(wire_id):
    match = _REVISION.fullmatch(wire_id) if isinstance(wire_id, str) else None
    return match[1] if match and int(match[2]) <= 64 else None


def withdrawn(frame):
    if not isinstance(frame, dict):
        return False
    return bool(execution_denial(frame.get("payload"), frame.get("subject")))


def _terminal(frame):
    data = frame["payload"]
    return data.get("identityConflict") is True or execution_denial(data) == "exec_attempt_only"


def _identity(frame):
    if not isinstance(frame, dict):
        return None
    src, subj, data = (frame.get(k) for k in ("source", "subject", "payload"))
    if not all(isinstance(x, dict) for x in (src, subj, data)):
        return None
    boot, observer, device = (frame.get(k) for k in ("bootId", "processObserverId", "deviceId"))
    pid, ticks, gen, path = (subj.get(k) for k in ("pid", "startTicks", "execGen", "exePath"))
    stamp = frame.get("timestampMs")
    audit = data.get("auditExec")
    if (
        frame.get("category") != "A1_PROCESS"
        or src.get("domain") != "PROC"
        or src.get("eventName") != "PROC_EXEC"
        or src.get("layer") not in ("KERNEL_AUDIT", "KERNEL_NETLINK")
        or not isinstance(boot, str)
        or not _BOOT.fullmatch(boot)
        or not isinstance(observer, str)
        or not re.fullmatch(r"[0-9]{1,10}-[0-9]{1,20}", observer)
        or not isinstance(device, str)
        or not device
        or not all(type(x) is int and 0 < x < 2**63 for x in (pid, ticks, gen, stamp))
        or pid >= 2**31
        or not isinstance(path, str)
        or not path.startswith("/")
        or data.get("subjectObservation") == "fd_candidate"
        or (isinstance(audit, dict) and type(audit.get("success")) is not bool)
    ):
        return None
    return device, boot, observer, pid, ticks, gen, path, stamp, src["layer"]


def logical_id(frame):
    """旧帧的 payload.revises 不是更新凭据。新帧必须同时通过封套和前驱校验。"""
    wire = frame.get("eventId")
    if "execRevision" not in frame:
        return wire
    revision = frame["execRevision"]
    if not isinstance(revision, dict) or _identity(frame) is None:
        return None
    root, n = revision.get("rootId"), revision.get("number")
    if (
        not root
        or root != candidate_root(wire)
        or type(n) is not int
        or not 1 <= n <= 64
        or wire != f"{root}-rev-{n}"
        or frame["payload"].get("revision") is not True
        or frame["payload"].get("revises") != (root if n == 1 else f"{root}-rev-{n - 1}")
    ):
        return None
    return root


def current_frame(normalized):
    attrs = (normalized or {}).get("attributes")
    return attrs.get("raw_alert_snapshot") if isinstance(attrs, dict) else None


def revision_update(stored, incoming):
    """调用方已经按租户、设备、来源上锁。None 表示沿用普通来源的更新时间规则。"""
    old_n = (stored.normalized or {}).get("exec_revision", 0)
    new_n = (incoming.normalized or {}).get("exec_revision", 0)
    if not old_n and not new_n:
        return None
    before = current_frame(stored.normalized) if old_n else stored.raw_payload
    after = incoming.raw_payload
    key = _identity(after)
    if (
        not key
        or key != _identity(before)
        or logical_id(after) != stored.source_object_id
        or logical_id(before) != stored.source_object_id
        or key[0] != stored.connector_id
    ):
        raise ValueError("exec_revision_identity_mismatch")
    if new_n <= old_n:
        if new_n == old_n and before != after:
            raise ValueError("exec_revision_collision")
        return False
    # 首帧可能尚未获得实时样本，匹配标志为否时不成案。只接受同一代次、
    # 更高修订号且由审计、实时样本与采集锚点独立核验的恢复，不能靠删除字段恢复。
    # 明确失败或撤销不能被较弱否定覆盖，再经中间版本恢复。
    if _terminal(before) and not _terminal(after):
        raise ValueError("exec_revision_withdrawn")
    if not withdrawn(after):
        evidence = (incoming.normalized or {}).get("probe_policy_evidence") or {}
        if withdrawn(before) and evidence.get("independent_process") is not True:
            raise ValueError("exec_revision_withdrawn")
        for name, minimum in (("uid", 0), ("tokenId", 1)):
            known = before["subject"].get(name)
            value = after["subject"].get(name)
            if (
                type(known) is int
                and known >= minimum
                and (type(value) is not int or value != known)
            ):
                raise ValueError("exec_revision_subject_changed")
        previous = before["payload"]
        if all(previous.get(k) for k in _OBJECT) and any(
            previous[k] != after["payload"].get(k) for k in _OBJECT
        ):
            raise ValueError("exec_revision_object_changed")
    return True
