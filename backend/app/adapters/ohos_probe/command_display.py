"""只计算编码命令的看板候选，不提供实体键、执行身份或研判授权。"""

import hashlib
import json

RULE = "builtin.exec.encoded_argument"


def _identity(subject):
    parts = [subject.get(k) for k in ("pid", "startTicks", "execGen")]
    if all(type(v) is int and 0 < v < 2**63 for v in parts) and parts[0] < 2**31:
        return parts
    return None


def display_candidate(attrs, subject, payload):
    """只用直接祖先。实际父记录、唯一性及时间在同一范围的看板查询中复核。"""
    boot = attrs.get("boot_id")
    observer = attrs.get("process_observer_id")
    uid = subject.get("uid")
    signal = attrs.get("command_line_signal")
    own = _identity(subject)
    audit = payload.get("auditExec")
    if (
        not own
        or not boot
        or not observer
        or not all(map(int, observer.split("-")))
        or type(uid) is not int
        or not 0 <= uid < 2**32
        or attrs.get("subject_observation") != "kernel_event"
        or attrs.get("source_domain") != "PROC"
        or attrs.get("process_identity_timing")
        or payload.get("identityConflict")
        or not isinstance(signal, dict)
        or attrs.get("timestamp_missing")
        or attrs.get("sanitized_fields")
        or payload.get("attemptOnly")
        or payload.get("execAttemptOnly")
        or any(
            payload.get(k) is False
            for k in ("success", "proc_snapshot_matched", "exe_identity_matched", "kernel_saw_exec")
        )
        or (isinstance(audit, dict) and audit.get("success") is not True)
    ):
        return None
    argv = subject.get("argv")
    index = signal["argument_index"]
    if not isinstance(argv, list) or len(argv) <= index or not isinstance(argv[index], str):
        return None
    shell = signal.get("shell_script")
    if shell is None:
        shell = index > 1 and argv[index - 1] == "-c"
    if shell and (index < 2 or argv[index - 1] != "-c"):
        return None
    ancestors = subject.get("ancestors")
    first = ancestors[0] if isinstance(ancestors, list) and ancestors else None
    parent = _identity(first) if isinstance(first, dict) else None
    # 嵌套 sh -c 也可能是内层。只比较已脱敏字面量，不解释脚本或解码。
    argument = argv[index]
    if signal.get("explicit_option") and argument.startswith("-") and "=" in argument:
        argument = argument.split("=", 1)[1]
    command = first.get("cmdline") if parent else None
    matched = (
        isinstance(command, str)
        and len(command) <= 4096
        and 24 <= len(argument) <= 512
        and argument in command
        and " -c " in command
    )
    if parent and (matched or not shell):
        if (
            type(subject.get("ppid")) is not int
            or subject["ppid"] != parent[0]
            or own[0] == parent[0]
            or attrs.get("parent_start_ticks") != parent[1]
            or parent[1] > own[1]
            or (command and not matched)
        ):
            return None
        anchor, role = first, "child"
    elif shell:
        anchor, role = subject, "parent"
    else:
        return None
    exe = anchor.get("exePath")
    if (
        not isinstance(exe, str)
        or not exe.startswith("/")
        or exe.rsplit("/", 1)[-1] not in ("sh", "bash", "dash")
    ):
        return None
    # 只传递身份摘要。参数、命令行和凭据的摘要都不作为看板键。
    identity = [boot, observer, uid, exe, *_identity(anchor)]
    key = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    return role + ":" + key
