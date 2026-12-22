"""探针证据的只读解释。旧参数帧进入任何持久化路径前先去掉原值和不可信主体。"""

from __future__ import annotations

import hashlib
import json
import re

from app.ingestion.probe_telemetry import (
    legacy_transport_overrated,
    registration_context_only,
    same_process_registration,
    softbus_outcome,
)

PARAMETER = "PERSIST_PARAM_MODIFIED"
RULE_VERSION = "ohos-signal-v4"
RISK = {"on", "off", "unknown"}


def _num(value):
    return type(value) is int and 0 < value < 2**63


def clean_parameter(frame):
    payload = frame.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    key = payload.get("paramKey")
    if not isinstance(key, str) or not re.fullmatch(r"persist\.[\w.:-]{1,240}", key):
        key = ""
    data = {"paramKey": key, "paramObserver": "SYSPARA_WATCHER", "paramActor": "unknown"}
    for name in ("paramBatch", "paramBatchStartMs", "paramSequence", "paramCandidatePid"):
        if _num(payload.get(name)):
            data[name] = payload[name]
    for name in ("paramPreviousRisk", "paramRisk"):
        value = payload.get(name)
        data[name] = value if isinstance(value, str) and value in RISK else "unknown"
    # 名称不在端侧开关契约内时，绝不采用附带的开关解释。
    if key not in {"persist.hdc.mode", "persist.hdc.jdwp"}:
        data.update(paramPreviousRisk="unknown", paramRisk="unknown")
    before, after = data["paramPreviousRisk"], data["paramRisk"]
    data["paramTransition"] = (
        "risk_enabled"
        if (before, after) == ("off", "on")
        else "risk_disabled"
        if (before, after) == ("on", "off")
        else "first_seen"
        if payload.get("paramTransition") == "first_seen" and before == "unknown"
        else "changed"
        if "paramSequence" in data and payload.get("paramTransition") != "unknown"
        else "unknown"
    )
    # 旧报文服务 PID 是传播方线索。其他进程既不沿用也不解释为操作者。
    subject = frame.get("subject")
    if isinstance(subject, dict) and subject.get("comm") in ("param_service", "param_watcher"):
        if _num(subject.get("pid")):
            data["paramObserverPid"] = subject["pid"]
    elif _num(payload.get("paramObserverPid")):
        data["paramObserverPid"] = payload["paramObserverPid"]
    # 批次仅用于 SOC 展示分组，不是 OH 配置事务 ID。未标明启动和观察者时不跨键合并。
    observer = frame.get("processObserverId")
    boot = frame.get("bootId")
    batch = data.get("paramBatch")
    if (
        batch
        and isinstance(boot, str)
        and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot)
        and isinstance(observer, str)
        and re.fullmatch(r"[1-9][0-9]{0,9}-[1-9][0-9]{0,19}", observer)
        and data.get("paramSequence", 0) >= batch
    ):
        group = [boot, observer, batch]
    else:
        group = [boot, observer, key, frame.get("eventId")]
    digest = hashlib.sha256(json.dumps(group, separators=(",", ":")).encode()).hexdigest()
    # 旧采集器可能在详情或额外字段重复参数值。仅保留协议元数据及独立规则判据。
    result = {k: frame[k] for k in (
        "msgType", "schemaVersion", "eventId", "deviceId", "bootId", "processObserverId",
        "timestampMs", "category", "osVersion", "windowAggCount", "deliveryId",
    ) if k in frame and type(frame[k]) in (str, int)}
    for field, keys in (
        ("source", ("layer", "domain", "eventName")),
        (
            "detection",
            (
                "severity",
                "ruleId",
                "alert",
                "iocMatched",
                "ruleMatched",
                "priorityDelivery",
                "matchConfidence",
                "confidence",
            ),
        ),
    ):
        group = frame.get(field)
        if isinstance(group, dict):
            result[field] = {k: group[k] for k in keys if k in group and type(group[k]) in (str, bool, int)}
    clock = frame.get("eventClock")
    if isinstance(clock, dict):
        result["eventClock"] = {
            k: clock[k] for k in ("wallMs", "monoMs", "segment") if type(clock.get(k)) is int
        }
    detection = frame.get("detection")
    if isinstance(detection, dict) and isinstance(detection.get("ruleIds"), list):
        rules = [
            item
            for item in detection["ruleIds"][:32]
            if isinstance(item, str) and re.fullmatch(r"[\w.:-]{1,128}", item)
        ]
        if rules:
            result["detection"]["ruleIds"] = rules
            if not result["detection"].get("ruleId"):
                result["detection"]["ruleId"] = rules[0]
    if payload.get("explicitAlert") is True:
        data["explicitAlert"] = True
    if isinstance(payload.get("chainRuleId"), str) and re.fullmatch(
        r"[\w.:-]{1,128}", payload["chainRuleId"]
    ):
        data["chainRuleId"] = payload["chainRuleId"]
    return {**result, "payload": data, "subject": {}, "aggKey": "A5:PARAM:" + digest}


def independent(detection, payload):
    return bool(
        detection.get("iocMatched")
        or detection.get("ruleMatched")
        or detection.get("ruleId")
        or detection.get("ruleIds")
        or detection.get("alert")
        or payload.get("explicitAlert")
        or payload.get("chainRuleId")
    )


def mapping_basis(payload):
    path, perms = payload.get("filePath"), payload.get("perms")
    if (
        not isinstance(path, str)
        or not isinstance(perms, str)
        or not re.fullmatch(r"[r-][w-]x[ps]", perms)
    ):
        return None
    if perms[1] == "w":
        return "write_execute"
    if path.startswith(("memfd:", "/memfd:")):
        return "memfd"
    if " (deleted)" in path:
        return "deleted"
    if path.startswith(("/data/local/tmp/", "/dev/shm/", "/storage/", "/sdcard/")):
        return "writable_path"
    return None


def calibrated_grade(frame):
    """只认完整采集契约。保留原始上报，映射和参数的低置信结论不能压过独立证据。"""
    source, p, d = (frame.get(k) for k in ("source", "payload", "detection"))
    if not all(isinstance(v, dict) for v in (source, p, d)):
        return None
    origin = (
        frame.get("category"),
        source.get("layer"),
        source.get("domain"),
        source.get("eventName"),
    )
    level = d.get("severity")
    if frame.get("schemaVersion", "1.0") not in ("1.0", "1.1") or independent(d, p):
        return None
    if origin == ("A5_PERSISTENCE", "SYSPARA_WATCHER", "PERSIST", PARAMETER):
        if (
            level == "HIGH"
            and str(p.get("paramKey")).startswith("persist.hdc.")
            and _num(p.get("paramBatch"))
            and _num(p.get("paramSequence"))
            and p["paramSequence"] >= p["paramBatch"]
            and p.get("paramTransition") == "first_seen"
            and p.get("paramRisk") == "unknown"
            and p.get("paramPreviousRisk") == "unknown"
        ):
            return "MEDIUM"
        if level == "MEDIUM" and p.get("paramTransition") == "risk_enabled":
            return "HIGH"
    if origin == ("A4_MEM_INJECT", "KERNEL_PROCFS", "MEM", "MEM_SUSPICIOUS_EXEC_MAPPING"):
        if (
            level == "CRITICAL"
            and mapping_basis(p) == "writable_path"
            and p.get("mappingBasis", "writable_path") == "writable_path"
            and not d.get("lossyFields")
            and not d.get("sanitizedFields")
        ):
            return "HIGH"
    return None


def interpret(frame, original):
    if not isinstance(frame, dict):
        return None
    source = frame.get("source")
    if not isinstance(source, dict):
        return None
    payload = frame.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    name = source.get("eventName")
    detection = frame.get("detection")
    detection = detection if isinstance(detection, dict) else {}
    reported = str(detection.get("severity") or "").lower()
    current = None
    state = "review"
    facts = {}
    if name == "TRANSPORT_BEHAVIOR":
        result = softbus_outcome(
            payload,
            os_version=str(frame.get("osVersion") or ""),
            schema=str(frame.get("schemaVersion") or "1.0"),
        )
        facts["outcome"] = result
        if same_process_registration(frame):
            facts["stage_reason"] = "same_process_registration"
        if original in ("low", "medium", "high") and registration_context_only(frame):
            current = "low"
            reason = (
                "同 UID、同 PID 重复注册会话服务。"
                "保留失败阶段和次数，单独不证明鉴权失败或数据外传。"
            )
            state = "retained" if original == current else "reclassified"
        elif original in ("medium", "high") and legacy_transport_overrated(frame, result):
            current = "medium"
            reason = (
                "软总线阶段成功且错误码为零，或阶段明确取消。没有独立风险信号，不能推断上传成功。"
            )
            state = "reclassified"
        elif result == "failed":
            current = original
            state = "retained"
            reason = "软总线阶段明确失败。保留原判，仍需核验错误原因。"
        elif result in ("success", "canceled"):
            current = original
            state = "retained"
            reason = "阶段结果不覆盖其他风险证据，保留原判。"
        else:
            reason = "阶段结果缺失、冲突或协议未知，需核查原始证据。"
    elif name == PARAMETER:
        data = clean_parameter(frame)["payload"]
        facts = {k: v for k, v in data.items() if k != "paramActor"}
        reason = "参数通知不提供真实操作者。候选 PID 仅供核查，调试授权需独立确认。"
        if original == "critical" or independent(detection, data):
            current = original
            state = "retained"
            reason = "独立风险命中或原判严重，保留原判。" + reason
        elif (
            data["paramTransition"] == "first_seen"
            and data["paramRisk"] == "unknown"
            and data["paramKey"].startswith("persist.hdc.")
        ):
            current = (calibrated_grade(clean_parameter(frame)) or original).lower()
            state = "retained" if current == original else "reclassified"
            reason = "首次观测，状态未知，没有开启证据。" + reason
        elif data["paramTransition"] == "risk_enabled":
            current = "high"
            reason = "已观察到风险开关由关转开。" + reason
        elif data["paramRisk"] == "on":
            current = original
            state = "retained"
            reason = "当前开关已开启，未证明刚从关闭转为开启。" + reason
        elif data["paramRisk"] == "off" and reported == "medium":
            current = "medium"
            reason = "当前开关处于关闭状态。" + reason
        elif data["paramTransition"] == "unknown":
            reason = "缺少变更前状态，不能由参数名推断风险已开启。" + reason
        elif data["paramTransition"] == "changed":
            current, state = original, "retained"
            reason = "已观察到参数变化，无法从键名推断调试已开启。" + reason
        if current is not None:
            state = "retained" if current == original else "reclassified"
    elif (
        name == "MEM_SUSPICIOUS_EXEC_MAPPING"
        and frame.get("category") == "A4_MEM_INJECT"
        and source.get("layer") == "KERNEL_PROCFS"
        and source.get("domain") == "MEM"
    ):
        current = (calibrated_grade(frame) or original).lower()
        state = "retained" if current == original else "reclassified"
        basis = mapping_basis(payload)
        facts["mappingBasis"] = basis or "unknown"
        reason = {
            "writable_path": "可写位置的可执行映射，未观察到该段同时可写。",
            "memfd": "内存文件存在执行映射。",
            "deleted": "已删除文件仍有执行映射。",
            "write_execute": "同一段同时具有写入与执行权限。",
        }.get(basis, "映射路径或权限证据不足。")
        reason += "仅此记录无法证实注入，路径哈希不能证明映射内容完整。"
    elif name == "PROC_EXEC" and detection.get("ruleId") == "builtin.exec.encoded_argument":
        signal = payload.get("commandLineSignal")
        if not isinstance(signal, dict):
            return None
        current, state = original, "retained"
        explicit = signal.get("explicitOption") is True
        if type(signal.get("explicitOption")) is bool:
            facts["explicitOption"] = int(explicit)
        reason = (
            "含显式编码选项。" if explicit else "参数符合编码或高熵特征。"
        ) + "不证明执行了载荷，需核对父子进程及后续行为。"
    elif (
        name == "RANSOMWARE_ACTIVITY"
        and frame.get("category") == "A2_FILE"
        and source.get("layer") == "RANSOMWARE_RULE"
        and source.get("domain") == "FS"
    ):
        from app.adapters.ohos_probe.ransomware import _validated, risk_basis

        if (
            type(frame.get("timestampMs")) is not int
            or not isinstance(frame.get("payload"), dict)
            or not isinstance(frame.get("detection"), dict)
            or not _validated(frame)
        ):
            return None
        basis = risk_basis(payload)
        facts["riskBasis"] = basis
        current = original
        if (
            basis in ("same_extension", "entropy_only", "archive_workflow")
            and original == "high"
            and not payload.get("chainRuleId")
            and not detection.get("alert")
            and not payload.get("explicitAlert")
            and detection.get("ruleIds") in (None, [], [detection["ruleId"]])
        ):
            current = "medium"
        state = "retained" if current == original else "reclassified"
        reason = {
            "entropy_only": "仅有密集高熵写入，压缩和随机数据也可触发。",
            "same_extension": "批量改名保留后缀，可能是普通整理。",
            "archive_workflow": "归档头和同对象改名符合备份或升级特征。",
            "extension_change": "短时间大量改名且后缀有变化。",
            "evidence_limit": "窗口证据已截断，保留高危复核。",
            "partial_overlap": "部分高熵写入与改名对象重合。",
            "same_object_combination": "至少三个不同对象的同版本高熵写与改名配对。",
        }[basis] + "需核对代表记录，不能据此推断写者或确认加密。"
    elif name in ("MEM_LD_PRELOAD_DETECTED", "MEM_LD_PRELOAD_UNRESOLVED"):
        subject = frame.get("subject") or {}
        if not isinstance(subject, dict):
            subject = {}
        complete = bool(frame.get("bootId")) and all(
            _num(subject.get(k)) for k in ("pid", "startTicks", "execGen")
        )
        facts["process_generation"] = "available" if complete else "missing"
        reason = (
            "存在进程代次，仍需核查库来源、父进程和白名单。"
            if complete
            else "启动实例或执行代次不足，不能按重复值合并为同一进程，也不能自动判定良性。"
        )
    else:
        return None
    return {
        "original": original,
        "reported": reported or None,
        "current": current,
        "status": state,
        "version": RULE_VERSION,
        "event_name": name,
        "reason": reason,
        "facts": facts,
    }
