"""从已冻结命令解释逐步回执。读回结果与事件关闭无关。"""

from __future__ import annotations

from typing import Any

from app.adapters.ohos_probe.command import IOC_UPDATE_OPERATION, verify_command_receipt
from app.adapters.ohos_probe.watch_readback import proof_valid
from app.models.enums import WritebackStatus


def ioc_readback(step: dict) -> str:
    # 旧探针只在成功步骤的固定格式详情中报告活动版本。两种证明同时出现时必须一致。
    detail = step.get("detail")
    prefix = "Active IOC rule version="
    legacy = detail[len(prefix) :] if isinstance(detail, str) and detail.startswith(prefix) else ""
    evidence = step.get("evidence", {})
    if not isinstance(evidence, dict):
        return ""
    version = evidence.get("iocVersion", legacy)
    if not isinstance(version, str) or (legacy and legacy != version):
        return ""
    return version if 0 < len(version) <= 128 and version.isprintable() else ""


def assess_receipt(
    msg: dict, body: dict, command_id: str, *, strict: bool = True
) -> tuple[WritebackStatus, str, list[dict[str, Any]]]:
    """保留每一步的执行证据。报文不匹配时保持未知以接收后续有效回执。"""
    expected = list(body.get("operations") or [])
    if "iocUpdate" in body:
        # 端侧先更新 IOC，再执行普通操作。
        expected.insert(0, {"op": IOC_UPDATE_OPERATION, "params": body["iocUpdate"]})
    raw = msg.get("results")
    if (
        not isinstance(raw, list)
        or not raw
        or len(raw) > 64
        or not all(isinstance(item, dict) for item in raw)
    ):
        return WritebackStatus.UNKNOWN, "invalid_results", []
    annotated: list[dict] = []
    count = 0
    verified = 0
    failure = None
    uncertain = None
    succeeded = msg.get("allSucceeded") is True
    if (
        msg.get("commandId") != command_id
        or not expected
        or type(msg.get("allSucceeded")) is not bool
    ):
        uncertain = "receipt_identity_unverified"
    for result in raw:
        op = result.get("op")
        step = dict(result)
        if isinstance(op, str) and op.startswith("ROLLBACK_"):
            step["execution_status"] = (
                "rollback_reported"
                if (result.get("success") is True and result.get("readbackVerified") is True)
                else "rollback_unverified"
            )
            if succeeded or not failure or step["execution_status"] == "rollback_unverified":
                uncertain = "rollback_unverified"
        elif op == "ADMIT" and len(raw) == 1 and not succeeded and result.get("success") is False:
            step["execution_status"] = "rejected"
            failure = "command_rejected"
        elif op == "PERSIST":
            step["execution_status"] = "persistence_unverified"
            uncertain = "persistence_unverified"
        elif count >= len(expected) or op != expected[count].get("op") or failure:
            step["execution_status"] = "unverified"
            uncertain = "operation_mismatch"
        else:
            step_expected = expected[count]
            count += 1
            probe_step = {
                "msgType": "COMMAND_RECEIPT",
                "commandId": command_id,
                "allSucceeded": True,
                "results": [result],
            }
            ok, reason = verify_command_receipt(
                probe_step,
                expected_command_id=command_id,
                expected_operation=step_expected,
                strict_target=strict or op == IOC_UPDATE_OPERATION,
            )
            if ok and op == "UPDATE_WATCH_DIRS" and "evidence" in result:
                if not proof_valid(result["evidence"], step_expected):
                    ok, reason = False, "watch_readback_mismatch"
            if ok and op == IOC_UPDATE_OPERATION:
                actual = ioc_readback(result)
                if not actual or actual != step_expected["params"].get("version"):
                    ok = False
                    reason = "ioc_version_mismatch" if actual else "ioc_readback_missing"
            if ok:
                step["execution_status"] = "verified"
                verified += 1
            elif (
                not succeeded
                and result.get("success") is False
                and "UNKNOWN" not in str(result.get("detail") or "")
                and reason not in ("target_mismatch", "target_proof_missing")
            ):
                step["execution_status"] = "failed"
                failure = "step_failed"
            else:
                step["execution_status"] = "unverified"
                uncertain = reason
            step["verification_reason"] = reason
        annotated.append(step)
    if uncertain or (succeeded and count != len(expected)):
        return WritebackStatus.UNKNOWN, uncertain or "operation_count_mismatch", annotated
    if succeeded and verified == len(expected):
        return WritebackStatus.CONFIRMED, "verified", annotated
    if not succeeded and failure:
        return (WritebackStatus.PARTIAL if verified else WritebackStatus.FAILED), failure, annotated
    return WritebackStatus.UNKNOWN, "receipt_effect_unverified", annotated
