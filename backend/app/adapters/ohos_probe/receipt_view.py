"""Display durable execution receipts and independent live readbacks."""

from __future__ import annotations

from typing import Any

from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS


def completed_ioc_readback(latest: dict, earlier: dict) -> bool:
    """仅同一目标上先缺读回、后取得可信版本的单步 IOC 可以补证。"""
    if (
        latest.get("execution_status") != "confirmed"
        or latest.get("verified") is not True
        or earlier.get("execution_status") != "unknown"
        or earlier.get("verified") is not False
        or earlier.get("verification_reason")
        not in {"ioc_readback_missing", "ioc_version_mismatch"}
        or any(
            not isinstance(latest.get(k), str) or not latest[k] or latest[k] != earlier.get(k)
            for k in ("device_id", "command_id", "event_id")
        )
    ):
        return False
    for receipt in (latest, earlier):
        steps = receipt.get("results")
        if (
            receipt.get("orphan") is not False
            or receipt.get("all_succeeded") is not True
            or not isinstance(steps, list)
            or len(steps) != 1
            or not isinstance(steps[0], dict)
            or steps[0].get("op") != "UPDATE_IOC_RULES"
            or steps[0].get("success") is not True
            or steps[0].get("readback_verified") is not True
        ):
            return False
    digest = latest["results"][0].get("targetDigest")
    return (
        isinstance(digest, str)
        and len(digest) == 64
        and digest == earlier["results"][0].get("targetDigest")
    )


def receipt_view(
    receipt: dict[str, Any],
    readbacks: dict[str, Any],
    *,
    connected: bool,
    now_ms: int,
    may_download: bool = False,
    artifact_committed_ms: int | None = None,
    artifact_checks: dict[str, dict[str, int]] | None = None,
    readbacks_fresh: bool = True,
    consistency_conflict: bool = False,
    event_status: str = "unknown",
    lifecycle: dict[str, dict] | None = None,
    watch_operations: tuple = (),
    watch_desired: set[str] | None = None,
    watch_snapshot: dict | None = None,
    watch_roots: dict[str, bool] | None = None,
    held_artifacts: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    command_id = receipt.get("command_id")
    results = []
    for step in receipt.get("results") or []:
        if not isinstance(step, dict):
            continue
        row = dict(step)
        op = row.get("op")
        evidence = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
        sample = None
        desired = None
        superseded = False
        max_age = 240_000
        if op == "COLLECT_EVIDENCE" and evidence.get("kind") == "file":
            row["object_scope"] = "inbox_staged"
            row["original_object_verified"] = False
        if op in ("QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE"):
            row["object_scope"] = "inbox_staged"
            row["original_object_verified"] = False
            desired = "quarantined" if op == "QUARANTINE_FILE" else "restored"
            staged = readbacks.get("staged")
            if isinstance(staged, dict):
                sample = staged.get(command_id)
                artifact = evidence.get("quarantineId")
                staging_id = evidence.get("stagingId")
                if staging_id and isinstance(sample, dict) and (
                    sample.get("stagingId") != staging_id or sample.get("quarantineId") != artifact
                ):
                    sample = None
                if sample is None and artifact:
                    sample = next(
                        (
                            entry
                            for entry in staged.values()
                            if isinstance(entry, dict)
                            and entry.get("quarantineId") == artifact
                            and (not staging_id or entry.get("stagingId") == staging_id)
                            and entry is not staged.get(command_id)
                            and type(entry.get("checkedAtMs")) is int
                            and entry["checkedAtMs"] >= receipt.get("timestamp_ms", 0)
                        ),
                        None,
                    )
                    superseded = sample is not None
        elif op in ("ISOLATE_HOST", "RELEASE_HOST_ISOLATION"):
            row["object_scope"] = "host_network"
            desired = "isolated" if op == "ISOLATE_HOST" else "released"
            max_age = 150_000
            current = readbacks.get("network")
            if isinstance(current, dict):
                current_id = current.get("commandId")
                if current_id == command_id:
                    sample = current
                elif current_id and type(current.get("checkedAtMs")) is int:
                    superseded = current["checkedAtMs"] >= receipt.get("timestamp_ms", 0)
                    if superseded:
                        sample = current
        state = "not_applicable"
        if desired is not None:
            state = "unknown"
            if (
                not consistency_conflict
                and not receipt.get("orphan")
                and (
                    row.get("execution_status") == "verified"
                    or (
                        "execution_status" not in row
                        and receipt.get("verified") is True
                        and row.get("success") is True
                        and row.get("readback_verified") is True
                    )
                )
            ):
                if superseded:
                    state = "superseded"
                elif isinstance(sample, dict) and type(sample.get("checkedAtMs")) is int:
                    age = now_ms - sample["checkedAtMs"]
                    if not connected or not readbacks_fresh or not -60_000 <= age <= max_age:
                        state = "stale"
                    else:
                        state = "effective" if sample.get("state") == desired else "unverified"
        row["latest_readback"] = {
            "status": state,
            "checked_at_ms": sample.get("checkedAtMs") if isinstance(sample, dict) else None,
        }
        if op == "UPDATE_WATCH_DIRS":
            from .watch_readback import watch_review

            row["object_scope"] = "watch_root"
            row["latest_readback"] = {"status": "unknown", "checked_at_ms": None}
            if (not consistency_conflict and not receipt.get("orphan") and receipt.get("verified") is True
                    and row.get("success") is True and row.get("readback_verified") is True
                    and row.get("execution_status", "verified") == "verified"):
                row["latest_readback"] = watch_review(
                    row, watch_operations, watch_snapshot, watch_roots, watch_desired, receipt.get("timestamp_ms"),
                    now_ms, connected and readbacks_fresh,
                )
        artifact_id = evidence.get("artifactId")
        checks = (
            (artifact_checks or {}).get(artifact_id, {}) if isinstance(artifact_id, str) else {}
        )
        expires = (
            artifact_committed_ms + EVIDENCE_RETENTION_MS
            if artifact_committed_ms is not None
            else None
        )
        # 横跨②：保全态进到期判断——保全制品过期仍 preserved（与 API 允下载一致），
        # 不得 UI 显 expired 而 API 却放行，造成在线副本/保全令状态分裂。
        expired = expires is not None and now_ms >= expires
        preserved = expired and isinstance(artifact_id, str) and artifact_id in held_artifacts
        row["evidence_availability"] = (
            "not_applicable"
            if op != "COLLECT_EVIDENCE"
            else "device_pending"
            if not evidence.get("artifactId")
            and receipt.get("execution_status") in ("queued", "in_flight")
            else "unverified"
            if consistency_conflict
            or receipt.get("verified") is not True
            or not evidence.get("artifactId")
            else "access_required"
            if not may_download
            else "preserved"
            if preserved
            else "expired"
            if expired
            else "device_reported"
            if connected
            else "device_offline"
        )
        if op == "COLLECT_EVIDENCE" and may_download:
            entry = (lifecycle or {}).get(artifact_id, {}) if isinstance(artifact_id, str) else {}
            if entry.get("commandId") == command_id:
                row["evidence_state"] = entry.get("state")
                row["legal_hold"] = entry.get("legalHold", False)
                row["handoff_confirmed"] = entry.get("handoffConfirmed", False)
                row["pending_download_ids"] = entry.get("pendingDownloadIds", [])
                if entry.get("state") in {
                    "pending_endpoint_delete",
                    "endpoint_removal_unverified",
                    "endpoint_removed_verified",
                }:
                    row["evidence_availability"] = "expired"
            row["evidence_expires_at_ms"] = expires
            row["evidence_integrity"] = (
                "sha256_verified" if "sha256_verified" in checks else "not_downloaded"
            )
            last_failure = max(
                checks.get("artifact_unavailable_or_changed", 0),
                checks.get("artifact_digest_mismatch", 0),
            )
            if last_failure > checks.get("sha256_verified", 0):
                row["evidence_last_failure"] = "artifact_unavailable_or_changed"
                row["evidence_integrity"] = "unverified"
        if consistency_conflict:
            row["execution_status"] = "unknown"
            row["verification_reason"] = "conflicting_receipts"
        results.append(row)
    # P1-14：执行结果/最近读回/证据可用性/事件状态各自计算；回执矛盾→部分或未知，
    # 绝不以旧的成功回执掩盖新的失败/未验证状态。
    exec_success = [r.get("success") is True for r in results]
    execution_status = receipt.get("execution_status")
    execution_verified = (
        bool(results)
        and not consistency_conflict
        and receipt.get("verified") is True
        and not receipt.get("orphan")
        and receipt.get("all_succeeded") is True
        and all(exec_success)
        and execution_status in (None, "confirmed")
        and all(
            r.get("execution_status") == "verified"
            or ("execution_status" not in r and r.get("readback_verified") is True)
            for r in results
        )
    )
    if consistency_conflict or not results:
        consistency = "unknown"
    elif execution_verified and all(
        r["latest_readback"]["status"] in {"effective", "not_applicable"}
        and (
            r.get("op") != "COLLECT_EVIDENCE"
            or (
                r.get("evidence_integrity") == "sha256_verified"
                and r["evidence_availability"] in {"device_reported", "preserved"}
            )
        )
        for r in results
    ):
        consistency = "consistent"
    elif any(exec_success):
        consistency = "partial"
    else:
        consistency = "unknown"
    execution_result = (
        "unknown"
        if consistency_conflict or execution_status in ("queued", "in_flight", "unknown")
        else "succeeded"
        if execution_verified
        else "partial"
        if any(exec_success) and not all(exec_success)
        else "failed"
        if execution_status == "failed"
        else "unknown"
    )
    # 只显示实际案件状态。取证、查询与暂存副本操作没有原对象处置效果。
    effect_verified = execution_verified and all(
        r.get("op") in {"ISOLATE_HOST", "RELEASE_HOST_ISOLATION", "UPDATE_WATCH_DIRS"}
        and r["latest_readback"]["status"] == "effective"
        for r in results
    )
    return {
        **receipt,
        "results": results,
        "verified": execution_verified,
        "execution_verified": execution_verified,
        "current_effect_verified": effect_verified,
        "execution_status": "unknown" if consistency_conflict else execution_status,
        "verification_reason": "conflicting_receipts"
        if consistency_conflict
        else receipt.get("verification_reason"),
        "summary_consistency": consistency,
        "event_status": event_status,
        "execution_result": execution_result,
    }
