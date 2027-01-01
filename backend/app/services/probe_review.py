"""Explainable, bounded review of an existing probe event; no device or disposition writes."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.adapters.contracts import EndpointTimelineView, get_telemetry_evidence_port
from app.core.llm.base import LLMMessage

IDENTITY_LINKS = frozenset({"same_execution", "same_process", "parent_child"})
GAP_LABELS = {
    "activity": "目录行为未证明加密或进程身份，需核对原始对象及备份、升级等反证",
    "activity_gap": "目录窗口、采样或代表来源存在缺口",
    "limited": "时间窗内候选被截断，不能排除其他关联",
    "single": "只有触发记录，尚无旁证",
    "context": "仅共享上下文，没有可信进程关联",
    "repeated": "关联记录重复同一信号，缺少独立行为佐证",
    "weak_subject": "主体来自事后查询或候选归因，不能反推触发时身份",
    "collection": "补证申请未完成或回执未通过核验",
    "content": "制品尚无可采信的人工内容核验",
    "conflict": "回执或制品一致性存在冲突",
    "certificate": "安装记录与证书信息不一致，需独立核对来源",
    "coverage": "观测中存在采集缺口，不能据此排除未记录的活动",
}


def digest(data: object) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def timeline_gaps(timeline: EndpointTimelineView) -> list[str]:
    anchor = timeline.entries[0][0]
    related = [entry for entry, _ in timeline.entries[1:]]
    linked = [entry for entry in related if entry.relationship in IDENTITY_LINKS]
    gaps = ["limited"] if timeline.limited else []
    if anchor.ransomware:
        gaps.append("activity")
        if anchor.ransomware.gaps:
            gaps.append("activity_gap")
    if not related and not (
        anchor.ransomware and any(w.references for w in anchor.ransomware.windows)
    ):
        gaps.append("single")
    elif not linked:
        gaps.append("context")
    # A different signal matching only a shared name cannot corroborate the process.
    if related and all(item.event_name == anchor.event_name for item in (linked or related)):
        gaps.append("repeated")
    if any(item.event_name == "COLLECTOR_GAP" for item in [anchor, *related]):
        gaps.append("coverage")
    if any(
        cert.get("certificate_status") == "record_mismatch"
        for cert in [anchor.installation_certificate or {}, *anchor.signature_evidence]
    ):
        gaps.append("certificate")
    if (
        anchor.subject_observation in get_telemetry_evidence_port().writer_candidates()
        or anchor.process_identity_timing == "live_lookup"
    ):
        gaps.append("weak_subject")
    return gaps


def collection_facts(
    receipts: list[dict], device_id: str, event_id: str
) -> tuple[list[dict], set[str]]:
    """Only locally verified downloads are eligible for a *human* content assessment.

    Use the same public projection for all readers. Never copy artifact paths,
    command bodies, download IDs, or file contents into the review or the LLM.
    """
    facts = []
    attestable = set()
    for receipt in receipts:
        command = receipt.get("command_id")
        if (
            not command
            or receipt.get("device_id") != device_id
            or receipt.get("event_id") != event_id
        ):
            continue
        for step in receipt.get("results") or []:
            if step.get("op") != "COLLECT_EVIDENCE":
                continue
            evidence = step.get("evidence") if isinstance(step.get("evidence"), dict) else {}
            artifact = evidence.get("artifactId")
            sha256 = evidence.get("sha256")
            key = digest([device_id, event_id, command, artifact, sha256])
            verified = False
            if receipt.get("verification_reason") == "conflicting_receipts" or step.get(
                "review_integrity_conflict"
            ):
                status = "conflict"
            elif (
                receipt.get("execution_verified") is True
                and step.get("success") is True
                and all(
                    isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
                    for value in (artifact, sha256)
                )
            ):
                status = "reported"
                verified = step.get("review_digest_verified") is True
                if (
                    verified
                    and step.get("review_own_download") is True
                    and step.get("evidence_integrity") == "sha256_verified"
                    and step.get("evidence_availability") in ("device_reported", "preserved")
                ):
                    attestable.add(key)
            elif receipt.get("execution_status") in ("queued", "in_flight"):
                status = "pending"
            else:
                status = "unverified"
            facts.append(
                {"id": key, "status": status, "command_id": command, "digest_verified": verified}
            )
    return sorted(facts, key=lambda row: row["id"]), attestable


def _observations(entry) -> list[str]:
    # No free-form values, identifiers or certificate hashes leave this boundary.
    flags = set()
    if entry.ransomware:
        for window in entry.ransomware.windows:
            if window.reason in {"bulk_rename", "high_entropy_writes", "combined"}:
                flags.add("file_activity:" + window.reason)
            if window.matched_objects >= 3:
                flags.add("shared_file_versions")
            if window.counts.get("archiveHeaders"):
                flags.add("archive_header_observed")
            if window.counts.get("temporaryRenames"):
                flags.add("staging_rename")
            if window.counts.get("extensionUnchanged"):
                flags.add("unchanged_extension")
    if entry.subject_observation in (
        "kernel_event",
        "proc_snapshot",
        *get_telemetry_evidence_port().writer_candidates(),
        "unattributed",
    ):
        flags.add(entry.subject_observation)
    if entry.process_identity_timing == "live_lookup":
        flags.add("live_lookup")
    if entry.independent_process is True:
        flags.add("independent_process")
    for sample in [
        entry.installation_certificate or {},
        entry.executable_integrity or {},
        *entry.signature_evidence,
    ]:
        binding = sample.get("binding")
        if binding in ("unbound", "install_record", "path_observation"):
            flags.add(binding)
        cert = sample.get("certificate_status")
        if cert in ("digest_confirmed", "record_mismatch", "fingerprint_only", "unavailable"):
            flags.add(f"install_cert:{cert}")
        verity = sample.get("fs_verity")
        if verity in ("enabled", "not_enabled", "unsupported", "unavailable"):
            flags.add(f"fs_verity:{verity}")
    return sorted(flags)


def snapshot(
    timeline: EndpointTimelineView,
    receipts: list[dict],
    device: str,
    event_id: str,
    *,
    prior: dict | None = None,
) -> tuple[dict, set[str]]:
    facts = []
    for entry, ref in timeline.entries:
        facts.append(
            {
                "id": entry.source_event_id,
                "time": entry.occurred_at.isoformat(),
                "name": entry.event_name,
                "category": entry.event_type,
                "relation": entry.relationship,
                "dimensions": sorted(entry.matched_dimensions),
                "observations": _observations(entry),
                # Include identity, later signature supplements and frozen origin in the seal only.
                "seal": digest(
                    [
                        ref.model_dump(mode="json", exclude={"ingested_at"}),
                        entry.model_dump(
                            mode="json",
                            exclude={"ransomware"} if entry.ransomware is None else set(),
                        ),
                    ]
                ),
            }
        )
    collections, attestable = collection_facts(receipts, device, event_id)
    old = {item["id"]: item for item in (prior or {}).get("collections", [])}
    gaps = timeline_gaps(timeline)
    for item in collections:
        previous = old.get(item["id"], {})
        if item["digest_verified"] and previous.get("finding"):
            item.update(finding=previous["finding"], reviewer=previous["reviewer"])
        if item["status"] == "conflict":
            gaps.append("conflict")
        elif item["status"] != "reported":
            gaps.append("collection")
        elif not item.get("finding") or item["finding"] == "inconclusive":
            gaps.append("content")
    return {"facts": facts, "collections": collections, "gaps": sorted(set(gaps))}, attestable


def compare(current: dict, previous: dict | None) -> dict:
    old = previous or {}
    before = {f["id"]: f["seal"] for f in old.get("facts", [])}
    after = {f["id"]: f["seal"] for f in current["facts"]}
    gaps = set(current["gaps"])
    last = set(old.get("gaps", []))
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(k for k in before.keys() & after.keys() if before[k] != after[k]),
        "new_gaps": sorted(gaps - last),
        "resolved": sorted(last - gaps),
        "collection_changed": old.get("collections", []) != current["collections"],
    }


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    conclusion: Literal["insufficient", "suspicious", "likely_benign"]
    explanation: str = Field(min_length=1, max_length=600)
    alternative: str = Field(min_length=1, max_length=350)
    next_check: str = Field(min_length=1, max_length=350)
    references: list[int] = Field(min_length=1, max_length=21)
    request: Literal["processes", "isolation", "none"] = "none"


# Untrusted event data must not become prompt instructions. Expose only typed
# relations and a closed vocabulary, never identifiers, paths, or raw payloads.
_SIGNALS = frozenset(
    {
        "PROC_EXEC",
        "PROC_FORK",
        "PROC_EXIT",
        "FILE_CREATE",
        "FILE_MODIFY",
        "FILE_DELETE",
        "MEM_LD_PRELOAD_DETECTED",
        "TRANSPORT_BEHAVIOR",
        "PERSIST_PARAM_MODIFIED",
        "BUNDLE_INSTALL_EXCEPTION",
        "HIGH_RISK_EVENT",
        "COLLECTOR_GAP",
        "NET_CONNECT",
        "RANSOMWARE_CANARY_SIGNAL",
        "RANSOMWARE_ACTIVITY",
        "RANSOMWARE_CANARY_TAMPERED",
        "FILE_RENAME",
        "COMMAND_EXECUTED",
        "TCP_LISTEN",
        "KERNEL_AVC_DENIED",
        "FILE_WRITE",
    }
)


def model_facts(current: dict) -> dict:
    origin = datetime.fromisoformat(current["facts"][0]["time"])
    return {
        "records": [
            {
                "index": index,
                "signal": row["name"] if row["name"] in _SIGNALS else "other",
                "category": row["category"],
                "relation": row["relation"],
                "dimensions": row["dimensions"],
                "observations": row.get("observations", []),
                "seconds": round((datetime.fromisoformat(row["time"]) - origin).total_seconds(), 3),
            }
            for index, row in enumerate(current["facts"], start=1)
        ],
        "gaps": [GAP_LABELS[key] for key in current["gaps"]],
        "verified_downloads": sum(
            bool(item.get("digest_verified")) for item in current["collections"]
        ),
        "collection_status": dict(Counter(item["status"] for item in current["collections"])),
        "human_findings": dict(
            Counter(item["finding"] for item in current["collections"] if item.get("finding"))
        ),
    }


def assert_minimized_outbound(payload: dict) -> None:
    encoded = json.dumps(payload, ensure_ascii=False)
    forbidden = (
        "cmdline", "username", "token", "password", "/data/", "/never/",
        "device_id", "connector_id",
    )
    lowered = encoded.lower()
    if any(item in lowered for item in forbidden):
        raise ValueError("outbound projection contains forbidden fields")


async def assess(event_id: str, current: dict, previous: dict | None, client) -> dict:
    projection = {"current": model_facts(current)}
    if previous:
        projection["previous"] = model_facts(previous)
    assert_minimized_outbound(projection)
    response = await client.chat(
        [
            LLMMessage(
                role="system",
                content=(
                    "你是防御性事件证据复核员。只根据所给结构化观测，用中文比较本次和上次的变化。"
                    "首条为触发记录。父子关系不是因果，共享上下文不能归因，重复同类信号不是独立证据。"
                    "安装证书和路径完整性不证明运行时身份，unbound 样本不能归因，"
                    "事后查询不代表触发时状态。"
                    "回执与下载一致性不证明制品内容；人工标注只能作为辅助。缺失不等于不存在。"
                    "不得编造命令、地址、身份、签名或读过原文，不建议自动处置。仅输出 JSON："
                    "conclusion 为 insufficient、suspicious 或 likely_benign；"
                    "explanation 说明证据及局限；"
                    "alternative 提出反证或另一解释；next_check 提出一个可验证的防御性补证问题；"
                    "可选 request 仅为 processes（进程证据）、isolation（隔离状态）或 none。"
                    "references 为引用本次 records 的 index 整数数组，必须含 1。"
                ),
            ),
            LLMMessage(role="user", content=json.dumps(projection, ensure_ascii=False)),
        ],
        event_id=event_id,
        agent_name="probe_evidence_review",
        prompt_key="probe_evidence_review_v2",
        temperature=0.1,
        max_tokens=2048,
        response_model=Assessment,
        timeout=min(55, getattr(client, "timeout_seconds", 55)),
    )
    from app.core.guardrails import OutputGuard

    guarded = await OutputGuard().validate(
        "probe_evidence_review", response.parsed, {"event_id": event_id}
    )
    result = Assessment.model_validate(guarded.sanitized_output).model_dump()
    refs = sorted(set(result["references"]))
    if refs[0] != 1 or refs[-1] > len(current["facts"]):
        raise ValueError("unknown evidence reference")
    result["references"] = refs
    findings = {row.get("finding") for row in current["collections"]}
    cited_link = any(
        current["facts"][index - 1]["relation"] in IDENTITY_LINKS
        and current["facts"][index - 1]["name"]
        not in (current["facts"][0]["name"], "COLLECTOR_GAP")
        for index in refs
    )
    if (
        "conflict" in current["gaps"]
        or {"supports", "contradicts"} <= findings
        or (not cited_link and not findings.intersection({"supports", "contradicts"}))
        or (
            set(current["gaps"]) & {"single", "context", "weak_subject", "repeated"}
            and not findings.intersection({"supports", "contradicts"})
        )
    ):
        result["conclusion"] = "insufficient"
    return {**result, "model": response.model_name}
