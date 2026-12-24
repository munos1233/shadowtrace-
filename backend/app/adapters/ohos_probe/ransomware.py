"""只读核对勒索窗口及其代表来源，不提供进程身份或处置资格。"""

from __future__ import annotations

import hashlib
from datetime import timedelta

from pydantic import BaseModel, Field
from sqlalchemy import literal_column, select

from app.adapters.ohos_probe.translator import normalized_boot_id, translate_security_event
from app.db.models import SourceObject as Source
from app.services.probe_fact_links import fields

LIMIT = 8
COUNTS = (
    "renameCount",
    "writeCount",
    "sampleCount",
    "samplePending",
    "highEntropySamples",
    "sampleMissed",
    "archiveHeaders",
    "expectedFormats",
    "extensionUnchanged",
    "extensionChanged",
    "extensionAdded",
    "extensionRemoved",
    "temporaryRenames",
    "distinctObjects",
    "missingIdentity",
    "overlapObjects",
    "supportedObjects",
)
RULES = {
    "bulk_rename": "ransomware_bulk_rename",
    "high_entropy_writes": "ransomware_high_entropy_writes",
    "combined": "ransomware_combined",
}


class Representative(BaseModel):
    event_id: str
    source_record_id: str
    timestamp_ms: int
    file_path: str
    from_path: str | None
    high_entropy: bool
    paired: bool
    object_id: str | None


class Activity(BaseModel):
    event_id: str
    reason: str
    first_ms: int
    last_ms: int
    counts: dict[str, int]
    evidence_truncated: bool
    claimed: int
    matched_objects: int
    references: list[Representative]


class Evidence(BaseModel):
    directory: str | None = None
    windows: list[Activity] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)


def _path(value):
    return (
        isinstance(value, str)
        and value.startswith("/")
        and len(value.encode()) <= 512
        and value.isprintable()
        and (
            value == "/" or all(segment not in {"", ".", ".."} for segment in value.split("/")[1:])
        )
    )


def _clean_paths(msg):
    detection = msg.get("detection")
    if not isinstance(detection, dict):
        return False
    for key in ("lossyFields", "sanitizedFields"):
        items = detection.get(key, [])
        if not isinstance(items, list) or any(
            not isinstance(item, str)
            or item.split(".")[-1]
            in {
                "filePath",
                "fromPath",
                "directory",
                "fileObjectId",
                "fileContentStamp",
                "fileChangeStamp",
                "fileIdentitySource",
                "rawMask",
                "inotifyMoveId",
            }
            for item in items
        ):
            return False
    return True


def _valid(row, ref, boot, layer):
    msg = row.raw_payload
    if not isinstance(msg, dict) or not _clean_paths(msg):
        return False
    origin = msg.get("source")
    return (
        row.current_state_version == 1
        and msg.get("eventId") == row.source_object_id
        and msg.get("category") == "A2_FILE"
        and msg.get("msgType") == "SECURITY_EVENT"
        and msg.get("bootId") == boot
        and msg.get("deviceId") == ref["connector_id"]
        and row.source_updated_at is not None
        and type(msg.get("timestampMs")) is int
        and msg["timestampMs"] == round(row.source_updated_at.timestamp() * 1000)
        and isinstance(origin, dict)
        and origin.get("layer") == layer
        and origin.get("domain") == "FS"
        and isinstance(msg.get("payload"), dict)
        and isinstance(msg.get("detection"), dict)
    )


def _ids(values):
    return (
        isinstance(values, list)
        and len(values) <= 12
        and all(isinstance(v, str) and 0 < len(v) <= 96 and v.isprintable() for v in values)
        and len(values) == len(set(values))
    )


def _window(row, ref, boot):
    if not _valid(row, ref, boot, "RANSOMWARE_RULE"):
        return None
    return _validated(row.raw_payload)


def board_key(msg, boot):
    if not boot or not all(
        isinstance(msg.get(k), dict) for k in ("source", "payload", "detection")
    ):
        return None
    if type(msg.get("timestampMs")) is not int or not _clean_paths(msg):
        return None
    p = _validated(msg)
    if not p:
        return None
    # 每个参与窗口都包含共同时间点。原始路径不进入看板链接。
    at = p["groupMs"]
    key = hashlib.sha256(f"{boot}/{at}/{p['directory']}".encode()).hexdigest()
    return f"{at}:{key}"


def _valid_pairs(p):
    if "objectPairs" not in p:  # 历史版本只有代表事件，仍逐条核对路径、对象和时序。
        return True
    pairs = p["objectPairs"]
    if p["reason"] != "combined" or not isinstance(pairs, list) or len(pairs) != 3:
        return False
    used = set()
    for pair in pairs:
        if not isinstance(pair, dict) or type(pair.get("writeAfterMove")) is not bool:
            return False
        write, move = pair.get("writeId"), pair.get("moveId")
        if (
            write not in p["highEntropyIds"]
            or move not in p["representativeIds"]
            or move in p["highEntropyIds"]
            or write in used
            or move in used
        ):
            return False
        used.update((write, move))
    return True


def _validated(msg):
    p, d = msg["payload"], msg["detection"]
    reason = p.get("reason")
    if (
        msg["source"].get("eventName") != "RANSOMWARE_ACTIVITY"
        or not _path(p.get("directory"))
        or not isinstance(reason, str)
        or reason not in RULES
        or d.get("ruleId") != RULES[reason]
        or d.get("ruleMatched", d.get("iocMatched")) is not True
        or p.get("reviewOnly") is not (reason != "combined")
        or p.get("windowSeconds") != 10
        or type(p.get("evidenceVersion")) is not int
        or p["evidenceVersion"] not in (1, 2)
        or type(p.get("evidenceTruncated")) is not bool
        or any(type(p.get(k)) is not int or not 0 <= p[k] <= 2**32 - 1 for k in COUNTS)
        or any(type(p.get(k)) is not int for k in ("firstMs", "lastMs", "groupMs"))
        or not p["firstMs"] <= p["groupMs"] <= p["lastMs"]
        or not (0 < p["firstMs"] <= p["lastMs"] <= msg["timestampMs"] <= p["lastMs"] + 10000)
        or p["lastMs"] - p["firstMs"] >= 10000
        or not _ids(p.get("representativeIds"))
        or not _ids(p.get("highEntropyIds"))
        or not set(p["highEntropyIds"]).issubset(p["representativeIds"])
        or not _valid_pairs(p)
    ):
        return None
    r, w, h = p["renameCount"], p["writeCount"], p["highEntropySamples"]
    if (
        sum(p["extension" + k] for k in ("Added", "Removed", "Changed", "Unchanged")) != r
        or p["temporaryRenames"] > r
        or p["expectedFormats"] > w
        or p["sampleMissed"] + p["sampleCount"] + p["samplePending"] > w
        or p["archiveHeaders"] > p["sampleCount"]
        or not len(p["highEntropyIds"]) <= h <= p["sampleCount"]
        or not p["supportedObjects"] <= p["overlapObjects"] <= min(r, h, p["distinctObjects"])
        or p["distinctObjects"] + p["missingIdentity"] > w + r
        or (reason != "high_entropy_writes" and r < 24)
        or (reason != "bulk_rename" and (w < 8 or h < 3))
        or (reason == "combined" and p["supportedObjects"] < 3)
    ):
        return None
    expected = "CRITICAL" if reason == "combined" else "HIGH"
    if p["evidenceVersion"] == 2:
        moves = p.get("archiveMoves")
        if (
            type(moves) is not int
            or not 0 <= moves <= r
            or p["overlapObjects"] - p["supportedObjects"] > min(moves, p["archiveHeaders"])
        ):
            return None
        basis = risk_basis(p)
        if p.get("riskBasis") != basis:
            return None
        if basis in ("same_extension", "entropy_only", "archive_workflow"):
            expected = "MEDIUM"
    if d.get("severity") != expected:
        return None
    return p


def risk_basis(p):
    if p["reason"] == "combined":
        return "same_object_combination"
    if p["evidenceTruncated"]:
        return "evidence_limit"
    if p["supportedObjects"]:
        return "partial_overlap"
    if p["reason"] == "high_entropy_writes":
        return "entropy_only"
    if (
        p.get("archiveMoves") == p["renameCount"]
        and p["overlapObjects"] >= 3
        and p["archiveHeaders"] >= p["overlapObjects"]
    ):
        return "archive_workflow"
    if p["extensionUnchanged"] == p["renameCount"]:
        return "same_extension"
    return "extension_change"


def _reference(row, ref, boot, p):
    if not row or not _valid(row, ref, boot, "KERNEL_INOTIFY"):
        return None
    msg = row.raw_payload
    data = msg["payload"]
    move = msg["source"].get("eventName") == "FILE_MOVED_TO"
    path = data.get("filePath")
    source = data.get("fromPath") if move else None
    high = row.source_object_id in p["highEntropyIds"]
    if (
        (not move and msg["source"].get("eventName") != "FILE_CLOSE_WRITE")
        or not p["firstMs"] <= msg["timestampMs"] <= p["lastMs"]
        or data.get("isDir") is not False
        or not _path(path)
        or (move and (not _path(source) or source == path or high))
        or ((source or path).rsplit("/", 1)[0] or "/") != p["directory"]
    ):
        return None
    event = translate_security_event(msg).event
    if event is None:
        return None
    identity = fields(data)
    object_id = (
        identity["object"]
        if identity["origin"] == "path_snapshot"
        and identity["stamp"]
        and identity["changed"]
        and "fileIdentityGap" not in data
        and type(data.get("rawMask")) is int
        and data["rawMask"] == (128 if move else 8)
        else None
    )
    paired = bool(move and event.attributes.get("rename_paired") and object_id)
    item = Representative(
        event_id=row.source_object_id,
        source_record_id=row.source_record_id,
        timestamp_ms=msg["timestampMs"],
        file_path=path,
        from_path=source,
        high_entropy=high,
        paired=paired,
        object_id=object_id or None,
    )
    return item, (object_id, identity["stamp"])


def referenced_path(anchor, row, path: str) -> bool:
    """限定在当前告警自己的窗口内，缺身份或未配对的旧路径不能作为对象检索依据。"""
    boot = normalized_boot_id((anchor.normalized or {}).get("boot_id"))
    ref = {"connector_id": anchor.connector_id}
    window = _window(anchor, ref, boot) if boot else None
    if not window or row.source_object_id not in window["representativeIds"]:
        return False
    checked = _reference(row, ref, boot, window)
    if not checked:
        return False
    item, _ = checked
    return bool(
        item.object_id and (item.file_path == path or item.paired and item.from_path == path)
    )


def _scope(path):
    for prefix in (
        "/data/app/el2/",
        "/data/storage/",
        "/mnt/data/external/",
        "/mnt/data/external_fuse/",
    ):
        if path.startswith(prefix):
            return prefix + path[len(prefix) :].partition("/")[0]
    if path.startswith("/data/local/tmp/"):
        return "/data/local/tmp"
    return "/" + path[1:].partition("/")[0]


def _matched(p, writes, moves):
    # 同毫秒事件依赖有向端点。新帧只复核明确声明的三对，不用旁证填补失效引用。
    if "objectPairs" in p:
        candidates = (
            (pair["writeId"], pair["moveId"], pair["writeAfterMove"]) for pair in p["objectPairs"]
        )
    else:
        candidates = ((w, m, None) for w in writes for m in moves)
    objects = set()
    for wid, mid, after in candidates:
        if wid not in writes or mid not in moves:
            continue
        write, version = writes[wid]
        move, other = moves[mid]
        if version != other or _scope(move.from_path) != _scope(move.file_path):
            continue
        if (
            after is not True
            and write.file_path == move.from_path
            and write.timestamp_ms <= move.timestamp_ms
        ) or (
            after is not False
            and write.file_path == move.file_path
            and write.timestamp_ms >= move.timestamp_ms
        ):
            objects.add(write.object_id)
    return len(objects)


async def inspect_activity(db, ref, boot):
    if not normalized_boot_id(boot):
        return Evidence(gaps=["boot"])
    query = select(
        Source.source_record_id,
        Source.source_object_id,
        Source.source_updated_at,
        Source.current_state_version,
        Source.raw_payload,
    ).where(
        Source.source_tenant_id == ref["source_tenant_id"],
        Source.source_product == ref["source_product"],
        Source.connector_id == ref["connector_id"],
        Source.source_kind == "alert",
    )
    anchor = (
        await db.execute(query.where(Source.source_object_id == ref["source_object_id"]))
    ).first()
    current = anchor and _window(anchor, ref, boot)
    if not current:
        return Evidence(gaps=["legacy_or_invalid"])
    directory = current["directory"]
    at = Source.source_updated_at
    # 摘要只作索引召回，逐一复核完整目录、修订、设备与实际交集。
    around = (
        query.where(
            literal_column(
                "source_kind='alert' AND raw_payload#>>'{source,eventName}'='RANSOMWARE_ACTIVITY'"
            ),
            literal_column("left(raw_payload->>'bootId', 37)") == boot,
            literal_column("md5(raw_payload#>>'{payload,directory}')")
            == hashlib.md5(directory.encode(), usedforsecurity=False).hexdigest(),
            Source.source_object_id != anchor.source_object_id,
            at.between(
                anchor.source_updated_at - timedelta(seconds=20),
                anchor.source_updated_at + timedelta(seconds=20),
            ),
        )
        .order_by(at.desc(), Source.source_object_id)
        .limit(LIMIT)
    )
    others = (await db.execute(around)).all()
    gaps = {"window_limit"} if len(others) >= LIMIT else set()
    windows = [(anchor.source_object_id, current)]
    for row in others[: LIMIT - 1]:
        p = _window(row, ref, boot)
        if (
            p
            and p["directory"] == directory
            and p["lastMs"] >= current["firstMs"]
            and p["firstMs"] <= current["lastMs"]
        ):
            windows.append((row.source_object_id, p))
    ids = {oid for _, p in windows for oid in p["representativeIds"]}
    sources = {
        row.source_object_id: row
        for row in await db.execute(query.where(Source.source_object_id.in_(ids)))
    }
    result = Evidence(directory=directory)
    for key, p in windows:
        refs = []
        writes, moves = {}, {}
        for oid in p["representativeIds"]:
            checked = _reference(sources.get(oid), ref, boot, p)
            if not checked:
                gaps.add("references")
                continue
            item, identity = checked
            refs.append(item)
            if item.high_entropy and item.object_id:
                writes[oid] = (item, identity)
            if item.paired:
                moves[oid] = (item, identity)
            elif item.from_path:
                gaps.add("pair")
        matched = _matched(p, writes, moves)
        if p["reason"] == "combined" and matched < 3:
            gaps.add("combination")
        if not refs:
            gaps.add("references")
        if p["missingIdentity"]:
            gaps.add("identity")
        if p["evidenceTruncated"]:
            gaps.add("truncated")
        if p["sampleMissed"]:
            gaps.add("sampling")
        result.windows.append(
            Activity(
                event_id=key,
                reason=p["reason"],
                first_ms=p["firstMs"],
                last_ms=p["lastMs"],
                counts={k: p[k] for k in COUNTS},
                evidence_truncated=p["evidenceTruncated"],
                matched_objects=matched,
                claimed=len(p["representativeIds"]),
                references=sorted(refs, key=lambda item: item.timestamp_ms),
            )
        )
    result.gaps = sorted(gaps)
    return result
