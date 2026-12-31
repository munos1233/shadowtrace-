"""Read a previously verified artifact over the device's active TLS session."""

from __future__ import annotations

import asyncio
import base64
import binascii
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
import time
import uuid
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Any

from app.adapters.ohos_probe.command import command_mac

log = logging.getLogger("ohos_probe.evidence")

CHUNK_BYTES = 48 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024
MAX_TRANSFERS = 4
EVIDENCE_RETENTION_MS = 24 * 60 * 60 * 1000
SHA256 = re.compile(r"[0-9a-f]{64}")
DOWNLOAD_ID = re.compile(r"[0-9a-f]{32}")
MAX_DOWNLOADS_PER_ARTIFACT = 64


class EvidenceTransferError(Exception):
    pass


class EvidenceTransfers:
    def __init__(
        self, ledger_state_path: str | None = None, *,
        authorize: Callable[[str, str, asyncio.StreamWriter, str], None] | None = None,
    ) -> None:
        self._authorize = authorize
        self._devices: set[str] = set()
        self._pending: dict[str, tuple[str, str, asyncio.Future[dict[str, Any]]]] = {}
        # P1-13：已验证制品生命周期目录（交接/保全/回收/删除证明/签名清单）；F3 落盘持久化。
        self.ledger = EvidenceLedger(state_path=ledger_state_path)

    def accept(self, msg: dict[str, Any], conn_token: str) -> bool:
        request_id = msg.get("requestId")
        if not isinstance(request_id, str):
            return False
        pending = self._pending.get(request_id)
        if pending is None:
            return False
        device, expected_conn, future = pending
        if msg.get("deviceId") != device or expected_conn != conn_token or future.done():
            return False
        future.set_result(msg)
        return True

    def disconnect(self, conn_token: str) -> None:
        for _, connection, future in self._pending.values():
            if connection == conn_token and not future.done():
                future.set_result({"ok": False})

    async def fetch(
        self,
        writer: asyncio.StreamWriter,
        conn_token: str,
        token: str,
        device_id: str,
        command_id: str,
        artifact_id: str,
        digest: str,
        size: int,
    ) -> bytes:
        if not (
            SHA256.fullmatch(artifact_id)
            and SHA256.fullmatch(digest)
            and type(size) is int
            and 0 <= size <= MAX_ARTIFACT_BYTES
        ):
            raise EvidenceTransferError("invalid_artifact_metadata")
        if device_id in self._devices or len(self._devices) >= MAX_TRANSFERS:
            raise EvidenceTransferError("transfer_busy")
        self._devices.add(device_id)
        try:
            async with asyncio.timeout(18):
                data = bytearray()
                for offset in range(0, max(1, size), CHUNK_BYTES):
                    if offset:
                        await asyncio.sleep(0.11)
                    params = {
                        "deviceId": device_id,
                        "collectCommandId": command_id,
                        "artifactId": artifact_id,
                        "sha256": digest,
                        "bytes": size,
                        "offset": offset,
                    }
                    envelope = await self._read_chunk(writer, conn_token, token, device_id, params)
                    data.extend(self._decode(envelope, params, min(CHUNK_BYTES, size - offset)))
                if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
                    raise EvidenceTransferError("artifact_digest_mismatch")
                return bytes(data)
        except (TimeoutError, OSError, RuntimeError) as exc:
            raise EvidenceTransferError("probe_transfer_unavailable") from exc
        finally:
            self._devices.remove(device_id)

    async def reclaim_batch(self, connections, token, now_ms):
        available = connections.keys() - self._devices
        limit = MAX_TRANSFERS - len(self._devices)
        if not available or limit <= 0:
            return
        claims = self.ledger.claim_batch(available, now_ms, limit)
        if not claims:
            return
        # 领取和保留并发槽之间不能让出事件循环。取消时也必须归还全部槽位。
        devices = {claim["device_id"] for claim in claims}
        self._devices.update(devices)
        try:
            async with asyncio.TaskGroup() as group:
                for claim in claims:
                    writer, conn_token = connections[claim["device_id"]]
                    group.create_task(self._reclaim(writer, conn_token, token, claim))
        finally:
            self._devices.difference_update(devices)

    async def _reclaim(self, writer, conn_token, token, claim):
        device = claim["device_id"]
        try:
            selector = {
                "deviceId": device,
                "collectCommandId": claim["command_id"],
                "artifactId": claim["artifact_id"],
                "sha256": claim["sha256"],
                "bytes": claim["bytes"],
            }
            async with asyncio.timeout(3):
                reply = await self._read_chunk(
                    writer, conn_token, token, device, selector, reclaim_id=claim["requestId"]
                )
            return self.ledger.confirm_endpoint_removal(reply, time.time_ns() // 1_000_000)
        except (TimeoutError, OSError, RuntimeError, EvidenceTransferError):
            log.warning("端侧回收未核实，保留重试", exc_info=True)
            return False

    async def _read_chunk(
        self,
        writer: asyncio.StreamWriter,
        conn_token: str,
        token: str,
        device_id: str,
        params: dict[str, Any],
        *,
        reclaim_id: str = "",
    ) -> dict[str, Any]:
        op = "RECLAIM_EVIDENCE" if reclaim_id else "READ_EVIDENCE_CHUNK"
        if self._authorize is not None:
            self._authorize(device_id, conn_token, writer, op)
        request_id = reclaim_id or "evidence-" + uuid.uuid4().hex
        now = time.time_ns() // 1_000_000
        ops = [
            {"op": op, "params": params}
        ]
        frame = {
            "msgType": "COMMAND",
            "commandId": request_id,
            "timestampMs": now,
            "operations": ops,
            "mac": command_mac(token, request_id, now, ops, None),
        }
        reply = asyncio.get_running_loop().create_future()
        self._pending[request_id] = (device_id, conn_token, reply)
        try:
            writer.write((json.dumps(frame, separators=(",", ":")) + "\n").encode())
            await writer.drain()
            return await reply
        finally:
            self._pending.pop(request_id, None)

    @staticmethod
    def _decode(frame: dict[str, Any], params: dict[str, Any], length: int) -> bytes:
        if frame.get("ok") is not True:
            if frame.get("error") == "ARTIFACT_UNAVAILABLE_OR_CHANGED":
                raise EvidenceTransferError("artifact_unavailable_or_changed")
            raise EvidenceTransferError("probe_refused_artifact")
        if any(
            type(frame.get(key)) is not type(params[key]) or frame[key] != params[key]
            for key in ("artifactId", "sha256", "offset", "bytes")
        ):
            raise EvidenceTransferError("artifact_chunk_identity_mismatch")
        data = frame.get("data")
        if not isinstance(data, str) or len(data) != 4 * ((length + 2) // 3):
            raise EvidenceTransferError("artifact_chunk_length_mismatch")
        try:
            decoded = base64.b64decode(data, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise EvidenceTransferError("artifact_encoding_invalid") from exc
        if len(decoded) != length:
            raise EvidenceTransferError("artifact_chunk_length_mismatch")
        return decoded


# P1-13：制品目录上限与空间预警阈值。
MAX_CATALOG_ARTIFACTS = 1024
MAX_CATALOG_BYTES = 256 * 1024 * 1024
SPACE_WARN_RATIO = 0.8


def evidence_download_eligibility(
    committed_ms: int | None, now_ms: int, *, legal_hold: bool = False
) -> str:
    """P1-13：下载资格——窗口内 allowed；过期但保全例外 preserved；否则 expired。"""
    if committed_ms is None:
        return "unknown"
    if now_ms < committed_ms + EVIDENCE_RETENTION_MS:
        return "allowed"
    return "preserved" if legal_hold else "expired"


def _catalog(operation):
    # 多进程共享同一挂载路径。修改前刷新，写失败不向调用者宣告成功。
    @wraps(operation)
    def locked(self, *args, **kwargs):
        if not self._state_path:
            return operation(self, *args, **kwargs)
        path = Path(self._state_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(str(path) + ".lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self._load_catalog()
                try:
                    return operation(self, *args, **kwargs)
                except Exception:
                    self._stamp = None
                    self._load_catalog()
                    raise
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise EvidenceTransferError("evidence_catalog_unavailable") from exc

    return locked


class EvidenceLedger:
    """P1-13：有界制品目录 + 交接确认 + 保全例外 + 过期回收 + 删除证明 + 空间预警 + 签名清单。

    制品本体仍按需在设备 TLS 会话读取；本目录登记已验证制品的元数据与生命周期，
    提供可审计的交接/保全/回收/删除证明与签名清单，不持久化制品字节。
    """

    def __init__(
        self,
        secret: str | None = None,
        *,
        max_artifacts: int = MAX_CATALOG_ARTIFACTS,
        max_bytes: int = MAX_CATALOG_BYTES,
        state_path: str | None = None,
    ) -> None:
        self._secret = (secret or os.environ.get("OHOS_PROBE_TOKEN") or uuid.uuid4().hex).encode()
        self._max_artifacts = max_artifacts
        self._max_bytes = max_bytes
        self._artifacts: dict[str, dict[str, Any]] = {}
        self._used_bytes = 0
        # P1-13：删除证明须可审计持久化（定时回收不再丢弃返回证明）；
        # 端侧文件回收使用专用 RECLAIM_EVIDENCE 请求，普通回执不能推进此状态。
        self._deletion_proofs: list[dict[str, Any]] = []
        self._endpoint_reclaims: dict[str, dict[str, Any]] = {}
        # F3：目录落盘——重启保留保全/交接/删除证明/制品登记（制品字节仍不持久化）。
        self._state_path = state_path
        self._stamp = None

    @staticmethod
    def _sync_handoffs(record):
        downloads = record["downloads"]
        confirmed = bool(downloads) and all(d["confirmed"] for d in downloads.values())
        record["handoff_confirmed"] = confirmed
        if record["state"] in {"registered", "downloaded", "handed_off"}:
            record["state"] = "handed_off" if confirmed else "downloaded" if downloads else "registered"

    @classmethod
    def _load_downloads(cls, record):
        if "downloads" not in record:
            # 旧格式最多保留最后下载者与首次确认者，二者不一定是同一人。
            last = record.pop("downloaded_by", None)
            owner = record.pop("handoff_principal", None) if record.get("handoff_confirmed") else None
            record["downloads"] = {}
            for subject in (owner, last):
                if subject:
                    key = hashlib.sha256(f'{record["artifact_id"]}:{subject}'.encode()).hexdigest()[:32]
                    record["downloads"][key] = {"principal": subject, "confirmed": subject == owner}
        downloads = record["downloads"]
        if not isinstance(downloads, dict) or len(downloads) > MAX_DOWNLOADS_PER_ARTIFACT or any(
            not DOWNLOAD_ID.fullmatch(key) or not isinstance(row, dict)
            or not isinstance(row.get("principal"), str) or not row["principal"]
            or type(row.get("confirmed")) is not bool
            for key, row in downloads.items()
        ):
            raise EvidenceTransferError("invalid_evidence_downloads")
        cls._sync_handoffs(record)

    def _load_catalog(self):
        path = Path(self._state_path)
        try:
            stat = path.stat()
        except FileNotFoundError:
            if self._stamp is not None:
                raise EvidenceTransferError("evidence_catalog_missing") from None
            self._artifacts, self._endpoint_reclaims, self._deletion_proofs = {}, {}, []
            self._used_bytes = 0
            return
        stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
        if self._stamp == stamp:
            return
        if stat.st_size > 8 * 1024 * 1024:
            raise EvidenceTransferError("evidence_catalog_oversize")
        raw = json.loads(path.read_text(encoding="utf-8"))
        records = raw["artifacts"]
        for aid, rec in records.items():
            if (
                aid != rec["artifact_id"]
                or not SHA256.fullmatch(rec["sha256"])
                or type(rec["bytes"]) is not int
                or not 0 <= rec["bytes"] <= MAX_ARTIFACT_BYTES
                or type(rec["committed_ms"]) is not int
                or type(rec["legal_hold"]) is not bool
                or not rec["device_id"]
                or not rec["command_id"]
            ):
                raise EvidenceTransferError("invalid_evidence_catalog")
            self._load_downloads(rec)
        # 旧目录的删除条目只是逻辑过期。保留待查项，绝不把旧签名当端侧证明。
        pending = {
            k: v
            for k, v in raw.get("endpointReclaims", {}).items()
            if v["status"] != "endpoint_removed_verified"
        }
        proofs = [p for p in raw.get("deletionProofs", []) if p.get("requestId")]
        if len(records.keys() | pending.keys()) > self._max_artifacts or len(proofs) > 1024:
            raise EvidenceTransferError("evidence_catalog_full")
        self._artifacts = records
        self._endpoint_reclaims = pending
        self._deletion_proofs = proofs
        self._used_bytes = sum(r["bytes"] for r in records.values())
        self._stamp = stamp

    def _save_catalog(self):
        if not self._state_path:
            return
        path = Path(self._state_path)
        blob = json.dumps(
            {
                "artifacts": self._artifacts,
                "usedBytes": self._used_bytes,
                "deletionProofs": self._deletion_proofs,
                "endpointReclaims": self._endpoint_reclaims,
            }
        )
        if len(blob) > 8 * 1024 * 1024:
            raise EvidenceTransferError("evidence_catalog_oversize")
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
            try:
                tmp.write(blob)
                tmp.flush()
                os.fsync(tmp.fileno())
                os.replace(tmp.name, path)
                directory = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
        self._stamp = None

    def register_receipt(self, receipt, committed_ms):
        if (
            receipt.get("verified") is not True
            or receipt.get("orphan") is not False
            or receipt.get("all_succeeded") is not True
        ):
            return
        for step in receipt.get("results", []):
            if (
                step.get("op") == "COLLECT_EVIDENCE"
                and step.get("success") is True
                and step.get("readback_verified") is True
            ):
                ev = step.get("evidence")
                if (
                    not isinstance(ev, dict)
                    or not isinstance(ev.get("artifactId"), str)
                    or not ev["artifactId"]
                    or not isinstance(ev.get("sha256"), str)
                    or type(ev.get("bytes")) is not int
                ):
                    raise EvidenceTransferError("invalid_artifact_metadata")
                self.register(
                    ev["artifactId"],
                    receipt["device_id"],
                    receipt["command_id"],
                    ev["bytes"],
                    ev["sha256"],
                    committed_ms,
                )

    def _sign(self, payload: dict[str, Any]) -> str:
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self._secret, blob, hashlib.sha256).hexdigest()

    @_catalog
    def register(
        self,
        artifact_id: str,
        device_id: str,
        command_id: str,
        size: int,
        digest: str,
        committed_ms: int,
    ) -> str:
        if (
            not SHA256.fullmatch(digest)
            or type(size) is not int
            or not 0 <= size <= MAX_ARTIFACT_BYTES
        ):
            raise EvidenceTransferError("invalid_artifact_metadata")
        existing = self._artifacts.get(artifact_id)
        if not existing and any(
            item["artifactId"] == artifact_id for item in self._deletion_proofs
        ):
            return ""
        pending = self._endpoint_reclaims.get(artifact_id)
        if pending and (pending["device_id"], pending["command_id"], pending["sha256"]) != (
            device_id,
            command_id,
            digest,
        ):
            raise EvidenceTransferError("evidence_identity_conflict")
        if pending and pending.get("bytes", size) != size:
            raise EvidenceTransferError("evidence_identity_conflict")
        if existing is not None:
            if (
                existing["device_id"],
                existing["command_id"],
                existing["sha256"],
                existing["bytes"],
            ) != (device_id, command_id, digest, size):
                raise EvidenceTransferError("evidence_identity_conflict")
            return str(existing["handoff_token"])
        if (
            not pending
            and len(self._artifacts.keys() | self._endpoint_reclaims.keys()) >= self._max_artifacts
        ) or self._used_bytes + size > self._max_bytes:
            raise EvidenceTransferError("evidence_catalog_full")
        token = self._sign(
            {
                "artifactId": artifact_id,
                "device": device_id,
                "command": command_id,
                "sha256": digest,
                "committedMs": committed_ms,
            }
        )
        self._artifacts[artifact_id] = {
            "artifact_id": artifact_id,
            "device_id": device_id,
            "command_id": command_id,
            "bytes": size,
            "sha256": digest,
            "committed_ms": committed_ms,
            "handoff_token": token,
            "handoff_confirmed": False,
            "downloads": {},
            "legal_hold": False,
            "state": "registered",
        }
        if pending:
            pending["bytes"] = size
            self._artifacts[artifact_id]["state"] = pending["status"]
        self._used_bytes += size
        self._save_catalog()
        return token

    @_catalog
    def mark_downloaded(self, artifact_id, principal, download_id=None):
        record = self._artifacts.get(artifact_id)
        if not record or not principal or artifact_id in self._endpoint_reclaims:
            return False
        if download_id is None:
            download_id = uuid.uuid4().hex
        if not DOWNLOAD_ID.fullmatch(download_id):
            return False
        downloads = record["downloads"]
        if download_id in downloads:
            return downloads[download_id]["principal"] == principal
        if len(downloads) >= MAX_DOWNLOADS_PER_ARTIFACT:
            raise EvidenceTransferError("evidence_download_log_full")
        downloads[download_id] = {"principal": principal, "confirmed": False}
        self._sync_handoffs(record)
        self._save_catalog()
        return True

    @_catalog
    def confirm_handoff(self, artifact_id: str, principal: str, download_id: str | None = None) -> bool:
        record = self._artifacts.get(artifact_id)
        if not record or artifact_id in self._endpoint_reclaims:
            return False
        own = {k: v for k, v in record["downloads"].items() if v["principal"] == principal}
        if download_id is None:
            # 无 ID 的旧请求仅在唯一副本时兼容，避免重试时误确认另一次下载。
            if len(own) != 1:
                return False
            download_id = next(iter(own))
        if download_id not in own:
            return False
        if own[download_id]["confirmed"]:
            return True
        own[download_id]["confirmed"] = True
        self._sync_handoffs(record)
        self._save_catalog()
        return True

    @_catalog
    def custody_views(self, device_id: str, principal: str) -> dict:
        # 同一目录版本内计算整体交接和个人待办；公开签名清单不含下载 ID。
        return {
            aid: {
                "commandId": r["command_id"], "state": r["state"], "legalHold": r["legal_hold"],
                "handoffConfirmed": r["handoff_confirmed"],
                "pendingDownloadIds": [
                    key for key, row in r["downloads"].items()
                    if row["principal"] == principal and not row["confirmed"]
                    and aid not in self._endpoint_reclaims
                ],
            }
            for aid, r in self._artifacts.items() if r["device_id"] == device_id
        }

    @_catalog
    def belongs_to(self, artifact_id: str, device_id: str) -> bool:
        record = self._artifacts.get(artifact_id)
        return bool(record and record["device_id"] == device_id)

    @_catalog
    def set_legal_hold(self, artifact_id: str, hold: bool) -> bool:
        record = self._artifacts.get(artifact_id)
        if record is None:
            return False
        if hold and artifact_id in self._endpoint_reclaims:
            if self._endpoint_reclaims[artifact_id].get("requestId"):
                raise EvidenceTransferError("endpoint_deletion_already_claimed")
            del self._endpoint_reclaims[artifact_id]
            record["state"] = (
                "handed_off"
                if record.get("handoff_confirmed")
                else "downloaded"
                if record["downloads"]
                else "registered"
            )
        record["legal_hold"] = hold
        self._save_catalog()
        return True

    @_catalog
    def is_held(self, artifact_id: str) -> bool:
        record = self._artifacts.get(artifact_id)
        return bool(record and record["legal_hold"])

    @_catalog
    def held_artifacts(self) -> set[str]:
        return {aid for aid, rec in self._artifacts.items() if rec["legal_hold"]}

    @_catalog
    def held_devices(self) -> set[str]:
        # P1-12：保全令覆盖的设备，其遥测观测留存须例外排除（案件保全例外）。
        return {rec["device_id"] for rec in self._artifacts.values() if rec["legal_hold"]}

    @_catalog
    def reclaim_expired(self, now_ms):
        added = []
        for aid, r in self._artifacts.items():
            if (
                r["legal_hold"]
                or aid in self._endpoint_reclaims
                or now_ms < r["committed_ms"] + EVIDENCE_RETENTION_MS
            ):
                continue
            r["state"] = "pending_endpoint_delete"
            pending = {
                k: r[k] for k in ("artifact_id", "device_id", "command_id", "sha256", "bytes")
            }
            pending.update(status=r["state"], requestedAtMs=now_ms)
            self._endpoint_reclaims[aid] = pending
            added.append(dict(pending))
        if added:
            self._save_catalog()
        return added

    @_catalog
    def deletion_proofs(self, devices=None):
        return [dict(p) for p in self._deletion_proofs if devices is None or p["device"] in devices]

    @_catalog
    def pending_endpoint_reclaims(self):
        return [dict(r) for r in self._endpoint_reclaims.values()]

    @_catalog
    def missing_reclaims(self):
        """旧待回收项可能已有长度却没有可信档案。缺档只能补登，不能直接领取。"""
        return [
            (item["device_id"], item["command_id"])
            for aid, item in self._endpoint_reclaims.items()
            if aid not in self._artifacts
        ]

    @_catalog
    def claim(self, aid, device, now_ms):
        claim = self._claim(aid, device, now_ms)
        if claim:
            self._save_catalog()
        return claim

    @_catalog
    def claim_batch(self, devices, now_ms, limit):
        """在同一目录锁内选择并持久化，每设备只为实际领取成功的项占用名额。"""
        available = set(devices)
        claims = []
        for item in sorted(self._endpoint_reclaims.values(), key=lambda r: r.get("retryAtMs", 0)):
            if not available or len(claims) >= limit:
                break
            device = item["device_id"]
            if device in available:
                claim = self._claim(item["artifact_id"], device, now_ms)
                if claim:
                    claims.append(claim)
                    available.remove(device)
        if claims:
            self._save_catalog()
        return claims

    def _claim(self, aid, device, now_ms):
        item = self._endpoint_reclaims.get(aid)
        r = self._artifacts.get(aid)
        if (
            not r
            or not item
            or r["legal_hold"]
            or device != r["device_id"]
            or item["device_id"] != device
            or item.get("bytes", r["bytes"]) != r["bytes"]
            or now_ms < r["committed_ms"] + EVIDENCE_RETENTION_MS
            or item["command_id"] != r["command_id"]
            or item["sha256"] != r["sha256"]
            or now_ms < item.get("retryAtMs", 0)
        ):
            return None
        item.update(
            requestId="expire-" + uuid.uuid4().hex, retryAtMs=now_ms + 60_000, bytes=r["bytes"]
        )
        item["status"] = r["state"] = "endpoint_removal_unverified"
        return dict(item)

    @_catalog
    def confirm_endpoint_removal(self, reply, now_ms):
        aid = reply.get("artifactId")
        pending = self._endpoint_reclaims.get(aid) if isinstance(aid, str) else None
        if not pending or not pending.get("requestId"):
            return False
        expected = {
            "op": "RECLAIM_EVIDENCE",
            "ok": True,
            "readbackVerified": True,
            "detail": "ARTIFACT_REMOVAL_VERIFIED",
            "requestId": pending["requestId"],
            "deviceId": pending["device_id"],
            "collectCommandId": pending["command_id"],
            "sha256": pending["sha256"],
            "bytes": pending["bytes"],
        }
        if any(type(reply.get(k)) is not type(v) or reply[k] != v for k, v in expected.items()):
            return False
        payload = {
            "artifactId": aid,
            "sha256": pending["sha256"],
            "bytes": pending["bytes"],
            "device": pending["device_id"],
            "command": pending["command_id"],
            "requestId": pending["requestId"],
            "requestedAtMs": pending["requestedAtMs"],
            "deletedAtMs": now_ms,
            "reason": "retention_expired",
            "readback": expected["detail"],
        }
        self._deletion_proofs = self._deletion_proofs[-1023:] + [
            {**payload, "signature": self._sign(payload)}
        ]
        self._used_bytes -= self._artifacts.pop(aid)["bytes"]
        del self._endpoint_reclaims[aid]
        self._save_catalog()
        return True

    @_catalog
    def space_warning(self, devices: frozenset[str] | None = None) -> dict[str, Any]:
        # 与清单使用同样的设备范围。只暴露静态上限和本范围内的占用及预警。
        records = self._visible_records(devices)
        used = sum(int(r["bytes"]) for r in records)
        return {
            "used_bytes": used,
            "max_bytes": self._max_bytes,
            "artifacts": len(records),
            "max_artifacts": self._max_artifacts,
            "warning": (
                used >= self._max_bytes * SPACE_WARN_RATIO
                or len(records) >= self._max_artifacts * SPACE_WARN_RATIO
            ),
        }

    def _visible_records(self, devices: frozenset[str] | None) -> list[dict[str, Any]]:
        return [r for r in self._artifacts.values() if devices is None or r["device_id"] in devices]

    @_catalog
    def signed_manifest(self, devices: frozenset[str] | None = None) -> dict[str, Any]:
        # F1：按授权设备集过滤后再签名（过滤改变 payload，必须重新签名而非裁剪已签名清单）。
        records = self._visible_records(devices)
        entries = [
            {
                "artifactId": r["artifact_id"],
                "device": r["device_id"],
                "sha256": r["sha256"],
                "bytes": r["bytes"],
                "committedMs": r["committed_ms"],
                "commandId": r["command_id"],
                "state": r["state"],
                "legalHold": r["legal_hold"],
                "handoffConfirmed": r["handoff_confirmed"],
            }
            for r in records
        ]
        payload = {"artifacts": entries, "usedBytes": sum(int(r["bytes"]) for r in records)}
        return {**payload, "signature": self._sign(payload)}
