"""OpenHarmony EDR Probe TCP NDJSON server & device session store (Section 5)."""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import re
import ssl
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic_ns, time_ns
from typing import Any

from app.adapters.ohos_probe import event_clock
from app.adapters.ohos_probe.agent_review import AgentReviews
from app.adapters.ohos_probe.command import (
    IOC_UPDATE_ALLOWED_KEYS,
    ProbeCommandValidationError,
    build_command_frame,
    verify_uplink_device,
)
from app.adapters.ohos_probe.command_contract import negotiate, preflight
from app.adapters.ohos_probe.coverage import epoch_ms
from app.adapters.ohos_probe.evidence_transfer import EvidenceTransferError, EvidenceTransfers
from app.adapters.ohos_probe.observations import (
    OBSERVATION_EVENTS,
    earlier_inventory_scan,
    inventory_delivery_health,
    queued_inventory_deadline,
    sweep_retention,
    valid_inventory_scan,
)
from app.adapters.ohos_probe.protocol import (
    MAX_FRAME_BYTES,
    MAX_SPOOLED_FRAME_BYTES,
    MTLS_READY_FRAME,
    TLS_READY_FRAME,
    NDJSONStreamParser,
    decode_replay,
    is_delivery_id,
    wire_version_ok,
)
from app.adapters.ohos_probe.receipt_validation import assess_receipt
from app.adapters.ohos_probe.translator import (
    TranslatedProbeEvent,
    normalized_boot_id,
    translate_security_event,
)
from app.core.config import get_settings, is_mock_tool_mode
from app.core.probe_access import probe_access_policy

logger = logging.getLogger(__name__)
_FIXTURE_EVENT_LIMIT = 256
_FIXTURE_KEY_LIMIT = 4096
_COMMAND_CACHE_LIMIT = 1024
_RECEIPT_CACHE_LIMIT = 1024


def _peer_is_loopback(peer: str | None) -> bool:
    if not peer:
        return True
    host = peer
    if host.startswith("["):
        end = host.find("]")
        host = host[1:end] if end > 1 else host
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host in {"127.0.0.1", "::1", "localhost"}


def _absorb_device_registry(parsed: Any, found: dict[str, str]) -> None:
    if not isinstance(parsed, dict):
        return
    source = parsed.get("devices") if isinstance(parsed.get("devices"), dict) else parsed
    if not isinstance(source, dict):
        return
    for key, value in source.items():
        if key == "devices":
            continue
        device_id = str(key).strip()
        secret = value.strip() if isinstance(value, str) else ""
        if device_id and secret:
            found[device_id] = secret


def load_device_registry() -> dict[str, str]:
    """deviceId -> device secret. The secret is never accepted from the TCP stream."""
    found: dict[str, str] = {}
    inline = os.environ.get("OHOS_PROBE_DEVICES") or ""
    if inline.strip():
        try:
            _absorb_device_registry(json.loads(inline), found)
        except json.JSONDecodeError:
            logger.warning("OHOS_PROBE_DEVICES is not valid JSON")
    path = (os.environ.get("OHOS_PROBE_DEVICE_REGISTRY") or "").strip()
    if path:
        try:
            _absorb_device_registry(json.loads(Path(path).read_text(encoding="utf-8")), found)
        except (OSError, json.JSONDecodeError):
            logger.warning("OHOS_PROBE_DEVICE_REGISTRY is unreadable: %s", path)
    return found


def _bind_host_is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "::1", "localhost"}


@dataclass(frozen=True)
class ProbeTlsConfig:
    mode: str = "tls"
    certificate: str = ""
    private_key: str = ""
    client_ca: str = ""

    def create_context(self, host: str) -> ssl.SSLContext | None:
        if self.mode == "loopback-plain":
            if not _bind_host_is_loopback(host) or self.certificate or self.private_key or self.client_ca:
                raise ValueError("loopback-plain requires a loopback bind and empty TLS credentials")
            return None
        if self.mode not in {"tls", "mtls"}:
            raise ValueError("OHOS_PROBE_TLS_MODE must be tls, mtls or loopback-plain")
        if not self.certificate or not self.private_key:
            raise ValueError("OHOS_PROBE_TLS_CERT and OHOS_PROBE_TLS_KEY are required")
        if (self.mode == "mtls") != bool(self.client_ca):
            raise ValueError("OHOS_PROBE_TLS_CLIENT_CA is required exactly in mtls mode")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
        context.num_tickets = 1
        context.load_cert_chain(self.certificate, self.private_key, password=lambda: "")
        if self.mode == "mtls":
            context.load_verify_locations(cafile=self.client_ca)
            context.verify_mode = ssl.CERT_REQUIRED
        return context


# A3: periodic fleet observations are projected to session state, not alerts.
_OBSERVATION_MAX_ENTRIES = 512


def _bound_observation(payload: dict[str, Any]) -> dict[str, Any]:
    """Cap list-valued fields so a malicious/buggy probe cannot exhaust memory."""
    bounded: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(value, list):
            bounded[key] = value[:_OBSERVATION_MAX_ENTRIES]
        elif isinstance(value, dict):
            bounded[key] = _bound_observation(value)
        else:
            bounded[key] = value
    return bounded


@dataclass
class DeviceSessionRecord:
    """Tracked state for one probe device session (Section 5)."""

    device_id: str
    connected: bool = False
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    os_version: str = ""
    probe_build_version: str = ""
    kernel_version: str = ""
    uptime_sec: int = 0
    ioc_version: str = ""
    ioc_trust_state: str = ""
    schema_version: str = "1.0"
    stats_json: dict[str, Any] = field(default_factory=dict)
    # Heartbeat droppedQueueFull counts event-bus drops, not TCP send-queue loss.
    event_bus_dropped_total: int = 0
    event_bus_dropped_increase: int = 0
    peer_address: str | None = None
    disposition_json: dict[str, Any] = field(default_factory=dict)
    boot_id: str = ""
    collection_coverage: dict[str, Any] = field(default_factory=dict)
    collection_coverage_received_at_ms: int | None = None
    heartbeat_received_at: datetime | None = None
    process_observer_id: str = ""
    # 仅当前连接内有效，禁止从磁盘还原此信任状态。
    routing_authenticated: bool = False
    retired_instances: list[tuple[str, str]] = field(default_factory=list)
    last_inventory_scan_id: str = ""
    inventory_queue_deadline_ms: int = 0
    inventory_diagnostics: dict[str, Any] = field(default_factory=dict)
    rule_only_total: int = 0
    alert_ingest_samples: list[event_clock.Sample] = field(default_factory=list)
    alert_ingest_clock_invalid: int = 0

    @property
    def command_status(self) -> str:
        command = self.disposition_json.get("lastCommandId")
        if not isinstance(command, str) or not command.strip():
            return "none" if command == "" else "unknown"
        success = self.disposition_json.get("lastAllSucceeded")
        return "succeeded" if success is True else "failed" if success is False else "unknown"

    def alert_ingest_status(self) -> dict[str, Any]:
        return event_clock.status(
            self.alert_ingest_samples, self.alert_ingest_clock_invalid, self.rule_only_total
        )

    # A3: P2 periodic observations (software inventory / network environment).
    software_inventory_json: dict[str, Any] = field(default_factory=dict)
    net_snapshot_json: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "connected": self.connected,
            "last_seen_at": self.last_seen_at.isoformat(),
            "os_version": self.os_version,
            "probe_build_version": self.probe_build_version,
            "kernel_version": self.kernel_version,
            "uptime_sec": self.uptime_sec,
            "ioc_version": self.ioc_version,
            "ioc_trust_state": self.ioc_trust_state,
            "schema_version": self.schema_version,
            "stats_json": dict(self.stats_json),
            "peer_address": self.peer_address,
            "disposition_json": dict(self.disposition_json),
            "boot_id": self.boot_id,
            "process_observer_id": self.process_observer_id,
            "collection_coverage": dict(self.collection_coverage),
            "collection_coverage_received_at_ms": self.collection_coverage_received_at_ms,
            "alert_ingest_samples": [asdict(s) for s in self.alert_ingest_samples],
            "rule_only_total": self.rule_only_total,
            "alert_ingest_clock_invalid": self.alert_ingest_clock_invalid,
            "software_inventory": dict(self.software_inventory_json),
            "net_snapshot": dict(self.net_snapshot_json),
        }


# 只保留有限个已退出的实例。切换启动时整次启动退出，进程重启只撤销旧观察者。
_RETIRED_INSTANCES = 16


def _counter(value: Any) -> int:
    return value if type(value) is int and 0 <= value < 2**63 else 0


def _primary_gateway(coverage: dict[str, Any]) -> dict[str, Any]:
    uplink = coverage.get("uplink")
    gateway = uplink.get("primaryGateway") if isinstance(uplink, dict) else None
    return gateway if isinstance(gateway, dict) else {}


def _gateway_heartbeat_late(
    session: DeviceSessionRecord, boot: str, observer: str, coverage: dict[str, Any]
) -> bool:
    # 第一个水位按内核启动实例排序，不依赖网关进程寿命。旧网关没有这个扩展。
    same_boot = session.boot_id == boot
    prior = _primary_gateway(session.collection_coverage)
    floor = _counter(prior.get("sampledBootUs")) if same_boot else 0
    if "primaryGateway" not in coverage.get("uplink", {}):
        return bool(floor)
    gateway = _primary_gateway(coverage)
    live = gateway.get("observerLive")
    if type(live) is not bool or (
        "sa" in gateway and (type(gateway["sa"]) is not int or gateway["sa"] != 3597)
    ):
        return True
    if live and not observer:
        return True
    if not floor and "sampledBootUs" not in gateway and "instance" not in gateway:
        return False
    instance = gateway.get("instance")
    if (
        gateway.get("sa") != 3597 or not isinstance(instance, str) or not 1 <= len(instance) <= 31
        or _counter(gateway.get("sampledBootUs")) <= floor
    ):
        return True
    return live and (
        observer == instance
        or not _counter(coverage.get("sourceHealth", {}).get("sampledSteadyMs"))
    )


def _transport_only(session: DeviceSessionRecord, boot: str, uplink: dict[str, Any]) -> None:
    # 只有内核换代才能在缺少采集快照时作废旧启动。旧版降级帧顶层的观察者其实是网关。
    if boot and boot != session.boot_id:
        if session.boot_id:
            session.retired_instances.append((session.boot_id, ""))
            del session.retired_instances[:-_RETIRED_INSTANCES]
        session.boot_id = boot
        session.process_observer_id = ""
        session.collection_coverage = {}
        session.collection_coverage_received_at_ms = None
        session.ioc_version = session.ioc_trust_state = session.last_inventory_scan_id = ""
        session.inventory_queue_deadline_ms = 0
        session.inventory_diagnostics = {}
        session.stats_json = {}
        session.event_bus_dropped_total = session.event_bus_dropped_increase = 0
        session.disposition_json = {}
    # 保留最后一次真实采样的时钟、来源和历史结果，不续期读回、不授予新执行资格。
    session.collection_coverage = {**session.collection_coverage, "uplink": uplink}
    session.heartbeat_received_at = None
    session.routing_authenticated = False
    previous = session.disposition_json
    history = ("lastCommandId", "lastCommandMs", "lastAllSucceeded", "lastOperator")
    session.disposition_json = {
        **{k: previous[k] for k in history if k in previous},
        "socConnected": True,
        "operationCapabilities": {
            "commandRouting": {"version": 1, "mode": "single_plane", "operations": []}
        },
    }


def _heartbeat_is_late(
    session: DeviceSessionRecord, boot: str, observer: str, coverage: dict[str, Any], now_ms: int
) -> bool:
    old = session.collection_coverage
    retired = session.retired_instances
    if boot and ((boot, "") in retired or (boot, observer) in retired):
        return True
    if session.boot_id and not boot:
        return True
    if session.boot_id != boot:
        return False
    if session.process_observer_id and not observer:
        return True
    if session.process_observer_id != observer:
        return False
    old_tick = _counter(old.get("sourceHealth", {}).get("sampledSteadyMs"))
    if boot and observer and old_tick:
        # 有单调基线后，缺失或非法的顺序字段也不能绕过检查。
        return _counter(coverage.get("sourceHealth", {}).get("sampledSteadyMs")) <= old_tick
    # 旧版没有单调样本。沿用目录采样时刻，并允许异常未来时间被校正。
    previous = _counter(old.get("fileWatch", {}).get("sampledAtMs"))
    current = _counter(coverage.get("fileWatch", {}).get("sampledAtMs"))
    return 0 < current < previous <= now_ms + 60_000


@dataclass
class DeviceTimelineEntry:
    """Device timeline record for SYSTEM_CONTROL / COMMAND_EXECUTED and session lifecycle."""

    device_id: str
    timestamp: datetime
    kind: str
    summary: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class InFlightCommandRecord:
    """A COMMAND sent to a probe awaiting COMMAND_RECEIPT."""

    command_id: str
    device_id: str
    event_id: str | None
    action_ids: list[str]
    command_payload: dict[str, Any]
    previous_ioc_update: dict[str, Any] | None = None
    sent_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    receipt_received: bool = False
    verified: bool = False
    terminal: bool = False
    verification_reason: str | None = None


def _archive_receipt_result(result: dict[str, Any]) -> dict[str, Any]:
    code = result.get("errCode", result.get("err_code", 0))
    archived = {
        "op": str(result.get("op") or ""),
        "success": result.get("success") is True,
        "err_code": code if type(code) is int else 0,
        "readback_verified": result.get("readbackVerified", result.get("readback_verified")) is True,
        "detail": str(result.get("detail") or ""),
    }
    for key in ("rollbackSupported", "killVerified"):
        value = result.get(key)
        if isinstance(value, bool):
            archived[key] = value
    for key in ("execution_status", "verification_reason", "targetDigest"):
        value = result.get(key)
        if isinstance(value, str) and len(value) <= 128:
            archived[key] = value

    evidence = result.get("evidence")
    if isinstance(evidence, dict):
        fields: dict[str, Any] = {
            key: evidence[key]
            for key in ("artifactId", "quarantineId", "kind", "sha256", "scope", "targetLeaf",
                        "stagingId", "sourceTag", "copyDev", "copyIno")
            if isinstance(evidence.get(key), str) and len(evidence[key]) <= 64
        }
        for key in ("pid", "startTicks", "execGen", "bytes"):
            value = evidence.get(key)
            if type(value) is int and 0 <= value < 2**63:
                fields[key] = value
        if isinstance(evidence.get("partial"), bool):
            fields["partial"] = evidence["partial"]
        if archived["op"] == "UPDATE_WATCH_DIRS":
            from .watch_readback import valid_version

            if evidence.get("mode") in ("ADD", "REMOVE"):
                fields["mode"] = evidence["mode"]
            if valid_version(evidence.get("rootVersion")):
                fields["rootVersion"] = evidence["rootVersion"]
            for key in ("expectedPresent", "actualPresent"):
                if type(evidence.get(key)) is bool:
                    fields[key] = evidence[key]
            for key in ("checkedAtMs", "rootCount"):
                if type(evidence.get(key)) is int and 0 <= evidence[key] < 2**63:
                    fields[key] = evidence[key]
        if archived["op"] == "UPDATE_IOC_RULES":
            version = evidence.get("iocVersion")
            if isinstance(version, str) and 0 < len(version) <= 128 and version.isprintable():
                fields["iocVersion"] = version
        if evidence.get("scope") == "inbox_staged":
            fields["originalObjectVerified"] = False
        if fields:
            archived["evidence"] = fields
    return archived


@dataclass
class CommandReceiptRecord:
    """Persisted COMMAND_RECEIPT details (Section 5)."""

    command_id: str
    device_id: str
    timestamp_ms: int
    all_succeeded: bool
    results: list[dict[str, Any]]
    event_id: str | None = None
    orphan: bool = False
    verified: bool = False
    verification_reason: str = ""
    execution_status: str = ""
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "command_id": self.command_id,
            "device_id": self.device_id,
            "timestamp_ms": self.timestamp_ms,
            "all_succeeded": self.all_succeeded,
            "results": [_archive_receipt_result(result) for result in self.results],
            "event_id": self.event_id,
            "orphan": self.orphan,
            "verified": self.verified,
            "verification_reason": self.verification_reason,
            "execution_status": self.execution_status or ("confirmed" if self.verified else "unknown"),
            "received_at": self.received_at.isoformat(),
        }


EventIngestCallback = Callable[[TranslatedProbeEvent], Awaitable[bool | None]]
ReceiptProcessedCallback = Callable[[CommandReceiptRecord, InFlightCommandRecord | None], Awaitable[bool | None]]
DurableReceiptCallback = Callable[[CommandReceiptRecord, InFlightCommandRecord | None, str], Awaitable[bool | None]]
ObservationCallback = Callable[[dict[str, Any], str], Awaitable[str]]
InventorySyncCallback = Callable[[str, str, str], Awaitable[dict]]
NetworkSyncCallback = Callable[[str, str, str], Awaitable[str]]
ApprovedReceiptCallback = Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]]


class OhosProbeSessionManager:
    """In-memory and callback-wired session, idempotency, command, and receipt coordinator."""

    def __init__(self, *, state_path: str | None = None) -> None:
        self._state_path = state_path if state_path is not None else (os.environ.get("OHOS_PROBE_STATE_PATH") or None)
        self._sessions: dict[str, DeviceSessionRecord] = {}
        self._writers: dict[str, asyncio.StreamWriter] = {}
        self._conn_tokens: dict[str, str] = {}
        self._token_device: dict[str, str] = {}
        self._agent_reviews = AgentReviews()
        self._seen_keys: OrderedDict[str, None] = OrderedDict()
        self._seen_events: dict[str, TranslatedProbeEvent] = {}
        self._device_timelines: dict[str, list[DeviceTimelineEntry]] = {}
        self._in_flight_by_command: dict[str, InFlightCommandRecord] = {}
        self._in_flight_by_event: dict[str, str] = {}  # event_id -> command_id
        self._receipts_by_command: OrderedDict[str, CommandReceiptRecord] = OrderedDict()
        self._receipt_history: deque[CommandReceiptRecord] = deque(maxlen=_RECEIPT_CACHE_LIMIT)
        self._memory_candidates: list[dict[str, Any]] = []
        self._action_params: dict[str, dict[str, Any]] = {}
        self._ioc_dirty: set[str] = set()
        self._ioc_revision: dict[str, int] = {}
        self._ioc_commands: dict[str, str] = {}
        self.on_ioc_version: Callable[[str, str], Awaitable[None]] | None = None
        self.on_session_event: Callable[[str, str, bool], Awaitable[None]] | None = None
        self._device_ioc_state: dict[str, dict[str, Any]] = {}
        # P0-04：四态基线。_device_ioc_state 是"计划/期望"文档（组装基线，发包累积）；
        # 已发未确认、已确认（读回一致才推进）、漂移分别记录，计划不得冒充已确认。
        self._device_ioc_sent: dict[str, dict[str, Any]] = {}
        self._device_ioc_confirmed: dict[str, dict[str, Any]] = {}
        self._device_ioc_drift: dict[str, dict[str, Any]] = {}
        self._on_event_ingest: EventIngestCallback | None = None
        self._durable_events = False
        self._on_receipt_processed: ReceiptProcessedCallback | None = None
        self._on_durable_receipt: DurableReceiptCallback | None = None
        self._on_observation: ObservationCallback | None = None
        self._on_inventory_sync: InventorySyncCallback | None = None
        self._on_network_sync: NetworkSyncCallback | None = None
        self._on_approved_receipt: ApprovedReceiptCallback | None = None
        self._lock = asyncio.Lock()
        # F3：证据目录随主状态目录落盘（独立文件），重启保留保全/交接/登记。
        ledger_path = (self._state_path + ".evidence-ledger") if self._state_path else None
        self._evidence_transfers = EvidenceTransfers(
            ledger_state_path=ledger_path, authorize=self._authorize_transfer
        )
        # P1-11：心跳/连接变更只标脏，按间隔合并批写，避免每心跳全量序列化 O(N²) 写放大；
        # 关键状态（IOC/命令/回执）仍即时落盘。单写者文件锁防多实例并发覆盖。
        self._state_dirty = False
        self._last_persist_ms = 0
        self._persist_interval_ms = 5000
        self._persist_writes = 0
        self._registry_version = 0
        self._load_state()

    def remember_action_params(self, action_id: str, params: dict[str, Any]) -> None:
        self._action_params[action_id] = dict(params)

    def get_action_params(self, action_id: str) -> dict[str, Any]:
        return dict(self._action_params.get(action_id) or {})

    def set_event_ingest_callback(
        self, callback: EventIngestCallback | None, *, durable: bool = False
    ) -> None:
        self._on_event_ingest = callback
        self._durable_events = durable
        if durable:
            self._seen_keys.clear()
            self._seen_events.clear()
            self._device_timelines.clear()
            self._memory_candidates.clear()

    def set_receipt_processed_callback(self, callback: ReceiptProcessedCallback | None) -> None:
        self._on_receipt_processed = callback

    def set_durable_receipt_callback(self, callback: DurableReceiptCallback | None) -> None:
        self._on_durable_receipt = callback

    def set_observation_callbacks(
        self, persist: ObservationCallback, sync: InventorySyncCallback,
        network: NetworkSyncCallback | None = None,
    ) -> None:
        self._on_network_sync = network
        self._on_observation = persist
        self._on_inventory_sync = sync

    def set_approved_receipt_callback(self, callback: ApprovedReceiptCallback) -> None:
        self._on_approved_receipt = callback

    def writable_connection(self, device_id: str) -> asyncio.StreamWriter | None:
        writer = self._writers.get(device_id)
        if writer is None or writer.is_closing() or writer.get_extra_info("ssl_object") is None:
            return None
        return writer

    def writable_device_ids(self) -> list[str]:
        return [device_id for device_id in self._writers if self.writable_connection(device_id) is not None]

    def device_ioc_state(self, device_id: str) -> dict[str, Any] | None:
        return deepcopy(self._device_ioc_state.get(device_id))

    def remember_device_ioc_state(self, device_id: str, document: dict[str, Any]) -> None:
        self._ioc_dirty.add(device_id)
        self._device_ioc_state[device_id] = deepcopy(document)
        self._persist_locked()

    def record_ioc_sent(self, device_id: str, document: dict[str, Any], command_id: str = "") -> None:
        """P0-04：发包累积"计划/期望"文档并记"已发"；不得当作已确认基线。"""
        self._ioc_dirty.add(device_id)
        self._ioc_commands[device_id] = command_id
        self._device_ioc_state[device_id] = deepcopy(document)
        self._device_ioc_sent[device_id] = deepcopy(document)
        self._device_ioc_drift.pop(device_id, None)
        self._persist_locked()

    def confirm_ioc_sent(self, device_id: str, readback_version: str | None) -> str:
        """收到读回后推进确认版本：缺版本/身份不可确认；版本一致才 confirmed，不一致记 drifted。"""
        sent = self._device_ioc_sent.get(device_id)
        if sent is None:
            return "none"
        sent_version = str(sent.get("version") or "")
        readback = str(readback_version or "").strip()
        # P0-04：缺读回版本或 sent 无版本 → 不可确认（保持 sent，等待真实读回），
        # 不得仅凭调用确认辅助函数就推进 confirmed。
        if not readback or not sent_version:
            return "unverified"
        self._ioc_dirty.add(device_id)
        if readback != sent_version:
            self._device_ioc_drift[device_id] = {
                "sent": sent,
                "readback_version": readback,
            }
            self._persist_locked()
            return "drifted"
        self._ioc_commands.pop(device_id, None)
        self._device_ioc_confirmed[device_id] = sent
        self._device_ioc_sent.pop(device_id, None)
        self._device_ioc_drift.pop(device_id, None)
        self._persist_locked()
        return "confirmed"

    def device_ioc_baseline(self, device_id: str) -> dict[str, Any]:
        """四态视图：plan(计划/期望)/sent(已发未确认)/confirmed(读回一致)/drifted。"""
        plan = self._device_ioc_state.get(device_id)
        confirmed = self._device_ioc_confirmed.get(device_id)
        sent = self._device_ioc_sent.get(device_id)
        drift = self._device_ioc_drift.get(device_id)
        if drift is not None:
            state = "drifted"
        elif sent is not None:
            state = "sent"
        elif confirmed is not None:
            state = "confirmed"
        else:
            state = "none"
        return {
            "state": state,
            "plan": plan,
            "confirmed": confirmed,
            "sent": sent,
            "drifted": drift,
            "confirmed_version": str((confirmed or {}).get("version") or "") if confirmed else "",
        }

    def reset(self) -> None:
        """Reset all in-memory state (useful for deterministic unit tests)."""
        self._agent_reviews.reset()
        self._sessions.clear()
        self._writers.clear()
        self._conn_tokens.clear()
        self._token_device.clear()
        self._seen_keys.clear()
        self._seen_events.clear()
        self._device_timelines.clear()
        self._in_flight_by_command.clear()
        self._in_flight_by_event.clear()
        self._receipts_by_command.clear()
        self._receipt_history.clear()
        self._memory_candidates.clear()
        self._ioc_commands.clear()
        self._ioc_revision.clear()
        self._ioc_dirty.clear()
        self._device_ioc_state.clear()
        self._device_ioc_sent.clear()
        self._device_ioc_confirmed.clear()
        self._device_ioc_drift.clear()

    def disposition_failures(self) -> list[dict[str, Any]]:
        """Devices whose latest heartbeat says the last command did not fully succeed."""
        failed: list[dict[str, Any]] = []
        for device_id in sorted(self._sessions):
            session = self._sessions[device_id]
            disposition = session.disposition_json
            if session.command_status == "failed":
                failed.append(
                    {
                        "device_id": device_id,
                        "connected": session.connected,
                        "disposition": dict(disposition),
                    }
                )
        return failed

    def list_sessions(self) -> list[DeviceSessionRecord]:
        return [
            self._sessions[k]
            for k in sorted(self._sessions.keys())
        ]

    def get_session(self, device_id: str) -> DeviceSessionRecord | None:
        return self._sessions.get(device_id)

    def get_device_timeline(self, device_id: str) -> list[DeviceTimelineEntry]:
        return list(self._device_timelines.get(device_id, []))

    def get_ingested_events(self, *, device_id: str | None = None) -> list[TranslatedProbeEvent]:
        events = [
            ev
            for ev in self._seen_events.values()
            if not ev.timeline_only and ev.event is not None
        ]
        if device_id is not None:
            events = [ev for ev in events if ev.device_id == device_id]
        return events

    def all_security_events(self) -> list[Any]:
        return [
            ev.event
            for ev in self._seen_events.values()
            if not ev.timeline_only and ev.event is not None
        ]

    def get_memory_candidates(self) -> list[dict[str, Any]]:
        return list(self._memory_candidates)

    def get_receipt(self, command_id: str) -> CommandReceiptRecord | None:
        return self._receipts_by_command.get(command_id)

    def get_receipts_for_event(self, event_id: str) -> list[CommandReceiptRecord]:
        return [receipt for receipt in self._receipt_history if receipt.event_id == event_id]

    def get_orphan_receipts(self) -> list[CommandReceiptRecord]:
        return [receipt for receipt in self._receipt_history if receipt.orphan]

    def _remember_receipt(self, receipt: CommandReceiptRecord) -> None:
        self._receipts_by_command[receipt.command_id] = receipt
        self._receipts_by_command.move_to_end(receipt.command_id)
        if len(self._receipts_by_command) > _RECEIPT_CACHE_LIMIT:
            self._receipts_by_command.popitem(last=False)
        self._receipt_history.append(receipt)

    def _trim_terminal_commands(self, limit: int) -> None:
        if len(self._in_flight_by_command) <= limit:
            return
        for command_id, record in tuple(self._in_flight_by_command.items()):
            if not record.terminal:
                continue
            del self._in_flight_by_command[command_id]
            if len(self._in_flight_by_command) <= limit:
                break

    def get_in_flight_for_event(self, event_id: str) -> InFlightCommandRecord | None:
        cmd_id = self._in_flight_by_event.get(event_id)
        if not cmd_id:
            return None
        record = self._in_flight_by_command.get(cmd_id)
        if record is not None and not record.receipt_received:
            return record
        return None

    async def register_connection(
        self,
        device_id: str,
        writer: asyncio.StreamWriter | None,
        *,
        conn_token: str,
        peer_address: str | None = None,
    ) -> bool:
        """Bind *writer* only when this device has no live connection.

        A second connection for the same deviceId cannot replace the writer
        until the current one has closed.
        """
        async with self._lock:
            bound_device = self._token_device.get(conn_token)
            if bound_device is not None and bound_device != device_id:
                return False
            prev_token = self._conn_tokens.get(device_id)
            current_writer = self._writers.get(device_id)
            if (
                prev_token is not None
                and prev_token != conn_token
                and current_writer is not None
                and not current_writer.is_closing()
            ):
                return False
            self._token_device[conn_token] = device_id
            self._conn_tokens[device_id] = conn_token
            if writer is not None:
                self._writers[device_id] = writer
            session = self._sessions.get(device_id)
            now = datetime.now(UTC)
            if session is None:
                session = DeviceSessionRecord(
                    device_id=device_id,
                    connected=True,
                    last_seen_at=now,
                    peer_address=peer_address,
                )
                self._sessions[device_id] = session
            else:
                session.connected = True
                session.last_seen_at = now
                if prev_token != conn_token:
                    session.heartbeat_received_at = None
                    session.routing_authenticated = False
                if peer_address:
                    session.peer_address = peer_address
        if self.on_session_event is not None and writer is not None:
            try:
                await asyncio.wait_for(
                    self.on_session_event("connected", device_id, True),
                    timeout=1.0,
                )
            except Exception:
                logger.debug("probe session connect hook failed", exc_info=True)
        return True

    async def mark_disconnected(self, device_id: str, *, conn_token: str) -> None:
        """Mark *device_id* disconnected only if *conn_token* is still the active connection."""
        disconnected = False
        async with self._lock:
            current_token = self._conn_tokens.get(device_id)
            if current_token != conn_token:
                return
            self._writers.pop(device_id, None)
            self._conn_tokens.pop(device_id, None)
            if self._token_device.get(conn_token) == device_id:
                self._token_device.pop(conn_token, None)
            session = self._sessions.get(device_id)
            if session is not None:
                session.connected = False
            self._mark_state_dirty_locked()
            self._maybe_persist_locked(int(datetime.now(UTC).timestamp() * 1000))
            disconnected = True
        if disconnected and self.on_session_event is not None:
            try:
                await asyncio.wait_for(
                    self.on_session_event("disconnected", device_id, False),
                    timeout=1.0,
                )
            except Exception:
                logger.debug("probe session disconnect hook failed", exc_info=True)

    async def release_connection(self, conn_token: str) -> None:
        """Drop every device still bound to this connection."""
        self._evidence_transfers.disconnect(conn_token)
        try:
            async with self._lock:
                device_id = self._token_device.get(conn_token)
            if device_id:
                await self.mark_disconnected(device_id, conn_token=conn_token)
        finally:
            # A reconnect can retire the token before this socket's cleanup starts.
            await self._agent_reviews.disconnect(conn_token)

    async def handle_message(
        self,
        msg: dict[str, Any],
        *,
        writer: asyncio.StreamWriter | None = None,
        conn_token: str = "default",
        replay_envelope: bool = False,
        peer_address: str | None = None,
    ) -> dict[str, Any]:
        """Authenticate and route one parsed NDJSON message."""
        token = os.environ.get("OHOS_PROBE_TOKEN") or ""
        scope = probe_access_policy()
        scoped_device = str(msg.get("deviceId") or "").strip()
        if scope is not None and (not token or scoped_device not in scope.devices):
            return {"status": "rejected", "reason": "unknown_device"}
        if token:
            device_id = str(msg.get("deviceId") or "").strip()
            device_secret = load_device_registry().get(device_id, "")
            if not device_id or not device_secret:
                return {"status": "rejected", "reason": "unknown_device", "device_id": device_id}
            if not verify_uplink_device(msg, token, device_secret):
                return {"status": "rejected", "reason": "bad_mac", "device_id": device_id}
        elif writer is not None and not _peer_is_loopback(peer_address):
            return {"status": "rejected", "reason": "auth_required"}
        msg_type = msg.get("msgType")
        if "deliveryId" in msg and (
            not is_delivery_id(msg["deliveryId"]) or msg_type not in {"SECURITY_EVENT", "COMMAND_RECEIPT"} or
            (writer is not None and writer.get_extra_info("ssl_object") is None)
        ):
            return {"status": "rejected", "reason": "invalid_delivery"}
        if not wire_version_ok(msg):
            return {"status": "rejected", "reason": "unsupported_wire_version"}
        if msg_type == "AGENT_REVIEW":
            if not token or writer is None or replay_envelope:
                return {"status": "rejected", "reason": "auth_required"}

            def current() -> bool:
                session = self._sessions.get(scoped_device)
                if not session or not session.connected or session.heartbeat_received_at is None:
                    return False
                age = datetime.now(UTC) - session.heartbeat_received_at
                return (
                    self._conn_tokens.get(scoped_device) == conn_token
                    and self.writable_connection(scoped_device) is writer
                    and 0 <= age.total_seconds() <= 90
                )

            if msg.get("deviceId") != scoped_device or not current():
                return {"status": "rejected", "reason": "review_session_required"}
            return self._agent_reviews.submit(msg, conn_token, writer, current)
        if msg_type == "EVIDENCE_CHUNK":
            if not token or writer is None or writer.get_extra_info("ssl_object") is None:
                return {"status": "rejected", "reason": "auth_required"}
            return {"status": "accepted" if self._evidence_transfers.accept(msg, conn_token) else "ignored"}
        if msg_type == "HEARTBEAT":
            if replay_envelope:
                return {"status": "rejected", "reason": "invalid_replay"}
            result = await self._handle_heartbeat(
                msg,
                authenticated=bool(
                    token and writer and writer.get_extra_info("ssl_object") is not None
                ),
                writer=writer,
                conn_token=conn_token,
                peer_address=peer_address,
            )
            if result.get("status") == "ok" and not (
                result.get("stale") or result.get("transport_only")
            ):
                await self._reconcile_ioc(str(result.get("device_id") or ""))
            return result
        if msg_type == "SECURITY_EVENT":
            src = msg.get("source") if isinstance(msg.get("source"), dict) else {}
            if str(src.get("eventName") or "") in OBSERVATION_EVENTS:
                return await self._handle_observation(
                    msg,
                    writer=writer,
                    conn_token=conn_token,
                    peer_address=peer_address,
                )
            return await self._handle_security_event(
                msg,
                replay_envelope=replay_envelope,
                writer=writer,
                conn_token=conn_token,
                peer_address=peer_address,
            )
        if msg_type == "COMMAND_RECEIPT":
            return await self._handle_command_receipt(
                msg,
                writer=writer,
                conn_token=conn_token,
                peer_address=peer_address,
            )
        logger.warning("Ignoring unsupported inbound msgType=%r", msg_type)
        return {"status": "ignored", "reason": "unsupported_msg_type"}

    @property
    def evidence_ledger(self) -> Any:
        """P1-13：已验证制品生命周期目录（交接/保全/回收/删除证明/签名清单）。"""
        return self._evidence_transfers.ledger

    def _authorize_transfer(
        self, device_id: str, conn: str, writer: asyncio.StreamWriter, op: str
    ) -> None:
        if (self._conn_tokens.get(device_id) != conn
                or self.writable_connection(device_id) is not writer):
            raise EvidenceTransferError("authenticated_probe_offline")
        reason = negotiate(device_id, self.get_session(device_id)).denial(op)
        if reason:
            raise EvidenceTransferError(reason)

    async def reclaim_evidence(self, now_ms: int) -> None:
        ledger = self.evidence_ledger
        ledger.reclaim_expired(now_ms)
        token = os.environ.get("OHOS_PROBE_TOKEN", "")
        policy = probe_access_policy()
        if not token or not policy:
            return
        # 此处只筛选连接，目录在锁内复核期限、保全和归属后才分配设备名额。
        connections = {}
        due = {r["device_id"] for r in ledger.pending_endpoint_reclaims() if r.get("retryAtMs", 0) <= now_ms}
        for did in due.intersection(policy.devices):
            device = self.get_session(did)
            caps = (device.disposition_json if device else {}).get("operationCapabilities") or {}
            writer = self.writable_connection(did)
            conn = self._conn_tokens.get(did)
            if (not conn or writer is None or writer.get_extra_info("ssl_object") is None
                    or not isinstance(caps, dict) or not isinstance(caps.get("endpoint"), dict)
                    or caps["endpoint"].get("evidenceReclaim") is not True):
                continue
            connections[did] = (writer, conn)
        await self._evidence_transfers.reclaim_batch(connections, token, now_ms)

    async def fetch_evidence(self, device_id: str, command_id: str, artifact_id: str, digest: str, size: int) -> bytes:
        token = os.environ.get("OHOS_PROBE_TOKEN") or ""
        async with self._lock:
            conn = self._conn_tokens.get(device_id)
            writer = self._writers.get(device_id)
        if not token or not conn or writer is None or writer.is_closing() or writer.get_extra_info("ssl_object") is None:
            raise EvidenceTransferError("authenticated_probe_offline")
        return await self._evidence_transfers.fetch(writer, conn, token, device_id, command_id, artifact_id, digest, size)

    async def _handle_heartbeat(
        self,
        msg: dict[str, Any],
        *,
        authenticated: bool = False,
        writer: asyncio.StreamWriter | None,
        conn_token: str,
        peer_address: str | None,
    ) -> dict[str, Any]:
        device_id = str(msg.get("deviceId") or "").strip()
        if not device_id:
            logger.warning("Dropping HEARTBEAT with empty deviceId")
            return {"status": "dropped", "reason": "empty_device_id"}

        accepted = await self.register_connection(
            device_id,
            writer,
            conn_token=conn_token,
            peer_address=peer_address,
        )
        if not accepted:
            return {"status": "rejected", "reason": "connection_still_active", "device_id": device_id}

        now = datetime.now(UTC)
        now_ms = int(now.timestamp() * 1000)
        boot = normalized_boot_id(msg.get("bootId"))
        raw_observer = msg.get("processObserverId")
        observer = (
            raw_observer if isinstance(raw_observer, str) and 1 <= len(raw_observer) <= 31 else ""
        )
        raw_coverage = msg.get("collectionCoverage")
        coverage = {
            key: raw_coverage[key]
            for key in ("fileWatch", "auditActivity", "framework", "sourceHealth", "uplink")
            if isinstance(raw_coverage, dict) and isinstance(raw_coverage.get(key), dict)
        }
        stats_raw = msg.get("stats") if isinstance(msg.get("stats"), dict) else {}
        stats_json = {
            key: _counter(stats_raw.get(key))
            for key in ("collectedTotal", "emittedTotal", "iocMatchedTotal", "droppedQueueFull")
        }
        dropped_bus = stats_json["droppedQueueFull"]
        rules = stats_raw.get("ruleMatchedTotal")
        if type(rules) is int and stats_json["iocMatchedTotal"] <= rules < 2**63:
            stats_json["ruleMatchedTotal"] = rules
        inventory = msg.get("inventorySync")
        last_scan = inventory.get("lastScanId") if isinstance(inventory, dict) else None
        has_inventory_sync = isinstance(last_scan, str) and len(last_scan) <= 40
        async with self._lock:
            session = self._sessions[device_id]
            # 注册连接已更新在线状态。旧包不能延长处置能力、复核和采集状态的有效期。
            transport_only = _primary_gateway(coverage).get("observerLive") is False
            stale = {"status": "ok", "msg_type": "HEARTBEAT", "device_id": device_id, "stale": True}
            if self._conn_tokens.get(device_id) != conn_token or _gateway_heartbeat_late(
                session, boot, observer, coverage
            ):
                return stale
            if transport_only:
                if (session.boot_id and not boot) or (boot, "") in session.retired_instances:
                    return stale
                _transport_only(session, boot, coverage["uplink"])
                self._mark_state_dirty_locked()
                self._maybe_persist_locked(now_ms)
                return {
                    "status": "ok", "msg_type": "HEARTBEAT", "device_id": device_id,
                    "transport_only": True,
                }
            if _heartbeat_is_late(session, boot, observer, coverage, now_ms):
                return stale
            same_instance = (session.boot_id, session.process_observer_id) == (boot, observer)
            if session.boot_id and not same_instance:
                retired = "" if session.boot_id != boot else session.process_observer_id
                if retired or session.boot_id != boot:
                    session.retired_instances.append((session.boot_id, retired))
                    del session.retired_instances[:-_RETIRED_INSTANCES]
            session.heartbeat_received_at = now
            session.routing_authenticated = authenticated and self._writers.get(device_id) is writer
            # 心跳为当前启动实例的权威自报，补传的历史事件不能覆盖它。
            for source, target in (("osVersion", "os_version"), ("probeBuildVersion", "probe_build_version")):
                value = msg.get(source)
                if isinstance(value, str) and 0 < len(value.strip()) <= 128 and value.isprintable():
                    setattr(session, target, value.strip())
                elif not same_instance:
                    setattr(session, target, "")
            session.kernel_version = str(msg.get("kernelVersion") or session.kernel_version or "")
            uptime_val = msg.get("uptimeSec")
            if type(uptime_val) is int and 0 <= uptime_val < 2**63:
                session.uptime_sec = uptime_val
            session.ioc_version = str(msg.get("iocVersion") or "")
            session.ioc_trust_state = str(msg.get("iocTrustState") or "")
            session.schema_version = str(msg.get("schemaVersion") or "1.0")
            previous_bus_drops = session.event_bus_dropped_total if same_instance else 0
            session.event_bus_dropped_total = dropped_bus
            session.event_bus_dropped_increase = max(0, dropped_bus - previous_bus_drops)
            session.stats_json = stats_json
            lagged = (
                session.boot_id == boot and valid_inventory_scan(session.last_inventory_scan_id)
                and has_inventory_sync and (
                    not valid_inventory_scan(last_scan)
                    or earlier_inventory_scan(last_scan, session.last_inventory_scan_id)
                )
            )
            if lagged:
                # 迟到或空扫描号不能清除之前已报告但 SOC 尚未收到的更新。
                last_scan = session.last_inventory_scan_id
            elif has_inventory_sync or session.boot_id != boot:
                if session.boot_id != boot or session.last_inventory_scan_id != last_scan:
                    session.inventory_queue_deadline_ms = 0
                session.last_inventory_scan_id = last_scan if has_inventory_sync else ""
            diagnostics = {
                key: inventory[key] for key in (
                    "ipcEnabled", "attemptedAtMs", "queryCode", "pagesQueued", "returned",
                    "stage", "scope", "bundleLimit",
                )
                if isinstance(inventory, dict) and key in inventory
                and (type(inventory[key]) in (int, bool)
                     or isinstance(inventory[key], str) and len(inventory[key]) <= 96)
            }
            if not lagged:
                session.inventory_diagnostics = diagnostics
            session.boot_id = boot
            session.process_observer_id = observer
            session.collection_coverage = coverage
            session.collection_coverage_received_at_ms = now_ms if coverage else None
            if not lagged and has_inventory_sync:
                session.inventory_queue_deadline_ms = queued_inventory_deadline(
                    coverage.get("uplink"), last_scan, boot, now_ms,
                    session.inventory_queue_deadline_ms,
                )
            queue_deadline = session.inventory_queue_deadline_ms
            previous = session.disposition_json
            was_failed = session.command_status == "failed"
            disposition_raw = msg.get("disposition")
            session.disposition_json = {}
            if isinstance(disposition_raw, dict):
                session.disposition_json = dict(disposition_raw)
                if session.command_status == "none":
                    session.disposition_json["lastAllSucceeded"] = None
                if session.command_status == "failed" and not (
                    was_failed and same_instance and all(
                        previous.get(key) == disposition_raw.get(key) for key in ("lastCommandId", "lastCommandMs")
                    )
                ):
                    command_id = str(disposition_raw.get("lastCommandId") or "")
                    desired = disposition_raw.get("desired")
                    desired_count = len(desired) if isinstance(desired, list) else 0
                    summary = f"probe disposition failed command={command_id} desired={desired_count}"
                    timeline = self._device_timelines.setdefault(device_id, []) if not self._durable_events else None
                    if timeline is not None and (not timeline or timeline[-1].summary != summary):
                        timeline.append(
                            DeviceTimelineEntry(
                                device_id=device_id,
                                timestamp=now,
                                kind="disposition_failed",
                                summary=summary,
                                payload=dict(disposition_raw),
                            )
                        )
                        del timeline[:-200]
                    logger.warning(
                        "Probe disposition failed on %s command=%s desired=%s",
                        device_id,
                        command_id,
                        desired_count,
                    )
            self._mark_state_dirty_locked()
            self._maybe_persist_locked(int(now.timestamp() * 1000))

        if self.on_ioc_version and session.ioc_version and writer is not None:
            try:
                await asyncio.wait_for(self.on_ioc_version(device_id, session.ioc_version), timeout=1)
            except Exception:
                logger.warning("IOC version comparison unavailable", exc_info=True)
        result: dict[str, Any] = {"status": "ok", "msg_type": "HEARTBEAT", "device_id": device_id}
        offer = msg.get("networkSync")
        version = offer.get("eventId") if isinstance(offer, dict) else None
        if (
            self._on_network_sync is not None and writer is not None
            and writer.get_extra_info("ssl_object") is not None
            and os.environ.get("OHOS_PROBE_TOKEN")
            and isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9_.-]{0,128}", version)
            and boot and observer
        ):
            try:
                # 只在连接协商期间核对一次当前已提交版本，超时让端侧自行补采。
                mode = await asyncio.wait_for(
                    self._on_network_sync(device_id, boot, version), timeout=0.5
                )
                result["network_sync"] = {"status": mode, "eventId": version}
            except Exception:
                logger.warning("Probe network synchronization unavailable", exc_info=True)
        if (self._on_inventory_sync is not None and writer is not None and
                writer.get_extra_info("ssl_object") is not None and os.environ.get("OHOS_PROBE_TOKEN") and
                isinstance(last_scan, str) and len(last_scan) <= 40):
            try:
                # 清单复核超时可以等下一次心跳，避免长时间占住本连接的告警接收。
                health = await asyncio.wait_for(
                    self._on_inventory_sync(device_id, last_scan, boot), timeout=1.0
                )
                result["inventory_sync"] = inventory_delivery_health(health, queue_deadline)
            except Exception:
                logger.warning("Probe inventory sync status unavailable", exc_info=True)
        return result

    async def _handle_observation(
        self,
        msg: dict[str, Any],
        *,
        writer: asyncio.StreamWriter | None = None,
        conn_token: str,
        peer_address: str | None,
    ) -> dict[str, Any]:
        """观测走独立入库投影，不进入告警研判。"""
        device_id = str(msg.get("deviceId") or "").strip()
        if not device_id:
            return {"status": "rejected", "reason": "empty_device_id"}
        src = msg.get("source") if isinstance(msg.get("source"), dict) else {}
        name = str(src.get("eventName") or "")
        if not await self.register_connection(device_id, writer, conn_token=conn_token, peer_address=peer_address):
            return {"status": "rejected", "reason": "connection_still_active", "device_id": device_id}
        if self._on_observation is not None:
            try:
                status = await self._on_observation(msg, name)
            except Exception:
                logger.warning("Probe observation commit failed", exc_info=True)
                return {"status": "ingest_failed", "reason": "observation_commit_failed"}
            return {
                "status": status, "device_id": device_id, "observation": name,
                "permanent": status == "rejected",
            }
        if "deliveryId" in msg:
            return {"status": "ingest_failed", "reason": "durable_observation_unavailable"}
        # 旧无交付 ID 的开发夹具仍可读取会话内的轻量投影。
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        bounded = _bound_observation(payload)
        bounded["observedAt"] = msg.get("timestamp") or datetime.now(UTC).isoformat()
        bounded["eventId"] = str(msg.get("eventId") or "")
        async with self._lock:
            session = self._sessions.get(device_id)
            if session is None:
                return {"status": "rejected", "reason": "unknown_device"}
            if name == "SOFTWARE_INVENTORY_DELTA":
                session.software_inventory_json = bounded
            else:
                session.net_snapshot_json = bounded
            session.last_seen_at = datetime.now(UTC)
        return {"status": "ok", "device_id": device_id, "observation": name}

    async def _handle_security_event(
        self,
        msg: dict[str, Any],
        *,
        writer: asyncio.StreamWriter | None,
        conn_token: str,
        peer_address: str | None,
        replay_envelope: bool = False,
    ) -> dict[str, Any]:
        received = time_ns() // 1_000_000
        started = monotonic_ns()
        reliable = "deliveryId" in msg
        # 传输签名和交付 ID 不参与业务对象哈希，换密钥后的补传仍是同一来源版本。
        source_msg = {
            key: value
            for key, value in msg.items()
            if key not in {"deliveryId", "deviceMac", "mac", "deliveryClock"}
        }
        translated = translate_security_event(source_msg)
        if not translated.accepted:
            logger.warning("Rejected SECURITY_EVENT: %s", translated.reject_reason)
            return {
                "status": "rejected",
                "reason": translated.reject_reason,
            }

        accepted = await self.register_connection(
            translated.device_id,
            writer,
            conn_token=conn_token,
            peer_address=peer_address,
        )
        if not accepted:
            return {
                "status": "rejected",
                "reason": "connection_still_active",
                "device_id": translated.device_id,
            }

        # Update device OS/kernel metadata if present
        async with self._lock:
            session = self._sessions.get(translated.device_id)
            if session is not None:
                session.last_seen_at = datetime.now(UTC)
                os_v = msg.get("osVersion")
                if (not session.os_version and not session.heartbeat_received_at
                    and isinstance(os_v, str) and 0 < len(os_v) <= 128 and os_v.isprintable()):
                    session.os_version = os_v
                kv = msg.get("kernelVersion")
                if (not session.kernel_version and not session.heartbeat_received_at
                    and isinstance(kv, str) and 0 < len(kv) <= 128 and kv.isprintable()):
                    session.kernel_version = kv

            # 先看幂等键，落库成功之后才记住。入库失败可以再收一次。
            if not self._durable_events and not reliable and translated.idempotency_key in self._seen_keys:
                return {
                    "status": "duplicate",
                    "device_id": translated.device_id,
                    "event_id": translated.event_id,
                    "idempotency_key": translated.idempotency_key,
                }

        if reliable and self._on_event_ingest is None:
            return {"status": "ingest_failed", "reason": "ingest_unavailable"}
        attrs = translated.normalized_attributes
        alert = bool(
            not attrs.get("audit_only")
            and attrs.get("source_event_name") != "COLLECTOR_GAP"
            and (
                attrs.get("ioc_matched")
                or attrs.get("explicit_alert")
                or attrs.get("probe_severity") in ("high", "critical")
            )
        )
        observed = event_clock.observe(msg, received, replay_envelope) if alert else None
        if observed:
            # 只存首次接收的解释，不把可变交付锚点混入原文或来源幂等键。
            attrs["clock_at_receive"] = {
                "reason": observed.reason,
                "trusted": observed.trusted,
                "replay": observed.replay,
                "replay_age_ms": observed.age,
            }
        ingest_started = monotonic_ns()
        inserted = None
        try:
            if self._on_event_ingest is not None:
                inserted = await self._on_event_ingest(translated)
        except Exception:
            logger.warning(
                "Probe ingest failed for %s; idempotency key was not recorded",
                translated.idempotency_key,
                exc_info=True,
            )
            return {
                "status": "ingest_failed",
                "device_id": translated.device_id,
                "event_id": translated.event_id,
                "idempotency_key": translated.idempotency_key,
            }

        committed_at = int(datetime.now(UTC).timestamp() * 1000)
        elapsed_ingest = (monotonic_ns() - ingest_started) // 1_000_000
        async with self._lock:
            if not self._durable_events:
                if translated.idempotency_key in self._seen_keys:
                    return {"status": "duplicate", "device_id": translated.device_id, "event_id": translated.event_id}
                self._seen_keys[translated.idempotency_key] = None
                if len(self._seen_keys) > _FIXTURE_KEY_LIMIT:
                    self._seen_keys.popitem(last=False)
                self._seen_events[translated.idempotency_key] = translated
                if len(self._seen_events) > _FIXTURE_EVENT_LIMIT:
                    del self._seen_events[next(iter(self._seen_events))]
            session = self._sessions.get(translated.device_id)
            event = translated.event
            source = msg.get("source")
            event_name = source.get("eventName") if isinstance(source, dict) else None
            if (
                session is not None
                and inserted is True
                and event is not None
                and event_name != "COLLECTOR_GAP"
                and event.attributes.get("audit_only") is not True
            ):
                if observed:
                    sample = event_clock.finish(
                        observed,
                        committed_at,
                        elapsed_ingest,
                        (monotonic_ns() - started) // 1_000_000,
                    )
                    if not sample.trusted:
                        session.alert_ingest_clock_invalid += 1
                    session.alert_ingest_samples.append(sample)
                    del session.alert_ingest_samples[: -event_clock.SAMPLE_LIMIT]
                    self._mark_state_dirty_locked()
                elif attrs.get("rule_matched"):
                    session.rule_only_total += 1
                    self._mark_state_dirty_locked()
            if not self._durable_events and event is not None and event.attributes.get("audit_only") is True:
                source = msg.get("source") if isinstance(msg.get("source"), dict) else {}
                event_name = str(source.get("eventName") or "COMMAND_EXECUTED")
                entry = DeviceTimelineEntry(
                    device_id=translated.device_id,
                    timestamp=datetime.now(UTC),
                    kind="SYSTEM_CONTROL",
                    summary=f"SYSTEM_CONTROL / {event_name}",
                    payload=translated.raw_payload,
                )
                timeline = self._device_timelines.setdefault(translated.device_id, [])
                timeline.append(entry)
                if len(timeline) > 200:
                    del timeline[:-200]
        return {
            "status": "duplicate" if inserted is False else "ingested",
            "device_id": translated.device_id,
            "event_id": translated.event_id,
            "auto_investigate": translated.auto_investigate,
        }

    async def _handle_command_receipt(
        self,
        msg: dict[str, Any],
        *,
        writer: asyncio.StreamWriter | None,
        conn_token: str,
        peer_address: str | None,
    ) -> dict[str, Any]:
        device_id = str(msg.get("deviceId") or "").strip()
        command_id = str(msg.get("commandId") or "").strip()
        delivery_id = msg.get("deliveryId")
        durable_receipt = self._on_durable_receipt
        if delivery_id and (not device_id or durable_receipt is None):
            return {"status": "ingest_failed", "reason": "durable_receipt_unavailable"}
        if not command_id:
            logger.warning("Dropping COMMAND_RECEIPT with empty commandId")
            return {"status": "dropped", "reason": "empty_command_id"}

        if device_id and writer is not None:
            accepted = await self.register_connection(
                device_id,
                writer,
                conn_token=conn_token,
                peer_address=peer_address,
            )
            if not accepted:
                return {
                    "status": "rejected",
                    "reason": "connection_still_active",
                    "device_id": device_id,
                    "command_id": command_id,
                }

        if self._on_approved_receipt is not None and device_id:
            handled = await self._on_approved_receipt(msg)
            if handled is not None:
                version = handled.get("confirmed_ioc_version")
                if version and device_id in self._sessions:
                    self._sessions[device_id].ioc_version = version
                return handled

        ts_ms = msg.get("timestampMs")
        if not isinstance(ts_ms, int) or isinstance(ts_ms, bool):
            ts_ms = 0  # 缺失执行时刻，禁止用本机收件时间认定后续复核。

        results_raw = msg.get("results")
        results = [dict(r) for r in results_raw if isinstance(r, dict)] if isinstance(results_raw, list) else []
        all_succeeded = bool(msg.get("allSucceeded") is True)

        async with self._lock:
            in_flight = self._in_flight_by_command.get(command_id)
            if in_flight is None:
                orphan_rec = CommandReceiptRecord(
                    command_id=command_id,
                    device_id=device_id,
                    timestamp_ms=ts_ms,
                    all_succeeded=all_succeeded,
                    results=results,
                    event_id=None,
                    orphan=True,
                    verified=False,
                    verification_reason="orphan_receipt_unknown_command_id",
                )
                if delivery_id and durable_receipt is not None:
                    if await durable_receipt(orphan_rec, None, delivery_id) is False:
                        return {"status": "duplicate", "command_id": command_id}
                    previous = self._receipts_by_command.get(command_id)
                    if previous is not None and previous.device_id == device_id and previous.orphan:
                        return {"status": "duplicate", "command_id": command_id}
                self._remember_receipt(orphan_rec)
                return {
                    "status": "orphan",
                    "command_id": command_id,
                    "verified": False,
                }

            if not device_id or device_id != in_flight.device_id:
                return {
                    "status": "ignored",
                    "reason": "device_mismatch",
                    "command_id": command_id,
                    "verified": False,
                }
            assessment, reason, results = assess_receipt(
                msg, in_flight.command_payload, in_flight.command_id,
                strict=self._on_approved_receipt is not None,
            )
            verified = assessment.value == "confirmed"
            terminal = in_flight.terminal or (in_flight.verified and not verified)
            receipt_rec = CommandReceiptRecord(
                command_id=command_id,
                device_id=device_id,
                timestamp_ms=ts_ms,
                all_succeeded=all_succeeded,
                results=results,
                event_id=in_flight.event_id,
                orphan=False,
                verified=verified and not terminal,
                verification_reason="already_closed" if terminal else reason,
                execution_status=assessment.value,
            )
            if delivery_id and durable_receipt is not None:
                # 先提交回执和业务回写，再推进内存终态。存储失败时重连仍可重试原回执。
                await durable_receipt(receipt_rec, None if terminal else in_flight, delivery_id)
            if verified and not terminal:
                self.evidence_ledger.register_receipt(receipt_rec.to_dict(), time_ns() // 1_000_000)
            if terminal:
                return {
                    "status": "duplicate" if delivery_id else "ignored",
                    "reason": "already_closed",
                    "command_id": command_id,
                    "verified": in_flight.verified,
                }
            in_flight.receipt_received = assessment.value != "unknown"
            in_flight.verified = verified
            in_flight.verification_reason = reason
            in_flight.terminal = assessment.value != "unknown"
            if in_flight.event_id and self._in_flight_by_event.get(in_flight.event_id) == command_id:
                del self._in_flight_by_event[in_flight.event_id]

            # Update device session ioc_version if UPDATE_IOC_RULES succeeded
            if (verified and "iocUpdate" in in_flight.command_payload
                    and self._ioc_commands.get(device_id) == command_id):
                from app.adapters.ohos_probe.receipt_validation import ioc_readback

                new_ver = ioc_readback(results[0])
                sess = self._sessions.get(in_flight.device_id)
                if sess is not None and new_ver:
                    sess.ioc_version = new_ver
                # P0-04：只有收到已验证回执（读回）才把"已发"推进为"已确认"基线。
                self.confirm_ioc_sent(in_flight.device_id, new_ver or None)

            self._remember_receipt(receipt_rec)
            self._persist_locked()

        if not delivery_id and self._on_receipt_processed is not None:
            await self._on_receipt_processed(receipt_rec, in_flight)

        return {
            "status": "verified" if verified else "failed",
            "command_id": command_id,
            "event_id": in_flight.event_id,
            "verified": verified,
            "reason": reason,
        }

    def assemble_device_ioc_update(
        self,
        device_id: str,
        ioc_update: dict[str, Any],
    ) -> dict[str, Any]:
        """P0-04：按 add/remove/replace/scope 组装设备全量文档。

        合并基线只取"已确认"基线（_device_ioc_confirmed，读回一致才推进），
        已发未确认（_device_ioc_sent）/计划（_device_ioc_state）/失败版本不得带入，
        避免未确认投放污染下次下发与重启后合并。add 保留旧项；scope 限定类目；
        端侧收到的是全量类目文档（不含 op/scope）。
        """
        existing = self._device_ioc_confirmed.get(device_id, {})
        for key, value in ioc_update.items():
            if value is None and key not in IOC_UPDATE_ALLOWED_KEYS:
                raise ProbeCommandValidationError(f"iocUpdate.{key} cannot be cleared")
        from app.adapters.ohos_probe.ioc_state import BUILTIN_VERSION, merge_baseline

        session = self.get_session(device_id)
        merged, _ = merge_baseline(
            existing, ioc_update, builtin=bool(session and session.ioc_version == BUILTIN_VERSION)
        )
        return merged

    async def send_command(
        self,
        *,
        device_id: str,
        event_id: str | None = None,
        action_ids: list[str] | None = None,
        operations: list[dict[str, Any]] | None = None,
        ioc_update: dict[str, Any] | None = None,
        command_id: str | None = None,
        require_active_writer: bool = False,
    ) -> InFlightCommandRecord:
        """Validate, persist in-flight state, and send a single-line ``COMMAND`` to *device_id*.

        Enforces:
        - Non-empty ``commandId``
        - At most ONE in-flight command per ``event_id`` at a time (blocks if previous command has no receipt)
        - Single-line NDJSON frame ending with ``\\n``
        """
        cmd_id = (command_id or f"cmd-{uuid.uuid4().hex[:12]}").strip()
        if not cmd_id:
            raise ProbeCommandValidationError("commandId must not be empty")

        async with self._lock:
            contract = preflight(device_id, self.get_session(device_id), operations, ioc_update)
            effective_ioc_update = ioc_update
            previous_ioc_update: dict[str, Any] | None = None
            if isinstance(ioc_update, dict):
                from app.adapters.ohos_probe.command import ioc_rollback_document

                stored = self._device_ioc_confirmed.get(device_id)
                session = self.get_session(device_id)
                if (stored and device_id not in self._device_ioc_sent
                        and device_id not in self._device_ioc_drift
                        and session and session.ioc_version == stored.get("version")):
                    previous_ioc_update = ioc_rollback_document(stored, ioc_update)
                    if previous_ioc_update:
                        previous_ioc_update["version"] = "rollback-" + cmd_id
                effective_ioc_update = self.assemble_device_ioc_update(device_id, ioc_update)
            probe_token = os.environ.get("OHOS_PROBE_TOKEN") or None
            if not probe_token:
                logger.warning("OHOS_PROBE_TOKEN is empty; the probe rejects plaintext COMMAND frames")
            cmd_payload, frame = build_command_frame(
                command_id=cmd_id,
                operations=operations,
                ioc_update=effective_ioc_update,
                token=probe_token,
                contract=contract,
            )
            if event_id:
                existing_cmd_id = self._in_flight_by_event.get(event_id)
                if existing_cmd_id is not None:
                    existing = self._in_flight_by_command.get(existing_cmd_id)
                    if existing is not None and not existing.receipt_received:
                        raise ProbeCommandValidationError(
                            f"event {event_id!r} already has an in-flight command {existing_cmd_id!r} awaiting receipt"
                        )

            writer = self._writers.get(device_id)
            if contract.mode == "single_plane" and (
                not probe_token or self.writable_connection(device_id) is None
            ):
                raise ProbeCommandValidationError("probe_command_contract_unverified")
            if require_active_writer and writer is None:
                raise ProbeCommandValidationError(f"device {device_id!r} is not currently connected")

            if cmd_id not in self._in_flight_by_command:
                # 超时命令仍可能收到有效回执。配额压力只淘汰已有终态的旧记录。
                self._trim_terminal_commands(_COMMAND_CACHE_LIMIT - 1)
                if len(self._in_flight_by_command) >= _COMMAND_CACHE_LIMIT:
                    raise ProbeCommandValidationError("probe command cache is full")

            if "iocUpdate" in cmd_payload and isinstance(cmd_payload["iocUpdate"], dict):
                # P0-04：发包记"已发"，确认须等已验证回执（confirm_ioc_sent）。
                self.record_ioc_sent(device_id, dict(cmd_payload["iocUpdate"]), cmd_id)

            record = InFlightCommandRecord(
                command_id=cmd_id,
                device_id=device_id,
                event_id=event_id,
                action_ids=list(action_ids or []),
                command_payload=cmd_payload,
                previous_ioc_update=previous_ioc_update,
            )
            self._in_flight_by_command[cmd_id] = record
            if event_id:
                self._in_flight_by_event[event_id] = cmd_id
            self._persist_locked()

        if writer is not None:
            try:
                writer.write(frame.encode("utf-8"))
                await writer.drain()
            except (ConnectionError, OSError, RuntimeError) as exc:
                # 写入失败也可能已部分到达对端，保留关联等待回执。
                raise ProbeCommandValidationError(f"command send failed: {exc}") from exc

        return record

    async def expire_commands(self, *, timeout_s: float = 30.0) -> list[InFlightCommandRecord]:
        """等待超时只标记结果未知，保留迟到回执的关联。"""
        now = datetime.now(UTC)
        expired: list[InFlightCommandRecord] = []
        async with self._lock:
            for record in self._in_flight_by_command.values():
                if record.terminal or record.verified or record.receipt_received or record.verification_reason == "timeout":
                    continue
                age = (now - record.sent_at).total_seconds()
                if age < timeout_s:
                    continue
                record.verified = False
                record.verification_reason = "timeout"
                if record.event_id and self._in_flight_by_event.get(record.event_id) == record.command_id:
                    del self._in_flight_by_event[record.event_id]
                expired.append(record)
        for record in expired:
            receipt = CommandReceiptRecord(
                command_id=record.command_id,
                device_id=record.device_id,
                timestamp_ms=int(now.timestamp() * 1000),
                all_succeeded=False,
                results=[],
                event_id=record.event_id,
                orphan=False,
                verified=False,
                verification_reason="timeout",
            )
            if self._on_receipt_processed is not None:
                await self._on_receipt_processed(receipt, record)
        if expired:
            async with self._lock:
                self._persist_locked()
        return expired

    def verified_receipt_for_action(self, event_id: str, action_id: str) -> CommandReceiptRecord | None:
        """Return the verified receipt for this action, not some other command on the same event."""
        for receipt in self.get_receipts_for_event(event_id):
            inflight = self._in_flight_by_command.get(receipt.command_id)
            if receipt.verified and inflight is not None and action_id in inflight.action_ids:
                return receipt
        return None

    async def _reconcile_ioc(self, device_id: str) -> None:
        """Resend the desired rule document when the probe reports a different version."""
        if not device_id:
            return
        settings = get_settings()
        if probe_access_policy() or settings.is_production() or not is_mock_tool_mode(settings.tool_mode):
            # 生产规则变更只能走审批 outbox，心跳漂移不能另开一条下发路径。
            return
        async with self._lock:
            desired = self._device_ioc_state.get(device_id)
            session = self._sessions.get(device_id)
            if not isinstance(desired, dict) or session is None or not session.connected:
                return
            want = str(desired.get("version") or "")
            if not want or session.ioc_version == want:
                return
            for record in self._in_flight_by_command.values():
                if (
                    record.device_id == device_id
                    and not record.terminal
                    and record.verification_reason != "timeout"
                    and isinstance(record.command_payload.get("iocUpdate"), dict)
                ):
                    return
            if self._writers.get(device_id) is None:
                return
        try:
            await self.send_command(
                device_id=device_id,
                command_id=f"ioc-sync-{want}"[:128],
                ioc_update=dict(desired),
                require_active_writer=True,
            )
        except ProbeCommandValidationError:
            logger.warning("IOC reconcile skipped for device %s", device_id)

    def _mark_state_dirty_locked(self) -> None:
        self._state_dirty = True
        self._registry_version += 1

    def _maybe_persist_locked(self, now_ms: int) -> None:
        # P1-11：合并批写——距上次落盘不足间隔则只标脏，N 次心跳合并为 1 次全量写。
        if self._state_dirty and now_ms - self._last_persist_ms >= self._persist_interval_ms:
            try:
                self._persist_locked()
            except ProbeCommandValidationError:
                # 心跳/断开连接触发的延迟刷盘不能把别的写者造成的冲突传播给当前连接。
                logger.exception("探针网关合并刷盘遇到 IOC 代次冲突")

    def flush_state(self) -> None:
        """关闭或周期 tick 强制落盘脏状态（调用方保证无并发写）。"""
        if self._state_dirty:
            self._persist_locked()

    def _persist_locked(self) -> None:
        if not self._state_path:
            return
        # F8：入口先标脏——任何失败/锁竞争延后都保持脏标记，确保下次 tick 重试，
        # 关键状态（IOC/命令/回执）绝不因落盘失败静默丢失；成功落盘后才清脏。
        self._state_dirty = True
        path = Path(self._state_path)
        payload = {
            "registryVersion": self._registry_version,
            "sessions": [
                {
                    **session.to_dict(), "connected": False,
                    "retired_instances": session.retired_instances,
                    "inventory_diagnostics": session.inventory_diagnostics,
                    "last_inventory_scan_id": session.last_inventory_scan_id,
                    "inventory_queue_deadline_ms": session.inventory_queue_deadline_ms,
                    "event_bus_dropped_increase": session.event_bus_dropped_increase,
                }
                for session in self._sessions.values()
            ],
            "seen_keys": list(self._seen_keys)[-4096:],
            "ioc": self._device_ioc_state,
            # P0-04：四态一并落盘，重启保留已确认基线，未确认/漂移不得冒充已确认。
            "ioc_confirmed": self._device_ioc_confirmed,
            "ioc_sent": self._device_ioc_sent,
            "ioc_drift": self._device_ioc_drift,
            "memory_candidates": list(self._memory_candidates)[-500:],
            "timelines": {
                device_id: [
                    {
                        "timestamp": entry.timestamp.isoformat(),
                        "kind": entry.kind,
                        "summary": entry.summary,
                        "event_id": str((entry.payload or {}).get("eventId") or ""),
                    }
                    for entry in entries[-200:]
                ]
                for device_id, entries in self._device_timelines.items()
            },
            "in_flight": [
                {
                    "command_id": record.command_id,
                    "device_id": record.device_id,
                    "event_id": record.event_id,
                    "action_ids": list(record.action_ids),
                    "command_payload": record.command_payload,
                    "previous_ioc_update": record.previous_ioc_update,
                    "sent_at": record.sent_at.isoformat(),
                    "receipt_received": record.receipt_received,
                    "verified": record.verified,
                    "terminal": record.terminal,
                    "verification_reason": record.verification_reason,
                }
                for record in self._in_flight_by_command.values()
            ],
            "receipts": [receipt.to_dict() for receipt in self._receipts_by_command.values()],
        }
        lock_path = path.with_suffix(path.suffix + ".lock")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o640)
        except OSError:
            logger.warning("Failed to persist probe session state to %s", path)
            return
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # P1-11/F8：另一实例持单写者锁——本次落盘延后（保持脏标记，下次 tick 重试），
                # 避免并发全量覆盖，同时不静默丢弃关键状态。
                logger.warning("probe state persist deferred: writer lock busy path=%s", path)
                return
            # 旧直连文件仅改本实例写过的设备，四态一起比较代次、替换及删除。
            disk = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            if not isinstance(disk, dict):
                raise ValueError("invalid session state")
            versions = dict(disk.get("ioc_revision", {}))
            conflict = {
                key for key in self._ioc_dirty
                if versions.get(key, 0) != self._ioc_revision.get(key, 0)
            }
            fields = {
                "ioc": self._device_ioc_state, "ioc_sent": self._device_ioc_sent,
                "ioc_confirmed": self._device_ioc_confirmed, "ioc_drift": self._device_ioc_drift,
                "ioc_commands": self._ioc_commands,
            }
            for name, memory in fields.items():
                updated = dict(disk.get(name, {}))
                for key in self._ioc_dirty - conflict:
                    if key in memory:
                        updated[key] = memory[key]
                    else:
                        updated.pop(key, None)
                payload[name] = updated
            for key in self._ioc_dirty - conflict:
                versions[key] = versions.get(key, 0) + 1
            payload["ioc_revision"] = versions
            if disk:
                mem_sessions = {
                    s.get("device_id"): s
                    for s in payload.get("sessions", [])
                    if isinstance(s, dict)
                }
                for s in disk.get("sessions") or []:
                    if (
                        isinstance(s, dict)
                        and s.get("device_id")
                        and s["device_id"] not in mem_sessions
                    ):
                        payload.setdefault("sessions", []).append(s)
            tmp = path.with_suffix(path.suffix + ".tmp")
            with tmp.open("w", encoding="utf-8") as stream:
                json.dump(payload, stream, ensure_ascii=False)
                stream.flush()
                os.fsync(stream.fileno())
            tmp.replace(path)
            for name, memory in fields.items():
                memory.clear()
                memory.update(payload[name])
            self._ioc_revision = versions
            self._ioc_dirty.clear()
            self._state_dirty = False
            self._last_persist_ms = int(datetime.now(UTC).timestamp() * 1000)
            self._persist_writes += 1
            if conflict:
                raise ProbeCommandValidationError("ioc_revision_conflict")
        except ProbeCommandValidationError:
            raise
        except (OSError, TypeError, ValueError):
            logger.warning("Failed to persist probe session state to %s", path)
        finally:
            os.close(lock_fd)

    def _load_state(self) -> None:
        if not self._state_path:
            return
        path = Path(self._state_path)
        if not path.is_file():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.warning("Ignoring unreadable probe session state %s", path)
            return
        if not isinstance(raw, dict):
            return
        # P1-11：注册表版本戳，供多实例热更新/单写者校验比对（旧文件无此字段按 0）。
        version = raw.get("registryVersion")
        self._registry_version = version if isinstance(version, int) and version >= 0 else 0
        for item in raw.get("sessions") or []:
            if not isinstance(item, dict):
                continue
            device_id = str(item.get("device_id") or "").strip()
            if not device_id:
                continue
            seen = item.get("last_seen_at")
            try:
                last_seen = datetime.fromisoformat(str(seen)) if seen else datetime.now(UTC)
            except ValueError:
                last_seen = datetime.now(UTC)
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=UTC)
            samples, invalid = event_clock.restore_counters(item)
            stats = item.get("stats_json") if isinstance(item.get("stats_json"), dict) else {}
            retired = item.get("retired_instances")
            scan = item.get("last_inventory_scan_id")
            self._sessions[device_id] = DeviceSessionRecord(
                device_id=device_id,
                connected=False,
                last_seen_at=last_seen,
                os_version=str(item.get("os_version") or ""),
                probe_build_version=str(item.get("probe_build_version") or ""),
                kernel_version=str(item.get("kernel_version") or ""),
                uptime_sec=int(item.get("uptime_sec") or 0),
                ioc_version=str(item.get("ioc_version") or ""),
                ioc_trust_state=str(item.get("ioc_trust_state") or ""),
                schema_version=str(item.get("schema_version") or "1.0"),
                stats_json=dict(stats),
                event_bus_dropped_total=_counter(stats.get("droppedQueueFull")),
                event_bus_dropped_increase=_counter(item.get("event_bus_dropped_increase")),
                retired_instances=[
                    (pair[0], pair[1]) for pair in retired[-_RETIRED_INSTANCES:]
                    if isinstance(pair, list) and len(pair) == 2 and normalized_boot_id(pair[0])
                    and isinstance(pair[1], str) and len(pair[1]) <= 31
                ] if isinstance(retired, list) else [],
                last_inventory_scan_id=scan if valid_inventory_scan(scan) else "",
                inventory_queue_deadline_ms=_counter(item.get("inventory_queue_deadline_ms")),
                inventory_diagnostics=dict(item["inventory_diagnostics"])
                if isinstance(item.get("inventory_diagnostics"), dict) else {},
                peer_address=item.get("peer_address") if isinstance(item.get("peer_address"), str) else None,
                disposition_json=dict(item.get("disposition_json") or {})
                if isinstance(item.get("disposition_json"), dict)
                else {},
                boot_id=normalized_boot_id(item.get("boot_id")),
                process_observer_id=item["process_observer_id"]
                if isinstance(item.get("process_observer_id"), str) and len(item["process_observer_id"]) <= 31 else "",
                collection_coverage=dict(item["collection_coverage"])
                if isinstance(item.get("collection_coverage"), dict) else {},
                collection_coverage_received_at_ms=epoch_ms(item.get("collection_coverage_received_at_ms")),
                alert_ingest_samples=samples,
                rule_only_total=item.get("rule_only_total", 0)
                if type(item.get("rule_only_total")) is int and item["rule_only_total"] >= 0 else 0,
                alert_ingest_clock_invalid=invalid,
            )
        keys = raw.get("seen_keys")
        for key in keys[-_FIXTURE_KEY_LIMIT:] if isinstance(keys, list) else []:
            if isinstance(key, str) and key:
                self._seen_keys[key] = None
        self._ioc_revision = dict(raw.get("ioc_revision", {}))
        self._ioc_commands = dict(raw.get("ioc_commands", {}))
        ioc = raw.get("ioc")
        if isinstance(ioc, dict):
            self._device_ioc_state = {str(k): v for k, v in ioc.items() if isinstance(v, dict)}
        # P0-04：恢复四态（旧文件无这些字段时按空，保持向后兼容）。
        for state_key, attr in (
            ("ioc_confirmed", "_device_ioc_confirmed"),
            ("ioc_sent", "_device_ioc_sent"),
            ("ioc_drift", "_device_ioc_drift"),
        ):
            data = raw.get(state_key)
            if isinstance(data, dict):
                setattr(self, attr, {str(k): v for k, v in data.items() if isinstance(v, dict)})
        for item in raw.get("in_flight") or []:
            if not isinstance(item, dict):
                continue
            command_id = str(item.get("command_id") or "").strip()
            if not command_id:
                continue
            try:
                sent_at = datetime.fromisoformat(str(item.get("sent_at") or ""))
            except ValueError:
                sent_at = datetime.now(UTC)
            if sent_at.tzinfo is None:
                sent_at = sent_at.replace(tzinfo=UTC)
            record = InFlightCommandRecord(
                command_id=command_id,
                device_id=str(item.get("device_id") or ""),
                event_id=item.get("event_id") if isinstance(item.get("event_id"), str) else None,
                action_ids=[str(x) for x in item.get("action_ids") or []],
                command_payload=dict(item.get("command_payload") or {}),
                previous_ioc_update=(
                    dict(item.get("previous_ioc_update"))
                    if isinstance(item.get("previous_ioc_update"), dict)
                    else None
                ),
                sent_at=sent_at,
                receipt_received=bool(item.get("receipt_received") is True),
                verified=bool(item.get("verified") is True),
                terminal=bool(item.get("terminal") is True),
                verification_reason=item.get("verification_reason") if isinstance(item.get("verification_reason"), str) else None,
            )
            self._in_flight_by_command[command_id] = record
            if record.event_id and not record.terminal and record.verification_reason != "timeout":
                self._in_flight_by_event[record.event_id] = command_id
        for item in raw.get("receipts") or []:
            if not isinstance(item, dict):
                continue
            command_id = str(item.get("command_id") or "").strip()
            if not command_id:
                continue
            try:
                received = datetime.fromisoformat(str(item.get("received_at") or ""))
            except ValueError:
                received = datetime.now(UTC)
            if received.tzinfo is None:
                received = received.replace(tzinfo=UTC)
            receipt = CommandReceiptRecord(
                command_id=command_id,
                device_id=str(item.get("device_id") or ""),
                timestamp_ms=int(item.get("timestamp_ms") or 0),
                all_succeeded=bool(item.get("all_succeeded") is True),
                results=list(item.get("results") or []),
                event_id=item.get("event_id") if isinstance(item.get("event_id"), str) else None,
                orphan=bool(item.get("orphan") is True),
                verified=bool(item.get("verified") is True),
                verification_reason=str(item.get("verification_reason") or ""),
                execution_status=str(item.get("execution_status") or ""),
                received_at=received,
            )
            self._remember_receipt(receipt)
        self._trim_terminal_commands(_COMMAND_CACHE_LIMIT)
        candidates = raw.get("memory_candidates")
        if isinstance(candidates, list):
            self._memory_candidates = [item for item in candidates if isinstance(item, dict)][-500:]
        timelines = raw.get("timelines")
        if isinstance(timelines, dict):
            for device_id, entries in timelines.items():
                if not isinstance(device_id, str) or not isinstance(entries, list):
                    continue
                restored: list[DeviceTimelineEntry] = []
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    try:
                        stamp = datetime.fromisoformat(str(entry.get("timestamp") or ""))
                    except ValueError:
                        stamp = datetime.now(UTC)
                    if stamp.tzinfo is None:
                        stamp = stamp.replace(tzinfo=UTC)
                    restored.append(
                        DeviceTimelineEntry(
                            device_id=device_id,
                            timestamp=stamp,
                            kind=str(entry.get("kind") or "SYSTEM_CONTROL"),
                            summary=str(entry.get("summary") or ""),
                            payload={"eventId": entry.get("event_id") or ""},
                        )
                    )
                if restored:
                    self._device_timelines[device_id] = restored


class OhosProbeTCPServer:
    """Asyncio TCP server listening for OpenHarmony EDR Probe NDJSON connections."""

    _maintenance_interval_s = 5.0

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 9527,
        session_manager: OhosProbeSessionManager | None = None,
        tls_config: ProbeTlsConfig | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_manager = session_manager or get_ohos_probe_session_manager()
        self._server: asyncio.AbstractServer | None = None
        self._client_tasks: set[asyncio.Task[None]] = set()
        self._timeout_task: asyncio.Task[None] | None = None
        self._dispatch_task: asyncio.Task[None] | None = None
        self._autonomy_task: asyncio.Task[None] | None = None
        self._dispatch_wakeup: asyncio.Event | None = None
        self._dispatch_poll_interval_s: float = 1.0
        self.on_signature_sweep: Callable[[str | None], Awaitable[str | None]] | None = None
        self.on_dispatch_tick: Callable[[OhosProbeSessionManager, float], Awaitable[None]] | None = None
        self.bind_error: str | None = None
        self.command_timeout_s = 30.0
        self.tls_config = tls_config or ProbeTlsConfig()
        # P1-09/10：永久拒收可见告警环形缓冲（有界 256），供运营审计/重放决策。
        self._permanent_rejections: list[tuple[str, str]] = []

    @property
    def registry(self) -> OhosProbeSessionManager:
        return self.session_manager

    @property
    def is_running(self) -> bool:
        return (
            self._server is not None and self._server.is_serving()
            and self._timeout_task is not None and not self._timeout_task.done()
            and (self._dispatch_task is None or not self._dispatch_task.done())
        )

    @property
    def bound_port(self) -> int:
        if self._server is not None and self._server.sockets:
            sockname = self._server.sockets[0].getsockname()
            if isinstance(sockname, tuple) and len(sockname) >= 2:
                return int(sockname[1])
        return self.port

    async def start(self) -> None:
        if self._server is not None:
            return
        self.bind_error = None
        token = os.environ.get("OHOS_PROBE_TOKEN") or ""
        if not _bind_host_is_loopback(self.host):
            if not token:
                self.bind_error = "OHOS_PROBE_TOKEN is required when the probe listener is not loopback"
                logger.error(self.bind_error)
                return
            if not load_device_registry():
                self.bind_error = (
                    "OHOS_PROBE_DEVICE_REGISTRY or OHOS_PROBE_DEVICES is required "
                    "when the probe listener is not loopback"
                )
                logger.error(self.bind_error)
                return
        elif token and not load_device_registry():
            logger.warning("OHOS_PROBE_TOKEN is set but no device registry is loaded")
        try:
            context = self.tls_config.create_context(self.host)
        except (OSError, ValueError) as exc:
            self.bind_error = f"Probe TLS configuration failed: {exc}"
            logger.error("%s", self.bind_error)
            return

        if context is None:
            self._server = await asyncio.start_server(self._handle_client, host=self.host, port=self.port)
        else:
            self._server = await asyncio.start_server(
                self._handle_client,
                host=self.host,
                port=self.port,
                ssl=context,
                ssl_handshake_timeout=5.0,
                ssl_shutdown_timeout=1.0,
                backlog=64,
            )
        self._timeout_task = asyncio.create_task(self._timeout_loop())
        if self.on_dispatch_tick is not None:
            self._dispatch_task = asyncio.create_task(self._dispatch_loop())
            from app.core.config import get_settings

            if get_settings().probe_autonomy_enabled:
                self._autonomy_task = asyncio.create_task(self._autonomy_loop())
        logger.info("OhosProbeTCPServer listening on %s:%d mode=%s", self.host, self.bound_port, self.tls_config.mode)

    async def stop(self) -> None:
        if self._server is None:
            return
        self._server.close()
        tasks = [
            t for t in (self._dispatch_task, self._autonomy_task, self._timeout_task,
                        *self._client_tasks)
            if t is not None
        ]
        for task in tasks:
            task.cancel()
        for result in await asyncio.gather(*tasks, return_exceptions=True):
            if isinstance(result, Exception):
                logger.error("探针网关任务异常退出", exc_info=result)
        self._dispatch_task = self._timeout_task = None
        self._client_tasks.clear()
        await self._server.wait_closed()
        self._server = None
        # 断开连接也会标脏，最后再写一次。刷盘冲突不能阻止停机清理。
        await self._flush_session_state()

    async def _flush_session_state(self) -> None:
        try:
            async with self.session_manager._lock:
                self.session_manager.flush_state()
        except Exception:
            # 只在维护边界隔离。同步命令的调用方仍须收到代次冲突。
            logger.exception("探针网关会话刷盘失败")

    async def _timeout_loop(self) -> None:
        cursor = signature_cursor = None
        while True:
            await asyncio.sleep(self._maintenance_interval_s)
            try:
                await self.session_manager.expire_commands(timeout_s=self.command_timeout_s)
            except Exception:
                logger.exception("探针网关命令超时维护失败")
            await self._flush_session_state()
            try:
                await self.session_manager.reclaim_evidence(time_ns() // 1_000_000)
            except Exception:
                logger.exception("取证目录或端侧回收失败，保留待验并重试")
            # P1-12：周期执行遥测留存——阈值驱动回收/降采样/仅聚合，保全设备例外排除。
            try:
                batch = await sweep_retention(
                    held_devices=self.session_manager.evidence_ledger.held_devices, cursor=cursor
                )
                cursor = batch["next_cursor"]
            except Exception:
                logger.exception("探针网关遥测留存执行失败")
            if self.on_signature_sweep is not None:
                try:
                    async with asyncio.timeout(8.0):
                        signature_cursor = await self.on_signature_sweep(signature_cursor)
                except Exception:
                    logger.exception("异步补证恢复失败，下一轮重试")

    def trigger_dispatch_wakeup(self) -> None:
        """Wake the PG outbox dispatch loop immediately (e.g. from Redis pub/sub)."""
        if self._dispatch_wakeup is not None:
            self._dispatch_wakeup.set()

    async def _autonomy_loop(self) -> None:
        from app.db.session import get_session_factory
        from app.services.autonomy_work import drain

        while True:
            try:
                await drain(get_session_factory())
            except Exception:
                logger.exception("自治任务暂不可用，保留持久任务")
            await asyncio.sleep(1)

    async def _dispatch_loop(self) -> None:
        self._dispatch_wakeup = asyncio.Event()
        while self.on_dispatch_tick is not None:
            try:
                await self.on_dispatch_tick(self.session_manager, self.command_timeout_s)
            except Exception:
                logger.exception("探针网关 outbox 轮询失败")
            try:
                await asyncio.wait_for(
                    self._dispatch_wakeup.wait(),
                    timeout=self._dispatch_poll_interval_s,
                )
            except TimeoutError:
                pass
            self._dispatch_wakeup.clear()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        conn_token = uuid.uuid4().hex
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) and len(peer) >= 2 else str(peer or "")
        tls = writer.get_extra_info("ssl_object")
        parser = NDJSONStreamParser(
            max_frame_bytes=MAX_SPOOLED_FRAME_BYTES if tls is not None else MAX_FRAME_BYTES,
            accept_spool=tls is not None,
        )

        try:
            if tls is not None:
                # TLS 1.3 服务端通过客户端证书校验后才发出双向认证确认。
                mutual = self.tls_config.mode == "mtls"
                if mutual and not tls.getpeercert(binary_form=True):
                    return
                writer.write(MTLS_READY_FRAME if mutual else TLS_READY_FRAME)
                await asyncio.wait_for(writer.drain(), timeout=1.0)
            while True:
                chunk = await reader.read(16384)
                if not chunk:
                    break
                messages = parser.feed(chunk)
                close_connection = parser.overflowed
                for msg in messages:
                    started_ns = monotonic_ns()
                    replay_envelope = msg.get("msgType") == "SPOOL_REPLAY"
                    if replay_envelope:
                        # 每次只展开一个补传帧，避免一个 TLS 读批次在认证前批量膨胀。
                        decoded = decode_replay(msg)
                        if decoded is None:
                            close_connection = True
                            break
                        msg = decoded
                    result = await self.session_manager.handle_message(
                        msg,
                        writer=writer,
                        conn_token=conn_token,
                        peer_address=peer_str,
                        **({"replay_envelope": True} if replay_envelope else {}),
                    )
                    delivery_id = msg.get("deliveryId")
                    if delivery_id is not None:
                        status = result.get("status")
                        if status in {
                            "ingested", "duplicate", "verified", "failed", "orphan",
                            "applied", "accepted", "pending",
                        }:
                            # 持久化回调返回和写缓冲排空分开计时。只输出摘要前缀，不改变 ACK 协议。
                            committed_ns = monotonic_ns()
                            logger.debug(
                                "Probe uplink delivery=%.16s durable_ms=%d handle_us=%d result=%s",
                                delivery_id, time_ns() // 1_000_000, (committed_ns - started_ns) // 1000, status,
                            )
                            await self._send_uplink_ack(writer, delivery_id)
                            logger.debug(
                                "Probe uplink delivery=%.16s ack_ms=%d drain_us=%d",
                                delivery_id, time_ns() // 1_000_000, (monotonic_ns() - committed_ns) // 1000,
                            )
                        elif status == "rejected" and result.get("permanent"):
                            # P1-09/10：永久拒收 → 受信终态，探针隔离+GAP；可见告警，不关闭连接。
                            self._permanent_rejections.append(
                                (delivery_id, result.get("reason") or "rejected")
                            )
                            del self._permanent_rejections[:-256]
                            logger.error(
                                "Probe delivery perm-rejected device=%s delivery=%s reason=%s",
                                result.get("device_id"), delivery_id, result.get("reason"),
                            )
                            await self._send_uplink_ack(
                                writer, delivery_id, status="rejected", reason=result.get("reason")
                            )
                        else:
                            logger.warning(
                                "Probe delivery withheld ACK: %s", result.get("reason") or status
                            )
                            close_connection = True
                            break
                    network_sync = result.get("network_sync")
                    if network_sync:
                        frame = {
                            "msgType": "NETWORK_SYNC",
                            "deviceId": result["device_id"],
                            **network_sync,
                        }
                        encoded = json.dumps(frame, separators=(",", ":")) + "\n"
                        writer.write(encoded.encode("utf-8"))
                        await asyncio.wait_for(writer.drain(), timeout=2.0)
                    inventory_sync = result.get("inventory_sync")
                    if inventory_sync and inventory_sync.get("status") == "resync_required":
                        frame = {"msgType": "INVENTORY_RESYNC", "deviceId": result["device_id"],
                                 "afterScanEpochMs": inventory_sync["afterScanEpochMs"]}
                        writer.write((json.dumps(frame, separators=(",", ":")) + "\n").encode("utf-8"))
                        await asyncio.wait_for(writer.drain(), timeout=2.0)
                    if result.get("reason") in {
                        "connection_still_active",
                        "bad_mac",
                        "auth_required",
                        "unknown_device",
                        "device_rebind",
                    }:
                        close_connection = True
                        break
                if close_connection:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("OhosProbeTCPServer client loop error peer=%s", peer_str, exc_info=True)
        finally:
            try:
                await self.session_manager.release_connection(conn_token)
            except Exception:
                logger.exception("探针连接状态清理失败")
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            if task is not None:
                self._client_tasks.discard(task)


    async def _send_uplink_ack(
        self, writer: asyncio.StreamWriter, delivery_id: str,
        status: str = "committed", reason: str | None = None,
    ) -> None:
        # P1-09/10：committed=已落库可丢弃；rejected=受信永久终态，探针隔离+GAP，不再无限重试。
        frame: dict[str, Any] = {"msgType": "UPLINK_ACK", "deliveryId": delivery_id, "status": status}
        if reason:
            frame["reason"] = reason
        writer.write((json.dumps(frame, separators=(",", ":")) + "\n").encode("utf-8"))
        await asyncio.wait_for(writer.drain(), timeout=2.0)


def runtime_state_path() -> str:
    """Durable session file for the process-wide manager. Tests pass their own path."""
    configured = (os.environ.get("OHOS_PROBE_STATE_PATH") or "").strip()
    if configured:
        return configured
    # 镜像平铺于 /app/app，源码位于 soc/backend/app。镜像使用 Compose 同一持久化目录。
    backend = Path(__file__).resolve().parents[3]
    if backend == Path("/app"):
        return str(backend / "data" / "probe-state" / "sessions.json")
    return str(backend.parent / "data" / "ohos_probe_state.json")


_DEFAULT_SESSION_MANAGER = OhosProbeSessionManager(state_path=runtime_state_path())
_DEFAULT_SERVER: OhosProbeTCPServer | None = None


def get_ohos_probe_session_manager() -> OhosProbeSessionManager:
    return _DEFAULT_SESSION_MANAGER


def get_ohos_probe_server(
    *,
    host: str = "127.0.0.1",
    port: int = 9527,
    tls_config: ProbeTlsConfig | None = None,
) -> OhosProbeTCPServer:
    global _DEFAULT_SERVER
    if _DEFAULT_SERVER is None:
        _DEFAULT_SERVER = OhosProbeTCPServer(
            host=host,
            port=port,
            session_manager=_DEFAULT_SESSION_MANAGER,
            tls_config=tls_config,
        )
    elif tls_config is not None and not _DEFAULT_SERVER.is_running:
        # 适配器可以早于应用 lifespan 取得同一个实例。
        _DEFAULT_SERVER.host = host
        _DEFAULT_SERVER.port = port
        _DEFAULT_SERVER.tls_config = tls_config
    return _DEFAULT_SERVER

OhosProbeServer = OhosProbeTCPServer


def get_probe_server(
    *,
    bind_host: str = "127.0.0.1",
    bind_port: int = 9527,
    tls_config: ProbeTlsConfig | None = None,
) -> OhosProbeTCPServer:
    return get_ohos_probe_server(host=bind_host, port=bind_port, tls_config=tls_config)
