#!/usr/bin/env python3
"""Local simulated OpenHarmony EDR Probe integration demo loop.

Connects to the SOC embedded TCP/TLS probe gateway (:9527 by default), sends a
calibrated HEARTBEAT plus a write -> execute -> connect behavior chain and a
high-severity DSoftBus authentication alert, verifies durable UPLINK_ACKs, and
polls the SOC REST API to confirm observation ingest, incident correlation, and
console visibility.

Usage (loopback plain dev backend)::

    python3 scripts/seed_probe_demo.py \\
        --probe-host 127.0.0.1 --probe-port 9527 \\
        --tls-mode loopback-plain \\
        --api-base-url http://127.0.0.1:8000 \\
        --auth-token bootstrap-token

Usage (loopback TLS with HMAC credentials)::

    python3 scripts/seed_probe_demo.py \\
        --probe-host 127.0.0.1 --probe-port 9527 \\
        --tls-mode tls --ca-cert /path/to/ca.pem \\
        --probe-token "$OHOS_PROBE_TOKEN" \\
        --device-secret "$DEMO_DEVICE_SECRET" \\
        --api-base-url http://127.0.0.1:8000 \\
        --auth-token bootstrap-token
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_BACKEND = _ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.adapters.ohos_probe.command import device_mac, message_mac  # noqa: E402
from app.adapters.ohos_probe.protocol import normalize_ndjson_frame  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger("seed_probe_demo")

DEFAULT_DEVICE_ID = "ohos-demo-board-01"
DEFAULT_BOOT_ID = "11111111-2222-3333-4444-555555555555"
DEFAULT_OBSERVER_ID = "88-1000"
DEFAULT_TENANT_ID = "ohos"


def make_delivery_id(seed_key: str) -> str:
    """Return a deterministic 64-hex deliveryId matching protocol.is_delivery_id."""
    return hashlib.sha256(seed_key.encode("utf-8")).hexdigest()


def sign_probe_frame(
    message: dict[str, Any],
    *,
    probe_token: str = "",
    device_secret: str = "",
) -> dict[str, Any]:
    """Return a shallow copy signed with deviceMac and mac when credentials are set."""
    signed = dict(message)
    if device_secret:
        signed["deviceMac"] = device_mac(device_secret, signed)
    if probe_token:
        signed["mac"] = message_mac(probe_token, signed)
    return signed


def build_heartbeat_frame(
    *,
    device_id: str = DEFAULT_DEVICE_ID,
    boot_id: str = DEFAULT_BOOT_ID,
    observer_id: str = DEFAULT_OBSERVER_ID,
    timestamp_ms: int | None = None,
    collected_total: int = 4,
) -> dict[str, Any]:
    """Build a healthy v1.1 HEARTBEAT frame for fleet registration."""
    now_ms = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    return {
        "msgType": "HEARTBEAT",
        "schemaVersion": "1.1",
        "deviceId": device_id,
        "bootId": boot_id,
        "processObserverId": observer_id,
        "osVersion": "OpenHarmony-7.0",
        "probeBuildVersion": "demo-1.0",
        "kernelVersion": "5.10.0-ohos",
        "uptimeSec": 3600,
        "timestampMs": now_ms,
        "stats": {
            "collectedTotal": collected_total,
            "ruleMatchedTotal": 1,
            "iocMatchedTotal": 0,
            "droppedQueueFull": 0,
        },
        "collectionCoverage": {
            "fileWatch": {"status": "ok", "sampledAtMs": now_ms},
            "sourceHealth": {
                "sampledSteadyMs": now_ms,
                "process": "ok",
                "file": "ok",
                "network": "ok",
            },
        },
    }


def build_demo_chain_frames(
    *,
    device_id: str = DEFAULT_DEVICE_ID,
    boot_id: str = DEFAULT_BOOT_ID,
    observer_id: str = DEFAULT_OBSERVER_ID,
    run_id: str = "demo",
    base_timestamp_ms: int | None = None,
    pid: int = 4102,
    start_ticks: int = 9_007_199_254_741_001,
    remote_ip: str = "192.0.2.88",
    remote_port: int = 443,
) -> list[dict[str, Any]]:
    """Build a calibrated 3-step write -> execute -> connect sequence.

    Timestamps increase monotonically by 1000ms for the same process generation
    and file object version so CorrelationWorker publishes a ProbeIncident.
    """
    base_ms = int(time.time() * 1000) - 5000 if base_timestamp_ms is None else base_timestamp_ms
    target_path = f"/data/local/tmp/st-demo-{run_id}"
    file_digest = hashlib.sha256(f"shadowtrace-demo:{run_id}".encode()).hexdigest()
    file_object_id = f"25:{pid}"
    identity = {
        "pid": pid,
        "uid": 2000,
        "exePath": target_path,
        "startTicks": start_ticks,
        "execGen": 1,
        "bundleName": "com.demo.loader",
    }
    version = {
        "fileObjectId": file_object_id,
        "fileContentStamp": f"25:{pid}:1",
        "fileChangeStamp": f"11:{pid}",
        "sha256": file_digest,
    }

    steps: tuple[tuple[str, str, str, str, str, dict[str, Any]], ...] = (
        (
            "write",
            "A2_FILE",
            "KERNEL_AUDIT",
            "FS",
            "FILE_CLOSE_WRITE",
            {
                "filePath": target_path,
                "fileIdentitySource": "kernel_object",
                **version,
            },
        ),
        (
            "exec",
            "A1_PROCESS",
            "KERNEL_NETLINK",
            "PROC",
            "PROC_EXEC",
            {
                "fileIdentitySource": "proc_exe_snapshot",
                "success": True,
                **version,
            },
        ),
        (
            "connect",
            "A3_NETWORK",
            "KERNEL_PROCFS",
            "NET",
            "TCP_CONNECTION",
            {
                "proto": "TCP",
                "remoteIp": remote_ip,
                "remotePort": remote_port,
                "state": "ESTABLISHED",
            },
        ),
    )

    frames: list[dict[str, Any]] = []
    for index, (step_name, category, layer, domain, event_name, payload) in enumerate(steps):
        event_id = f"demo-{run_id}-{step_name}"
        frames.append(
            {
                "msgType": "SECURITY_EVENT",
                "schemaVersion": "1.1",
                "deviceId": device_id,
                "bootId": boot_id,
                "processObserverId": observer_id,
                "eventId": event_id,
                "deliveryId": make_delivery_id(f"{device_id}:{event_id}"),
                "timestampMs": base_ms + index * 1000,
                "osVersion": "OpenHarmony-7.0",
                "category": category,
                "source": {"layer": layer, "domain": domain, "eventName": event_name},
                "subject": dict(identity),
                "payload": payload,
                "detection": {"severity": "LOW", "confidence": 20, "iocMatched": False},
            }
        )
    return frames


def build_demo_alert_frame(
    *,
    device_id: str = DEFAULT_DEVICE_ID,
    boot_id: str = DEFAULT_BOOT_ID,
    observer_id: str = DEFAULT_OBSERVER_ID,
    run_id: str = "demo",
    timestamp_ms: int | None = None,
) -> dict[str, Any]:
    """Build a calibrated high-severity DSoftBus auth-failure alert frame."""
    now_ms = int(time.time() * 1000) - 1000 if timestamp_ms is None else timestamp_ms
    event_id = f"demo-{run_id}-alert"
    return {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.1",
        "deviceId": device_id,
        "bootId": boot_id,
        "processObserverId": observer_id,
        "eventId": event_id,
        "deliveryId": make_delivery_id(f"{device_id}:{event_id}"),
        "timestampMs": now_ms,
        "osVersion": "OpenHarmony-7.0",
        "category": "B1_DSOFTBUS",
        "source": {"layer": "HILOG", "domain": "DSOFTBUS", "eventName": "DSOFTBUS_AUTH_FAIL"},
        "subject": {"uid": 3058, "pid": 599, "tokenId": 87},
        "payload": {
            "authOutcome": "failure",
            "ERROR_CODE": 426442736,
            "TO_CALL_PKG": "com.demo.untrusted",
        },
        "detection": {
            "severity": "HIGH",
            "confidence": 85,
            "ruleMatched": True,
            "ruleId": "dsoftbus_auth_fail",
            "iocMatched": False,
        },
    }


def build_ssl_context(
    *,
    tls_mode: str,
    ca_cert: str = "",
    client_cert: str = "",
    client_key: str = "",
) -> ssl.SSLContext | None:
    """Create a client SSLContext matching the probe server TLS mode."""
    mode = tls_mode.strip().lower()
    if mode == "loopback-plain":
        return None
    if mode not in {"tls", "mtls"}:
        raise ValueError(
            f"Unsupported tls_mode={tls_mode!r}; expected tls, mtls, or loopback-plain"
        )
    if not ca_cert:
        raise ValueError(f"--ca-cert is required when --tls-mode={mode}")
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if mode == "mtls":
        if not client_cert or not client_key:
            raise ValueError("--client-cert and --client-key are required when --tls-mode=mtls")
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
    return ctx


async def send_probe_frames(
    *,
    host: str,
    port: int,
    heartbeat: dict[str, Any],
    events: list[dict[str, Any]],
    tls_mode: str = "loopback-plain",
    ca_cert: str = "",
    client_cert: str = "",
    client_key: str = "",
    server_hostname: str | None = None,
    probe_token: str = "",
    device_secret: str = "",
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Connect to OhosProbeTCPServer, send heartbeat + events, and collect UPLINK_ACKs."""
    ssl_ctx = build_ssl_context(
        tls_mode=tls_mode,
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
    )
    open_kwargs: dict[str, Any] = {}
    if ssl_ctx is not None:
        open_kwargs["ssl"] = ssl_ctx
        if server_hostname:
            open_kwargs["server_hostname"] = server_hostname

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, **open_kwargs),
        timeout=timeout_s,
    )
    acked: list[str] = []
    tls_ready: dict[str, Any] | None = None
    try:
        if ssl_ctx is not None:
            raw_ready = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
            if not raw_ready:
                raise RuntimeError("Probe gateway closed connection before TLS_READY")
            tls_ready = json.loads(raw_ready.decode("utf-8"))
            expected_mutual = 1 if tls_mode.strip().lower() == "mtls" else 0
            if (
                tls_ready.get("msgType") != "TLS_READY"
                or tls_ready.get("mutual") != expected_mutual
            ):
                raise RuntimeError(f"Unexpected TLS readiness frame: {tls_ready!r}")

        hb_signed = sign_probe_frame(
            heartbeat, probe_token=probe_token, device_secret=device_secret
        )
        hb_wire = normalize_ndjson_frame(hb_signed)
        if hb_wire is None:
            raise ValueError("Heartbeat frame failed NDJSON normalization")
        writer.write(hb_wire.encode("utf-8"))
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        for event in events:
            outbound = dict(event)
            if ssl_ctx is None:
                # Server security invariant: reliable deliveryId / UPLINK_ACK is
                # restricted to TLS/mTLS connections; cleartext loopback omits it.
                outbound.pop("deliveryId", None)
            signed_event = sign_probe_frame(
                outbound, probe_token=probe_token, device_secret=device_secret
            )
            wire = normalize_ndjson_frame(signed_event)
            if wire is None:
                raise ValueError(
                    f"Event frame {event.get('eventId')!r} failed NDJSON normalization"
                )
            writer.write(wire.encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)

            expected_delivery_id = signed_event.get("deliveryId")
            if expected_delivery_id:
                raw_ack = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
                if not raw_ack:
                    raise RuntimeError(
                        f"Probe gateway closed stream before UPLINK_ACK for "
                        f"{event.get('eventId')!r}"
                    )
                ack = json.loads(raw_ack.decode("utf-8"))
                if (
                    ack.get("msgType") != "UPLINK_ACK"
                    or ack.get("deliveryId") != expected_delivery_id
                    or ack.get("status") != "committed"
                ):
                    raise RuntimeError(
                        f"Expected committed UPLINK_ACK for {expected_delivery_id}, got {ack!r}"
                    )
                acked.append(str(expected_delivery_id))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    return {
        "tls_ready": tls_ready,
        "heartbeat_sent": True,
        "events_sent": len(events),
        "ack_supported": ssl_ctx is not None,
        "acked_deliveries": acked,
    }


def _http_get_json(url: str, *, auth_token: str, timeout_s: float = 10.0) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw) if raw else {}
            if not isinstance(data, dict):
                raise RuntimeError(f"Expected JSON object from {url}, got {type(data).__name__}")
            return data
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"GET {url} failed with HTTP {exc.code}: {body}") from exc


def verify_console_visibility(
    *,
    api_base_url: str,
    auth_token: str,
    device_id: str,
    tenant_id: str,
    expected_min_observations: int,
    timeout_s: float = 20.0,
    poll_interval_s: float = 0.5,
) -> dict[str, Any]:
    """Poll SOC REST API until connector, observations, alert, and incident are visible."""
    base = api_base_url.rstrip("/")
    deadline = time.monotonic() + timeout_s
    last_state: dict[str, Any] = {}

    while True:
        connectors_resp = _http_get_json(f"{base}/api/v1/connectors", auth_token=auth_token)
        connector_ids = [
            str(item.get("connector_id"))
            for item in connectors_resp.get("items", [])
            if isinstance(item, dict)
        ]
        connector_visible = device_id in connector_ids

        obs_query = urllib.parse.urlencode(
            {
                "source_tenant_id": tenant_id,
                "connector_id": device_id,
                "page_size": 50,
            }
        )
        obs_resp = _http_get_json(
            f"{base}/api/v1/behavior-observations?{obs_query}",
            auth_token=auth_token,
        )
        obs_total = int(obs_resp.get("total", 0))

        events_resp = _http_get_json(
            f"{base}/api/v1/events?page_size=20",
            auth_token=auth_token,
        )
        event_ids: list[str] = []
        for item in events_resp.get("items", []):
            if not isinstance(item, dict):
                continue
            eid = str(item.get("event_id") or "")
            if not eid:
                continue
            detail = _http_get_json(
                f"{base}/api/v1/events/{urllib.parse.quote(eid, safe='')}",
                auth_token=auth_token,
            )
            ev = detail.get("event") if isinstance(detail.get("event"), dict) else detail
            ref = ev.get("creation_source_ref") if isinstance(ev, dict) else None
            if isinstance(ref, dict) and ref.get("connector_id") == device_id:
                event_ids.append(eid)

        inc_query = urllib.parse.urlencode({"device": device_id, "page_size": 20})
        incidents_resp = _http_get_json(
            f"{base}/api/v1/incidents?{inc_query}",
            auth_token=auth_token,
        )
        incident_ids = [
            str(item.get("incident_id"))
            for item in incidents_resp.get("incidents", [])
            if isinstance(item, dict) and item.get("device_id") == device_id
        ]

        last_state = {
            "connector_visible": connector_visible,
            "observation_total": obs_total,
            "event_ids": event_ids,
            "incident_ids": incident_ids,
        }
        if (
            connector_visible
            and obs_total >= expected_min_observations
            and bool(event_ids)
            and bool(incident_ids)
        ):
            return last_state

        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"Console visibility verification timed out after {timeout_s:.1f}s "
                f"(device_id={device_id}, tenant_id={tenant_id}): {last_state}"
            )
        time.sleep(poll_interval_s)


def _resolve_device_secret(device_id: str, explicit_secret: str) -> str:
    if explicit_secret:
        return explicit_secret
    inline = (os.environ.get("OHOS_PROBE_DEVICES") or "").strip()
    if inline:
        try:
            parsed = json.loads(inline)
            source = parsed.get("devices") if isinstance(parsed.get("devices"), dict) else parsed
            if isinstance(source, dict) and isinstance(source.get(device_id), str):
                return str(source[device_id]).strip()
        except json.JSONDecodeError:
            pass
    reg_path = (os.environ.get("OHOS_PROBE_DEVICE_REGISTRY") or "").strip()
    if reg_path and Path(reg_path).is_file():
        try:
            parsed = json.loads(Path(reg_path).read_text(encoding="utf-8"))
            source = parsed.get("devices") if isinstance(parsed.get("devices"), dict) else parsed
            if isinstance(source, dict) and isinstance(source.get(device_id), str):
                return str(source[device_id]).strip()
        except (OSError, json.JSONDecodeError):
            pass
    return ""


async def run_demo_loop(
    *,
    probe_host: str,
    probe_port: int,
    tls_mode: str,
    ca_cert: str,
    client_cert: str,
    client_key: str,
    server_hostname: str | None,
    probe_token: str,
    device_secret: str,
    device_id: str,
    tenant_id: str,
    run_id: str,
    api_base_url: str,
    auth_token: str,
    timeout_s: float,
    skip_api_verify: bool,
) -> dict[str, Any]:
    """Execute the full probe -> ingest -> correlate -> console verification loop."""
    now_ms = int(time.time() * 1000)
    heartbeat = build_heartbeat_frame(device_id=device_id, timestamp_ms=now_ms)
    chain_frames = build_demo_chain_frames(
        device_id=device_id,
        run_id=run_id,
        base_timestamp_ms=now_ms - 5000,
    )
    alert_frame = build_demo_alert_frame(
        device_id=device_id,
        run_id=run_id,
        timestamp_ms=now_ms - 1000,
    )
    events = [*chain_frames, alert_frame]

    wire_result = await send_probe_frames(
        host=probe_host,
        port=probe_port,
        heartbeat=heartbeat,
        events=events,
        tls_mode=tls_mode,
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
        server_hostname=server_hostname,
        probe_token=probe_token,
        device_secret=device_secret,
        timeout_s=timeout_s,
    )
    logger.info(
        "Probe frames committed device=%s acked=%d mode=%s",
        device_id,
        len(wire_result["acked_deliveries"]),
        tls_mode,
    )

    result: dict[str, Any] = {
        "device_id": device_id,
        "run_id": run_id,
        "tls_mode": tls_mode,
        **wire_result,
    }
    if not skip_api_verify:
        console = verify_console_visibility(
            api_base_url=api_base_url,
            auth_token=auth_token,
            device_id=device_id,
            tenant_id=tenant_id,
            expected_min_observations=len(events),
            timeout_s=timeout_s,
        )
        result["console"] = console
    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Simulate a local OpenHarmony EDR Probe over TCP/TLS to verify "
            "ingest, observation projection, incident correlation, and console visibility."
        )
    )
    parser.add_argument("--probe-host", default=os.environ.get("OHOS_PROBE_BIND_HOST", "127.0.0.1"))
    parser.add_argument(
        "--probe-port",
        type=int,
        default=int(os.environ.get("OHOS_PROBE_BIND_PORT", "9527")),
    )
    parser.add_argument(
        "--tls-mode",
        choices=("tls", "mtls", "loopback-plain"),
        default=os.environ.get("OHOS_PROBE_TLS_MODE", "loopback-plain"),
    )
    parser.add_argument("--ca-cert", default=os.environ.get("OHOS_PROBE_TLS_CA", ""))
    parser.add_argument("--client-cert", default=os.environ.get("OHOS_PROBE_CLIENT_CERT", ""))
    parser.add_argument("--client-key", default=os.environ.get("OHOS_PROBE_CLIENT_KEY", ""))
    parser.add_argument("--server-hostname", default=None)
    parser.add_argument("--probe-token", default=os.environ.get("OHOS_PROBE_TOKEN", ""))
    parser.add_argument("--device-secret", default=os.environ.get("OHOS_PROBE_DEVICE_SECRET", ""))
    parser.add_argument("--device-id", default=DEFAULT_DEVICE_ID)
    parser.add_argument("--tenant-id", default=DEFAULT_TENANT_ID)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--api-base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--auth-token", default="bootstrap-token")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument(
        "--skip-api-verify",
        action="store_true",
        help="Send and verify wire UPLINK_ACKs only; skip REST console polling.",
    )
    parser.add_argument(
        "--dump-frames",
        action="store_true",
        help="Print generated NDJSON frames to stdout without opening a socket.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    run_id = args.run_id.strip() or uuid.uuid4().hex[:8]
    secret = _resolve_device_secret(args.device_id, args.device_secret)

    if args.dump_frames:
        now_ms = int(time.time() * 1000)
        frames = [
            build_heartbeat_frame(device_id=args.device_id, timestamp_ms=now_ms),
            *build_demo_chain_frames(
                device_id=args.device_id,
                run_id=run_id,
                base_timestamp_ms=now_ms - 5000,
            ),
            build_demo_alert_frame(
                device_id=args.device_id,
                run_id=run_id,
                timestamp_ms=now_ms - 1000,
            ),
        ]
        for frame in frames:
            signed = sign_probe_frame(frame, probe_token=args.probe_token, device_secret=secret)
            wire = normalize_ndjson_frame(signed)
            if wire is None:
                raise SystemExit("Generated frame failed NDJSON normalization")
            sys.stdout.write(wire)
        return 0

    try:
        summary = asyncio.run(
            run_demo_loop(
                probe_host=args.probe_host,
                probe_port=args.probe_port,
                tls_mode=args.tls_mode,
                ca_cert=args.ca_cert,
                client_cert=args.client_cert,
                client_key=args.client_key,
                server_hostname=args.server_hostname,
                probe_token=args.probe_token,
                device_secret=secret,
                device_id=args.device_id,
                tenant_id=args.tenant_id,
                run_id=run_id,
                api_base_url=args.api_base_url,
                auth_token=args.auth_token,
                timeout_s=args.timeout,
                skip_api_verify=args.skip_api_verify,
            )
        )
    except (OSError, RuntimeError, ValueError) as exc:
        logger.error("Probe demo loop failed: %s", exc)
        return 1

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
