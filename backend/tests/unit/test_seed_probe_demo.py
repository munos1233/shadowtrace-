"""Tests for scripts/seed_probe_demo.py frame builders, wire ingest, and correlation."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import func, select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import timeline_db as timeline_db
from test_ohos_probe_tls import certificates as certificates

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import seed_probe_demo as demo  # noqa: E402

from app.adapters.ohos_probe.command import verify_uplink_device  # noqa: E402
from app.adapters.ohos_probe.protocol import (  # noqa: E402
    is_delivery_id,
    normalize_ndjson_frame,
    parse_ndjson_line,
)
from app.adapters.ohos_probe.runtime import install_probe_hooks  # noqa: E402
from app.adapters.ohos_probe.server import (  # noqa: E402
    OhosProbeSessionManager,
    OhosProbeTCPServer,
    ProbeTlsConfig,
)
from app.adapters.ohos_probe.translator import (  # noqa: E402
    build_source_alert,
    translate_security_event,
)
from app.db import models as orm  # noqa: E402
from app.ingestion.probe_telemetry import requires_security_event  # noqa: E402
from app.services import correlation_worker, incident_publication  # noqa: E402

DEMO_TOKEN = "demo-probe-shared-token"
DEMO_SECRET = "demo-probe-device-secret"


def test_frame_builders_produce_valid_ndjson_and_calibrated_translations() -> None:
    base_ms = 1_780_000_000_000
    hb = demo.build_heartbeat_frame(device_id="demo-board-1", timestamp_ms=base_ms + 5000)
    chain = demo.build_demo_chain_frames(
        device_id="demo-board-1", run_id="unit01", base_timestamp_ms=base_ms
    )
    alert = demo.build_demo_alert_frame(
        device_id="demo-board-1", run_id="unit01", timestamp_ms=base_ms + 3000
    )

    assert hb["msgType"] == "HEARTBEAT"
    assert len(chain) == 3
    assert [f["timestampMs"] for f in chain] == [base_ms, base_ms + 1000, base_ms + 2000]
    assert [f["source"]["eventName"] for f in chain] == [
        "FILE_CLOSE_WRITE",
        "PROC_EXEC",
        "TCP_CONNECTION",
    ]
    assert chain[0]["payload"]["fileObjectId"] == chain[1]["payload"]["fileObjectId"]
    assert chain[0]["payload"]["fileContentStamp"] == chain[1]["payload"]["fileContentStamp"]
    assert chain[0]["subject"]["pid"] == chain[1]["subject"]["pid"] == chain[2]["subject"]["pid"]

    for frame in (hb, *chain, alert):
        wire = normalize_ndjson_frame(frame)
        assert wire is not None
        parsed = parse_ndjson_line(wire)
        assert parsed is not None
        assert parsed["msgType"] == frame["msgType"]

    for frame in (*chain, alert):
        assert is_delivery_id(frame["deliveryId"])
        translated = translate_security_event(frame)
        assert translated.accepted, translated
        source_alert = build_source_alert(translated)
        assert source_alert.reference.connector_id == "demo-board-1"

    alert_translated = translate_security_event(alert)
    alert_normalized = build_source_alert(alert_translated).normalized
    assert alert_normalized["severity"] in {"high", "critical"}
    assert requires_security_event(alert_normalized)


def test_sign_probe_frame_passes_real_hmac_verification() -> None:
    frame = demo.build_demo_alert_frame(device_id="demo-board-hmac", run_id="sig01")
    signed = demo.sign_probe_frame(frame, probe_token=DEMO_TOKEN, device_secret=DEMO_SECRET)

    assert "mac" not in frame and "deviceMac" not in frame
    assert verify_uplink_device(signed, DEMO_TOKEN, DEMO_SECRET)

    tampered = dict(signed, eventId="tampered-id")
    assert not verify_uplink_device(tampered, DEMO_TOKEN, DEMO_SECRET)


@pytest.mark.asyncio
async def test_send_probe_frames_loopback_plain_wire_and_acks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("OHOS_PROBE_TOKEN", DEMO_TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"demo-board-plain": DEMO_SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "plain_state.json"))
    ingested_ids: list[str] = []

    async def _durable_ingest(translated) -> bool:
        assert translated.accepted and translated.source_reference is not None
        ingested_ids.append(translated.source_reference.source_object_id)
        return True

    manager.set_event_ingest_callback(_durable_ingest, durable=True)
    server = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=ProbeTlsConfig(mode="loopback-plain"),
    )
    await server.start()
    assert server.is_running, server.bind_error
    try:
        hb = demo.build_heartbeat_frame(device_id="demo-board-plain")
        events = [
            *demo.build_demo_chain_frames(device_id="demo-board-plain", run_id="plain1"),
            demo.build_demo_alert_frame(device_id="demo-board-plain", run_id="plain1"),
        ]
        result = await demo.send_probe_frames(
            host="127.0.0.1",
            port=server.bound_port,
            heartbeat=hb,
            events=events,
            tls_mode="loopback-plain",
            probe_token=DEMO_TOKEN,
            device_secret=DEMO_SECRET,
            timeout_s=5.0,
        )
        assert result["tls_ready"] is None
        assert result["ack_supported"] is False
        assert result["events_sent"] == 4
        assert result["acked_deliveries"] == []
        async with asyncio.timeout(3.0):
            while len(ingested_ids) < 4:
                await asyncio.sleep(0.02)
        assert ingested_ids == [e["eventId"] for e in events]
        session = manager.get_session("demo-board-plain")
        assert session is not None
        assert session.os_version == "OpenHarmony-7.0"
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_send_probe_frames_tls_wire_handshake_and_acks(
    certificates: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    device_id = "demo-board-tls"
    monkeypatch.setenv("OHOS_PROBE_TOKEN", DEMO_TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({device_id: DEMO_SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "tls_state.json"))
    ingested_ids: list[str] = []

    async def _durable_ingest(translated) -> bool:
        assert translated.accepted and translated.source_reference is not None
        ingested_ids.append(translated.source_reference.source_object_id)
        return True

    manager.set_event_ingest_callback(_durable_ingest, durable=True)
    tls_cfg = ProbeTlsConfig(
        mode="tls",
        certificate=str(certificates / "server.pem"),
        private_key=str(certificates / "server.key"),
    )
    server = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=tls_cfg,
    )
    await server.start()
    assert server.is_running, server.bind_error
    try:
        hb = demo.build_heartbeat_frame(device_id=device_id)
        events = [
            *demo.build_demo_chain_frames(device_id=device_id, run_id="tls1"),
            demo.build_demo_alert_frame(device_id=device_id, run_id="tls1"),
        ]
        result = await demo.send_probe_frames(
            host="127.0.0.1",
            port=server.bound_port,
            heartbeat=hb,
            events=events,
            tls_mode="tls",
            ca_cert=str(certificates / "root.pem"),
            probe_token=DEMO_TOKEN,
            device_secret=DEMO_SECRET,
            timeout_s=5.0,
        )
        assert result["tls_ready"] == {"msgType": "TLS_READY", "mutual": 0}
        assert result["acked_deliveries"] == [e["deliveryId"] for e in events]
        assert ingested_ids == [e["eventId"] for e in events]
    finally:
        await server.stop()


def test_dump_frames_cli_outputs_valid_ndjson(capsys: pytest.CaptureFixture[str]) -> None:
    rc = demo.main(["--dump-frames", "--device-id", "cli-board", "--run-id", "cli01"])
    assert rc == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 5
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["msgType"] == "HEARTBEAT"
    assert all(item["msgType"] == "SECURITY_EVENT" for item in parsed[1:])
    assert all(item["deviceId"] == "cli-board" for item in parsed)


@pytest.mark.asyncio
async def test_seed_probe_demo_real_pg_ingest_and_correlation(
    timeline_db, harness, certificates: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """End-to-end TLS wire ingest -> BehaviorObservation -> ProbeIncident + SecurityEvent."""
    device_id = "board"
    monkeypatch.setenv("OHOS_PROBE_TOKEN", DEMO_TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({device_id: DEMO_SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "e2e_state.json"))
    server = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=ProbeTlsConfig(
            mode="tls",
            certificate=str(certificates / "server.pem"),
            private_key=str(certificates / "server.key"),
        ),
    )
    install_probe_hooks(server)
    await server.start()
    assert server.is_running, server.bind_error
    try:
        base_ms = 1_780_000_000_000
        hb = demo.build_heartbeat_frame(device_id=device_id, timestamp_ms=base_ms + 5000)
        events = [
            *demo.build_demo_chain_frames(
                device_id=device_id, run_id="pgloop", base_timestamp_ms=base_ms
            ),
            demo.build_demo_alert_frame(
                device_id=device_id, run_id="pgloop", timestamp_ms=base_ms + 3000
            ),
        ]
        wire = await demo.send_probe_frames(
            host="127.0.0.1",
            port=server.bound_port,
            heartbeat=hb,
            events=events,
            tls_mode="tls",
            ca_cert=str(certificates / "root.pem"),
            probe_token=DEMO_TOKEN,
            device_secret=DEMO_SECRET,
            timeout_s=10.0,
        )
        assert len(wire["acked_deliveries"]) == 4
    finally:
        await server.stop()

    for _ in range(20):
        if not await correlation_worker.drain_once(timeline_db):
            break

    async with timeline_db() as db:
        source_count = await db.scalar(
            select(func.count())
            .select_from(orm.SourceObject)
            .where(orm.SourceObject.connector_id == device_id)
        )
        obs_count = await db.scalar(
            select(func.count())
            .select_from(orm.BehaviorObservation)
            .where(orm.BehaviorObservation.connector_id == device_id)
        )
        event_count = await db.scalar(select(func.count()).select_from(orm.SecurityEvent))
        incidents = list(
            await db.scalars(
                select(orm.ProbeIncident).where(
                    orm.ProbeIncident.device_id == device_id,
                    incident_publication.current_evidence(orm.ProbeIncident.observation_ids),
                )
            )
        )

    assert source_count == 4
    assert obs_count == 4
    assert event_count >= 1
    assert len(incidents) == 1
    assert incidents[0].file_path == "/data/local/tmp/st-demo-pgloop"
    assert [step["relation_code"] for step in incidents[0].timeline] == [
        "process_write",
        "execution",
        "connection",
    ]
