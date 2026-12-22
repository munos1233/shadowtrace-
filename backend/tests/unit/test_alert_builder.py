"""AlertBuilder keeps probe events atomic and does not drop identity-poor telemetry."""

from __future__ import annotations

from app.ingestion.alert_builder import AlertBuilder


def test_probe_events_do_not_share_an_hour_bucket() -> None:
    builder = AlertBuilder()
    alerts = builder.build(
        [
            {
                "msgType": "SECURITY_EVENT",
                "eventId": "evt-1",
                "deviceId": "board-a",
                "hostname": "board-a",
                "timestampMs": 1_700_000_000_000,
                "source": {"eventName": "PROC_EXEC"},
            },
            {
                "msgType": "SECURITY_EVENT",
                "eventId": "evt-2",
                "deviceId": "board-a",
                "hostname": "board-a",
                "timestampMs": 1_700_000_100_000,
                "source": {"eventName": "PROC_EXEC"},
            },
        ]
    )
    assert len(alerts) == 2
    assert {alert["source_type"] for alert in alerts} == {"ohos_probe"}
    assert {alert["records"][0]["eventId"] for alert in alerts} == {"evt-1", "evt-2"}


def test_telemetry_without_entity_fields_is_kept() -> None:
    builder = AlertBuilder()
    alerts = builder.build(
        [
            {
                "action": "process_create",
                "logged_at": "2026-01-01T00:10:00+00:00",
            }
        ]
    )
    assert len(alerts) == 1
    assert alerts[0]["source_type"] == "file"
    assert alerts[0]["records"][0]["action"] == "process_create"


def test_same_telemetry_identity_still_merges_inside_the_hour() -> None:
    builder = AlertBuilder()
    alerts = builder.build(
        [
            {
                "hostname": "host-a",
                "action": "process_create",
                "source_type": "file",
                "logged_at": "2026-01-01T00:10:00+00:00",
                "record_id": "a",
            },
            {
                "hostname": "host-a",
                "action": "process_create",
                "source_type": "file",
                "logged_at": "2026-01-01T00:20:00+00:00",
                "record_id": "b",
            },
            {
                "hostname": "host-a",
                "pid": 42,
                "action": "process_create",
                "source_type": "file",
                "logged_at": "2026-01-01T00:30:00+00:00",
                "record_id": "c",
            },
        ]
    )
    assert len(alerts) == 2
    sizes = sorted(len(alert["records"]) for alert in alerts)
    assert sizes == [1, 2]


def test_declared_source_type_is_not_rewritten_to_file() -> None:
    builder = AlertBuilder()
    alerts = builder.build(
        [
            {
                "hostname": "host-a",
                "action": "file_access",
                "source_type": "archive",
                "logged_at": "2026-01-01T00:10:00+00:00",
            }
        ]
    )
    assert alerts[0]["source_type"] == "archive"
