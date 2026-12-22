import json

import pytest

from app.adapters.ohos_probe.adapter import _command_body
from app.adapters.ohos_probe.command import (
    HOST_ISOLATION_OPERATIONS,
    ProbeCommandValidationError,
    build_command_frame,
    command_mac,
)


@pytest.mark.parametrize("op", sorted(HOST_ISOLATION_OPERATIONS))
def test_host_isolation_emits_signed_standalone_frame(op):
    operations = [{"op": op, "params": {}}]
    assert _command_body(op, {"parameters": {}, "target_type": "host"}, "host:rk3568.lab") == (operations, None)
    frame, line = build_command_frame(
        command_id="isolation-test",
        timestamp_ms=1700000000123,
        token="test-token",
        operations=operations,
    )
    assert frame["operations"] == operations
    assert frame["mac"] == command_mac(
        "test-token", "isolation-test", 1700000000123, operations, None
    )
    assert line.endswith("\n") and json.loads(line) == frame


@pytest.mark.parametrize("params", [{"address": "192.0.2.42"}, [], None])
def test_host_isolation_rejects_caller_parameters(params):
    with pytest.raises(ProbeCommandValidationError, match="empty"):
        build_command_frame(
            command_id="invalid-isolation",
            operations=[{"op": "ISOLATE_HOST", "params": params}],
        )


@pytest.mark.parametrize(
    ("extra", "ioc"),
    [
        ([{"op": "GET_HOST_ISOLATION", "params": {}}], None),
        ([], {"version": "test"}),
    ],
)
def test_host_isolation_rejects_mixed_batch(extra, ioc):
    with pytest.raises(ProbeCommandValidationError, match="standalone"):
        build_command_frame(
            command_id="mixed-isolation",
            operations=[{"op": "RELEASE_HOST_ISOLATION", "params": {}}, *extra],
            ioc_update=ioc,
        )
