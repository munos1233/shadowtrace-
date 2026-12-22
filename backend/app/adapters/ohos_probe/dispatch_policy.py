"""使用已审批动作和同一连接的真实设备心跳验证下发。"""

from app.adapters.ohos_probe.adapter import _command_body
from app.adapters.ohos_probe.command import (
    CATEGORY_ALLOWED_OPERATIONS,
    KILL_GENERATION_FIELDS,
    ProbeCommandValidationError,
)
from app.adapters.ohos_probe.execution_evidence import projection_denial
from app.adapters.ohos_probe.operation_catalog import (
    OPERATIONS,
    mapping,
    operation_catalog,
    target_capability_denial,
)
from app.services import parameter_view

_RECOMMENDED = frozenset().union(*CATEGORY_ALLOWED_OPERATIONS.values())


def requires_device_capability(operation: str) -> bool:
    return operation in OPERATIONS


def probe_dispatch_rejection(event, action, outbox, device) -> str | None:
    body = mapping(outbox.probe_command_body)
    action_code = action.tool_name
    command = mapping(mapping(outbox.command_payload).get("operation_params"))
    target = f"{action.target_type}:{action.target}"
    # P0-06：端侧对非法 UTF-8 做有损替换（U+FFFD）。被替换/截断的路径/值不得作为执行目标。
    if "\ufffd" in target or "\ufffd" in str(command.get("canonical_target", "")):
        return "probe_target_lossy"
    if (
        command.get("entity_action_code") != action_code
        or not action.target_type
        or not action.target
        or command.get("canonical_target") != target
    ):
        return "probe_approved_target_mismatch"
    try:
        operations, ioc = _command_body(
            action_code,
            action.parameters or {},
            target,
            generated_version=outbox.probe_command_id,
        )
    except ProbeCommandValidationError:
        return "probe_approved_parameters_invalid"
    if body.get("operations") != operations or body.get("iocUpdate") != ioc:
        return "probe_approved_payload_mismatch"
    catalog = operation_catalog(device)
    denial = catalog["operations"].get(action_code, "probe_capability_unreported")
    if denial and action_code not in {
        "ADD_APP_RUNNING_CONTROL_RULE",
        "DELETE_APP_RUNNING_CONTROL_RULE",
    }:
        return denial
    if event is None or (
        action_code in _RECOMMENDED
        and action_code not in CATEGORY_ALLOWED_OPERATIONS.get(event.event_type, ())
    ):
        return "probe_operation_outside_event_category"
    if ioc is not None:
        return denial
    params = operations[0]["params"]
    normalized = mapping(mapping(parameter_view.safe_snapshot(event.raw_alert_snapshot)).get("normalized"))
    evidence = mapping(normalized.get("probe_policy_evidence"))
    if action_code in {
        "KILL_NATIVE_PROCESS", "ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"
    } and projection_denial(normalized):
        return "probe_process_generation_unverified"
    if action_code == "KILL_NATIVE_PROCESS":
        process = mapping(evidence.get("process"))
        if (
            evidence.get("independent_process") is not True
            or any(evidence.get(fact) is not True for fact in (
                "kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched"
            ))
            or params.keys() != KILL_GENERATION_FIELDS
            or process.get("uid") != 2000
            or any(process.get(key) != params[key] for key in KILL_GENERATION_FIELDS)
        ):
            return "probe_process_generation_unverified"
        if (
            params["bootId"] != device.boot_id
            or params["processObserverId"] != device.process_observer_id
        ):
            return "probe_process_observer_mismatch"
    if action_code in {"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"}:
        if denial == "probe_capability_heartbeat_stale":
            return denial
        identity = mapping(evidence.get("application"))
        if (
            evidence.get("independent_process") is not True
            or evidence.get("complete") is not True
            or not identity.get("app_id")
            or type(identity.get("token_id")) is not int
            or identity["token_id"] != params.get("tokenId")
            or identity.get("app_id") != params.get("appId")
            or identity.get("bundle_name") != action.target
            or identity.get("bundle_name") != params.get("bundleName")
            or identity.get("user_id") != params["userId"]
        ):
            return "probe_application_identity_mismatch"
        if not device.boot_id or identity.get("boot_id") != device.boot_id:
            return "probe_application_boot_mismatch"
    return target_capability_denial(catalog, action_code, params)
