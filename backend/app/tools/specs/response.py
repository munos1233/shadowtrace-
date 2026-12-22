"""OpenHarmony EDR Probe response ToolMeta definitions."""

from __future__ import annotations

from app.models.enums import (
    ActionCategory,
    ActionLevel,
    ExecutionOwner,
    ToolCategory,
)
from app.models.tool_meta import (
    RoutingKind,
    SideEffectLevel,
    ToolMeta,
    default_response_intents,
)
from app.tools.inputs import TOOL_INPUT_MODELS

# Reversible probe action mapping (REVOKE_PERMISSION is non-reversible)
RESPONSE_ROLLBACK_MAP: dict[str, str] = {
    "ADD_APP_RUNNING_CONTROL_RULE": "DELETE_APP_RUNNING_CONTROL_RULE",
    "ADD_APP_INSTALL_CONTROL_RULE": "DELETE_APP_INSTALL_CONTROL_RULE",
    "SET_MUTE_POLICY": "SET_MUTE_POLICY",
    "SET_DISABLE_POLICY": "SET_DISABLE_POLICY",
    "UPDATE_WATCH_DIRS": "UPDATE_WATCH_DIRS",
    "UPDATE_IOC_RULES": "UPDATE_IOC_RULES",
}


def _probe_response_meta(
    name: str,
    *,
    description: str,
    action_level: ActionLevel,
    side_effect_level: SideEffectLevel,
    target_types: list[str],
    rollback_tool_name: str | None = None,
) -> ToolMeta:
    input_model = TOOL_INPUT_MODELS[name]
    rollback = (
        rollback_tool_name if rollback_tool_name is not None else RESPONSE_ROLLBACK_MAP.get(name)
    )
    return ToolMeta(
        tool_name=name,
        tool_category=ToolCategory.RESPONSE,
        description=description,
        action_category=ActionCategory.RESPONSE,
        routing_kind=RoutingKind.OWNER_ROUTED,
        supported_execution_owners=[ExecutionOwner.XDR_MANAGED],
        required_disposition_intent_by_owner=default_response_intents(),
        required_capabilities=["entity_response"],
        side_effect_level=side_effect_level,
        action_level=action_level,
        idempotency=True,
        async_mode=True,
        rollback_supported=rollback is not None,
        rollback_tool_name=rollback,
        executable=True,
        target_types=target_types,
        input_schema=input_model.model_json_schema(),
        output_schema={"$ref": "ActionExecutionJob"},
    )


RESPONSE_TOOL_METAS: list[ToolMeta] = [
    _probe_response_meta(
        "ADD_APP_RUNNING_CONTROL_RULE",
        description="Add OpenHarmony AppRunningControlRule via BMS AppControlProxy.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.MEDIUM,
        target_types=["process", "host"],
    ),
    _probe_response_meta(
        "DELETE_APP_RUNNING_CONTROL_RULE",
        description="Delete OpenHarmony AppRunningControlRule via BMS AppControlProxy.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.LOW,
        target_types=["process", "host"],
        rollback_tool_name=None,
    ),
    _probe_response_meta(
        "ADD_APP_INSTALL_CONTROL_RULE",
        description="Add OpenHarmony AppInstallControlRule via BMS AppControlProxy.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.MEDIUM,
        target_types=["process", "host"],
    ),
    _probe_response_meta(
        "DELETE_APP_INSTALL_CONTROL_RULE",
        description="Delete OpenHarmony AppInstallControlRule via BMS AppControlProxy.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.LOW,
        target_types=["process", "host"],
        rollback_tool_name=None,
    ),
    _probe_response_meta(
        "REVOKE_PERMISSION",
        description="Revoke an application user_grant permission via AccessTokenKit.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.MEDIUM,
        target_types=["process", "host"],
        rollback_tool_name=None,
    ),
    _probe_response_meta(
        "SET_MUTE_POLICY",
        description="Set global CAMERA or MICROPHONE mute policy via PrivacyKit / AudioSystemManager.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.MEDIUM,
        target_types=["host", "process"],
    ),
    _probe_response_meta(
        "SET_DISABLE_POLICY",
        description="Set global permission disable policy via PrivacyKit::SetDisablePolicy.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.MEDIUM,
        target_types=["host", "process"],
    ),
    _probe_response_meta(
        "UPDATE_WATCH_DIRS",
        description="Add or remove FileIntegrityCollector inotify watched directories.",
        action_level=ActionLevel.L2,
        side_effect_level=SideEffectLevel.LOW,
        target_types=["file", "host", "process"],
    ),
    _probe_response_meta(
        "UPDATE_IOC_RULES",
        description="Hot-reload probe LocalIocEngine blacklists via top-level iocUpdate.",
        action_level=ActionLevel.L1,
        side_effect_level=SideEffectLevel.LOW,
        target_types=["ip", "domain", "file", "host", "process"],
        rollback_tool_name=None,
    ),
]
