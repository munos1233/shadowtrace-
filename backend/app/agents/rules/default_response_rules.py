"""Conservative rule-based response actions per OpenHarmony Probe EventType.

Used when playbook KB and LLM are unavailable. Each EventType maps severity bands
to an ordered list of OpenHarmony probe tool names per Section 6.3 action whitelist.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models.enums import EventType, Severity

# Only real OpenHarmony probe response opcodes + UPDATE_IOC_RULES
RESPONSE_ONLY_TOOLS = frozenset(
    {
        "ADD_APP_RUNNING_CONTROL_RULE",
        "DELETE_APP_RUNNING_CONTROL_RULE",
        "ADD_APP_INSTALL_CONTROL_RULE",
        "DELETE_APP_INSTALL_CONTROL_RULE",
        "REVOKE_PERMISSION",
        "SET_MUTE_POLICY",
        "SET_DISABLE_POLICY",
        "UPDATE_WATCH_DIRS",
        "UPDATE_IOC_RULES",
    }
)


@dataclass(frozen=True)
class ResponseRuleAction:
    """One rule-suggested response tool with stable ordering metadata."""

    tool_name: str
    step_order: int = 0


def _actions(*items: ResponseRuleAction) -> list[ResponseRuleAction]:
    for item in items:
        if item.tool_name not in RESPONSE_ONLY_TOOLS:
            raise ValueError(f"invalid response tool in DEFAULT_RESPONSE_RULES: {item.tool_name}")
    return list(items)


# Severity → ordered conservative probe action list per Section 6.3 category whitelist.
DEFAULT_RESPONSE_RULES: dict[EventType, dict[Severity, list[ResponseRuleAction]]] = {
    EventType.A1_PROCESS: {
        Severity.LOW: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
        Severity.MEDIUM: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
        Severity.HIGH: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
        Severity.CRITICAL: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
    },
    EventType.A2_FILE: {
        Severity.LOW: [],
        Severity.MEDIUM: _actions(ResponseRuleAction("UPDATE_WATCH_DIRS", 1)),
        Severity.HIGH: _actions(ResponseRuleAction("UPDATE_WATCH_DIRS", 1)),
        Severity.CRITICAL: _actions(ResponseRuleAction("UPDATE_WATCH_DIRS", 1)),
    },
    EventType.A3_NETWORK: {
        Severity.LOW: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
        Severity.MEDIUM: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
        Severity.HIGH: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
        Severity.CRITICAL: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
    },
    EventType.A4_MEM_INJECT: {
        Severity.LOW: _actions(ResponseRuleAction("UPDATE_IOC_RULES", 1)),
        Severity.MEDIUM: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
        Severity.HIGH: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
        Severity.CRITICAL: _actions(
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 1),
            ResponseRuleAction("UPDATE_IOC_RULES", 2),
        ),
    },
    EventType.A5_PERSISTENCE: {
        Severity.LOW: [],
        Severity.MEDIUM: [],
        Severity.HIGH: [],
        Severity.CRITICAL: [],
    },
    EventType.A7_BASELINE: {
        Severity.LOW: [],
        Severity.MEDIUM: [],
        Severity.HIGH: [],
        Severity.CRITICAL: [],
    },
    EventType.A8_HAP_PERM: {
        Severity.LOW: _actions(ResponseRuleAction("REVOKE_PERMISSION", 1)),
        Severity.MEDIUM: _actions(
            ResponseRuleAction("REVOKE_PERMISSION", 1),
            ResponseRuleAction("SET_MUTE_POLICY", 2),
        ),
        Severity.HIGH: _actions(
            ResponseRuleAction("REVOKE_PERMISSION", 1),
            ResponseRuleAction("SET_MUTE_POLICY", 2),
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 3),
        ),
        Severity.CRITICAL: _actions(
            ResponseRuleAction("REVOKE_PERMISSION", 1),
            ResponseRuleAction("SET_MUTE_POLICY", 2),
            ResponseRuleAction("ADD_APP_RUNNING_CONTROL_RULE", 3),
        ),
    },
    EventType.A9_SYS_LOG: {
        Severity.LOW: [],
        Severity.MEDIUM: [],
        Severity.HIGH: [],
        Severity.CRITICAL: [],
    },
    EventType.B1_DSOFTBUS: {
        Severity.LOW: [],
        Severity.MEDIUM: [],
        Severity.HIGH: [],
        Severity.CRITICAL: [],
    },
}

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


def get_rule_actions(event_type: EventType, severity: Severity) -> list[ResponseRuleAction]:
    """Return the conservative rule action set for *event_type* at *severity*."""
    table = DEFAULT_RESPONSE_RULES.get(event_type) or DEFAULT_RESPONSE_RULES[EventType.A1_PROCESS]
    idx = _SEVERITY_ORDER.index(severity)
    for band in reversed(_SEVERITY_ORDER[: idx + 1]):
        actions = table.get(band)
        if actions is not None:
            return list(actions)
    return list(table.get(Severity.LOW, []))


__all__ = [
    "DEFAULT_RESPONSE_RULES",
    "RESPONSE_ONLY_TOOLS",
    "ResponseRuleAction",
    "get_rule_actions",
]
