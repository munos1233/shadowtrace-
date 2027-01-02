"""编排公共入口。只恢复检查点的进程不应初始化调查图和工具注册表。"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.core.errors import (
        ReplanCountExceededError,
        WritebackManualResolutionRequiredError,
        WritebackRecoveryExhaustedError,
    )
    from app.orchestration.convergence_guard import (
        ConvergenceGuard,
        ConvergenceState,
        StopDecision,
        StopReason,
        make_tool_call_signature,
    )
    from app.orchestration.lease import (
        DEFAULT_LEASE_TTL_S,
        RENEW_INTERVAL_S,
        EventLease,
        generate_owner_id,
    )
    from app.orchestration.react_engine import (
        ReActActionDenied,
        ReActActionExecutor,
        ReActEngine,
        ReActTraceSink,
        ReadOnlyReActExecutor,
    )
    from app.orchestration.replan_handler import (
        EscalationResult,
        ReplanDecision,
        ReplanHandler,
        ReplanResult,
        replan_graph_node,
    )
    from app.orchestration.workflow_graph import planner_node, rag_node
    from app.orchestration.writeback_recovery_handler import (
        VERIFY_UNKNOWN_MAX_LOOKUPS,
        WritebackRecoveryAction,
        WritebackRecoveryHandler,
        WritebackRecoveryResult,
        WritebackState,
        writeback_recovery_graph_node,
    )

__all__ = [
    "ConvergenceGuard",
    "ConvergenceState",
    "DEFAULT_LEASE_TTL_S",
    "EscalationResult",
    "EventLease",
    "RENEW_INTERVAL_S",
    "ReadOnlyReActExecutor",
    "ReActActionDenied",
    "ReActActionExecutor",
    "ReActEngine",
    "ReActTraceSink",
    "ReplanCountExceededError",
    "ReplanDecision",
    "ReplanHandler",
    "ReplanResult",
    "StopDecision",
    "StopReason",
    "VERIFY_UNKNOWN_MAX_LOOKUPS",
    "WritebackManualResolutionRequiredError",
    "WritebackRecoveryAction",
    "WritebackRecoveryExhaustedError",
    "WritebackRecoveryHandler",
    "WritebackRecoveryResult",
    "WritebackState",
    "generate_owner_id",
    "make_tool_call_signature",
    "planner_node",
    "rag_node",
    "replan_graph_node",
    "writeback_recovery_graph_node",
]

_MODULES = {
    "ConvergenceGuard": "app.orchestration.convergence_guard",
    "ConvergenceState": "app.orchestration.convergence_guard",
    "DEFAULT_LEASE_TTL_S": "app.orchestration.lease",
    "EscalationResult": "app.orchestration.replan_handler",
    "EventLease": "app.orchestration.lease",
    "RENEW_INTERVAL_S": "app.orchestration.lease",
    "ReActActionDenied": "app.orchestration.react_engine",
    "ReActActionExecutor": "app.orchestration.react_engine",
    "ReActEngine": "app.orchestration.react_engine",
    "ReActTraceSink": "app.orchestration.react_engine",
    "ReadOnlyReActExecutor": "app.orchestration.react_engine",
    "ReplanCountExceededError": "app.core.errors",
    "ReplanDecision": "app.orchestration.replan_handler",
    "ReplanHandler": "app.orchestration.replan_handler",
    "ReplanResult": "app.orchestration.replan_handler",
    "StopDecision": "app.orchestration.convergence_guard",
    "StopReason": "app.orchestration.convergence_guard",
    "VERIFY_UNKNOWN_MAX_LOOKUPS": "app.orchestration.writeback_recovery_handler",
    "WritebackManualResolutionRequiredError": "app.core.errors",
    "WritebackRecoveryAction": "app.orchestration.writeback_recovery_handler",
    "WritebackRecoveryExhaustedError": "app.core.errors",
    "WritebackRecoveryHandler": "app.orchestration.writeback_recovery_handler",
    "WritebackRecoveryResult": "app.orchestration.writeback_recovery_handler",
    "WritebackState": "app.orchestration.writeback_recovery_handler",
    "generate_owner_id": "app.orchestration.lease",
    "make_tool_call_signature": "app.orchestration.convergence_guard",
    "planner_node": "app.orchestration.workflow_graph",
    "rag_node": "app.orchestration.workflow_graph",
    "replan_graph_node": "app.orchestration.replan_handler",
    "writeback_recovery_graph_node": "app.orchestration.writeback_recovery_handler",
}


def __getattr__(name: str) -> Any:
    module = _MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
