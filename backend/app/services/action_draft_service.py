"""P0-02：受权分析员从事件发起真实操作的草案入口。

限定事件与设备，预览目标/影响用户/有效期/当前读回/预期结果/不可逆性/恢复计划；
创建即冻结目标与参数摘要，审批后仍复用既有 outbox 与网关重校验。
禁止任意参数透传与 shell：参数必须通过命令白名单校验。
四类拒绝理由互不混淆：no_permission / no_capability / no_evidence / evidence_expired。
"""

from __future__ import annotations

import hashlib
import json
import logging
from types import SimpleNamespace
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import (
    EndpointCommandValidationError,
    get_endpoint_disposition_port,
    get_operation_catalog_port,
    get_parameter_view_port,
    get_telemetry_evidence_port,
)
from app.services.event_evidence import IDENTITY, response_source

logger = logging.getLogger(__name__)


def _catalog() -> Any:
    return get_operation_catalog_port()


def _mapping(value: Any) -> dict[str, Any]:
    return _catalog().mapping(value)


def _entity_operations() -> frozenset[str]:
    return frozenset(
        {
            "KILL_NATIVE_PROCESS",
            "QUARANTINE_FILE",
            "RESTORE_QUARANTINED_FILE",
            "COLLECT_EVIDENCE",
            "ADD_APP_RUNNING_CONTROL_RULE",
            "DELETE_APP_RUNNING_CONTROL_RULE",
        }
    ) | _catalog().host_isolation_operations()


_APP_CONTROL_OPERATIONS = frozenset(
    {"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"}
)


def _expected_outcome(operation_code: str) -> str:
    outcomes = {
        "KILL_NATIVE_PROCESS": "终止目标 native 进程（不可逆）",
        "QUARANTINE_FILE": "仅隔离 inbox 中的暂存副本，原文件不受影响",
        "RESTORE_QUARANTINED_FILE": "从 inbox 暂存恢复目标文件",
        "COLLECT_EVIDENCE": "采集目标证据并暂存待下载",
        "ISOLATE_HOST": "下发主机网络隔离规则",
        "RELEASE_HOST_ISOLATION": "解除主机网络隔离规则",
        "GET_HOST_ISOLATION": "只读回读当前隔离状态",
        "ADD_APP_RUNNING_CONTROL_RULE": "新增用户级 App 运行控制规则",
        "DELETE_APP_RUNNING_CONTROL_RULE": "删除用户级 App 运行控制规则",
        "ADD_APP_INSTALL_CONTROL_RULE": "新增 App 安装控制规则",
        "DELETE_APP_INSTALL_CONTROL_RULE": "删除 App 安装控制规则",
        "REVOKE_PERMISSION": "撤销目标应用权限",
        "SET_MUTE_POLICY": "设置隐私静默策略",
        "SET_DISABLE_POLICY": "设置隐私禁用策略",
        "UPDATE_WATCH_DIRS": "更新文件监听目录",
        _catalog().ioc_update_operation(): "更新端侧 IOC 规则集",
    }
    return outcomes.get(operation_code, operation_code)


def _recovery_plan(reversibility: str) -> str:
    labels = _catalog().reversibility_labels()
    plans = {
        labels["READONLY"]: "只读操作，不改变设备状态，无需恢复。",
        labels["AUTO_ROLLBACK"]: "支持自动回滚；批准解除后自动恢复原状态。",
        labels["APPROVAL_RESTORE"]: "需另行审批解除/恢复，不会自动还原原状态。",
        labels["IRREVERSIBLE"]: "不可逆；执行后无法恢复原状态，如需还原须人工重建。",
    }
    return plans[reversibility]


class DraftRejectedError(Exception):
    """草案被拒，携带四类互斥理由之一。"""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DraftValidationError(Exception):
    """参数未通过命令白名单校验（禁止任意透传/shell）。"""


def classify_draft_rejection(
    *,
    may_respond: bool,
    capability_reason: str | None,
    operation_code: str,
    evidence: dict[str, Any],
    device_boot_id: str | None,
) -> str | None:
    """返回 no_permission/no_capability/no_evidence/evidence_expired 或 None。"""
    if not may_respond:
        return "no_permission"
    if capability_reason is not None:
        return "no_capability"
    if operation_code in {"GET_HOST_ISOLATION", "RELEASE_HOST_ISOLATION", "COLLECT_EVIDENCE",
                          "RESTORE_QUARANTINED_FILE"}:
        # 这些对象依靠设备、清单或制品绑定，不依赖活动进程。
        return None
    if operation_code in _entity_operations():
        if operation_code in _APP_CONTROL_OPERATIONS | {"KILL_NATIVE_PROCESS"} and (
            evidence.get("independent_process") is not True
        ):
            return "no_evidence"
        if operation_code == "KILL_NATIVE_PROCESS":
            if not _mapping(evidence.get("process")):
                return "no_evidence"
        elif operation_code in _APP_CONTROL_OPERATIONS:
            if evidence.get("complete") is not True or not _mapping(evidence.get("application")):
                return "no_evidence"
        elif evidence.get("attribution") not in ("direct_process", "direct_file"):
            return "no_evidence"
    elif not evidence:
        return "no_evidence"
    # 证据过期：来自上一启动实例（boot 不一致）的归因不得用于当前设备。
    if device_boot_id:
        boots = {evidence.get("boot_id")}
        boots.add(_mapping(evidence.get("process")).get("bootId"))
        boots.add(_mapping(evidence.get("application")).get("boot_id"))
        for boot in boots:
            if isinstance(boot, str) and boot and boot != device_boot_id:
                return "evidence_expired"
    return None


def build_draft_preview(
    *,
    operation_code: str,
    target_type: str,
    target: str,
    parameters: dict[str, Any],
    catalog: dict[str, Any],
    device: Any,
    validity_seconds: int,
) -> dict[str, Any]:
    """投影草案预览：目标/影响用户/有效期/当前读回/预期结果/不可逆性/恢复计划。"""
    catalog_port = _catalog()
    labels = catalog_port.reversibility_labels()
    reversibility = catalog_port.reversibility_map().get(operation_code, labels["APPROVAL_RESTORE"])
    live = _mapping(_mapping(getattr(device, "disposition_json", None)).get("live"))
    if operation_code in _APP_CONTROL_OPERATIONS:
        impact_users = [parameters["userId"]] if "userId" in parameters else catalog.get("app_users") or []
        readback: dict[str, Any] = {
            "running_controls": len(live.get("runningControls") or [])
            if isinstance(live.get("runningControls"), list)
            else 0
        }
    elif operation_code in ("SET_MUTE_POLICY", "SET_DISABLE_POLICY"):
        impact_users = []
        readback = {
            key: live.get(key)
            for key in ("cameraDisabled", "microphoneDisabled")
            if type(live.get(key)) is bool
        }
    elif operation_code in catalog_port.host_isolation_operations():
        impact_users = []
        readback = {"network_state": _mapping(catalog.get("network")).get("state")}
    else:
        impact_users = []
        readback = {}
    return {
        "operation_code": operation_code,
        "target_type": target_type,
        "target": target,
        "impact_users": impact_users,
        "validity_seconds": validity_seconds,
        "current_readback": readback,
        "expected_outcome": _expected_outcome(operation_code),
        "reversibility": reversibility,
        "recovery_plan": _recovery_plan(reversibility),
    }


def _hash(data: Any) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def source_revision_digest(source: Any) -> str:
    # 并发令牌只参加摘要，不出现在预览、审批明细或审计信息中。
    return _hash(
        [
            source.source_record_id,
            source.current_state_version,
            source.current_concurrency_token,
            source.source_object_type,
        ]
    )


_TARGET_FIELDS = {
    "account": ("accounts", "username"),
    "host": ("hosts", "hostname"),
    "domain": ("domains", "fqdn"),
    "ip": ("ips", "address"),
    "file": ("files", "path"),
    "process": ("processes", "name"),
}


def _target_linked(event: Any, kind: str, target: str) -> bool:
    from pydantic import ValidationError

    from app.models.disposition import SourceObjectLocator
    from app.models.entities import EntitySet
    from app.models.source import SourceReference
    from app.services.event_evidence import current_reference
    from app.services.response_targets import response_entities

    # 仅在资产或日志出现的实体仍可手填，但须单独说明业务依据。
    if kind not in _TARGET_FIELDS or not isinstance(event.entities, dict):
        return False
    ref = current_reference(event)
    if not ref:
        return False
    try:
        eligible = response_entities(
            EntitySet.model_validate(event.entities),
            locator=SourceObjectLocator.model_validate(
                {key: ref.get(key) for key in (*IDENTITY, "source_object_type")}
            ),
            snapshots=[
                SourceReference.model_validate(s) for s in event.source_reference_snapshots
            ],
        )
    except ValidationError:
        return False
    group, field = _TARGET_FIELDS[kind]
    fields = {
        "host": ("hostname", "ip"),
        "file": ("path", "name", "hash"),
        "process": ("name", "hash"),
    }.get(kind, (field,))
    return any(
        getattr(item, name) == target for item in getattr(eligible, group) for name in fields
    )


async def published_source(
    session: AsyncSession, event: Any
) -> tuple[Any, Any] | None:
    """调用者持有事件锁。仅使用已发布到该事件的当前主来源。"""
    from app.models.disposition import SourceObjectLocator

    source = await response_source(session, event, lock=True)
    if source is None:
        return None
    locator = SourceObjectLocator.model_validate(
        {key: getattr(source, key) for key in (*IDENTITY, "source_object_type")}
    )
    return source, locator


def approval_evidence(event: Any, source: Any) -> dict[str, Any]:
    # 只冻结可比对的标识与版本，不把原始证据、令牌或现场敏感数据带入审批。
    return {
        "event_id": event.event_id,
        "investigation_version": int(event.investigation_version or 1),
        "source_record_id": source.source_record_id,
        "source_revision": source_revision_digest(source),
    }


def _validate_target(op, target_type, target, params, device_id, evidence):
    from app.models.disposition import allowed_entity_target_types
    if (target_type not in allowed_entity_target_types(op) or not target.strip()
            or target != target.strip() or "\ufffd" in target or "\ufffd" in str(params)):
        raise DraftValidationError("invalid_target")
    if op in _catalog().host_isolation_operations() or op == "COLLECT_EVIDENCE":
        if target != device_id:
            raise DraftValidationError("device_mismatch")
    if op in {"QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE"} and target != params.get("path"):
        raise DraftValidationError("inbox_target_mismatch")
    if op == "KILL_NATIVE_PROCESS":
        if target != str(params.get("pid")):
            raise DraftValidationError("process_target_mismatch")
        if any(evidence.get(field) is not True for field in (
            "kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched"
        )):
            raise DraftRejectedError("no_evidence")
    if op in _APP_CONTROL_OPERATIONS and (
        type(params.get("userId")) is not int or not params.get("appId")
        or params.get("bundleName") != target or target_type != "process"
    ):
        raise DraftValidationError("application_target_mismatch")
    if op == "UPDATE_WATCH_DIRS" and params.get("dirs") != [target]:
        raise DraftValidationError("watch_target_mismatch")
    if op in {"SET_MUTE_POLICY", "SET_DISABLE_POLICY"} and (
        target_type != "host" or target != device_id
    ):
        raise DraftValidationError("device_mismatch")


def manual_operation_hint(op: str, event: Any, device: Any) -> tuple[str | None, dict[str, Any]]:
    """仅从授权事件投影明确字段，提交时仍重新读取并验证。"""
    catalog_port = _catalog()
    evidence_port = get_telemetry_evidence_port()
    kill_fields = catalog_port.kill_generation_fields()
    normalized = _mapping(
        _mapping(get_parameter_view_port().safe_snapshot(event.raw_alert_snapshot)).get("normalized")
    )
    evidence = _mapping(normalized.get("probe_policy_evidence"))
    if event.closed_at is not None:
        return "event_closed", {}
    if op in _APP_CONTROL_OPERATIONS | {"KILL_NATIVE_PROCESS"} and evidence_port.projection_denial(
        normalized
    ):
        return "no_evidence", {}
    if (
        op
        not in catalog_port.host_isolation_operations()
        | catalog_port.endpoint_response_operations()
        and op not in catalog_port.category_allowed_operations().get(event.event_type, ())
    ):
        return "no_capability", {}
    denial = classify_draft_rejection(may_respond=True, capability_reason=None, operation_code=op,
                                       evidence=evidence, device_boot_id=device.boot_id)
    if denial:
        return denial, {}
    if op == "KILL_NATIVE_PROCESS":
        process = _mapping(evidence.get("process"))
        if (process.get("uid") != 2000 or not kill_fields <= process.keys()
                or process.get("processObserverId") != device.process_observer_id
                or any(evidence.get(k) is not True for k in (
                    "kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched"))):
            return "no_evidence", {}
        return None, {k: process[k] for k in kill_fields}
    if op in _APP_CONTROL_OPERATIONS:
        app = evidence["application"]
        hint = {"userId": app.get("user_id"), "bundleName": app.get("bundle_name"),
                "appId": app.get("app_id"), "tokenId": app.get("token_id")}
        if not app.get("boot_id") or app["boot_id"] != device.boot_id:
            return "no_evidence", {}
        if catalog_port.target_capability_denial(catalog_port.operation_catalog(device), op, hint):
            return "no_evidence", {}
        return None, hint
    return None, {}


class ActionDraftService:
    """创建受权人工草案并送入既有审批/outbox 链路。"""

    def __init__(self, session_factory: Any, approval_engine: Any) -> None:
        self._session_factory = session_factory
        self._approval_engine = approval_engine

    async def create_draft(
        self,
        *,
        event_id: str,
        device_id: str,
        operation_code: str,
        target_type: str,
        target: str,
        parameters: dict[str, Any],
        principal: Any,
        access_policy: Any,
        reason: str | None = None,
        preview_only: bool = False,
        preview_hash: str | None = None,
        request_id: str = "",
        autonomy: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from app.agents.response_agent import (
            compute_action_fingerprint,
            compute_normalized_params_hash,
            compute_source_locator_hash,
            derive_stable_action_id,
        )
        from app.core.probe_access import event_is_in_scope
        catalog_port = _catalog()
        disposition_port = get_endpoint_disposition_port()
        evidence_port = get_telemetry_evidence_port()
        _command_body = catalog_port.command_body
        probe_dispatch_rejection = disposition_port.dispatch_rejection
        ioc_update_operation = catalog_port.ioc_update_operation()
        from app.core.config import get_settings
        from app.db import models as orm
        from app.models.disposition import SourceObjectLocator
        from app.models.enums import (
            ActionCategory,
            ActionExecutionPhase,
            ActionLevel,
            ActionStatus,
            ExecutionOwner,
            WritebackReadiness,
        )

        if operation_code not in catalog_port.allowed_operations() | {ioc_update_operation}:
            raise DraftValidationError("operation_not_allowed")

        device = disposition_port.get_session_manager().get_session(device_id)
        if device is None:
            raise DraftRejectedError("no_capability")

        may_respond = (
            access_policy is not None
            and access_policy.can(principal, "respond", device_id)
            and principal.has_any_role(["analyst", "approver", "disposition_operator", "admin"])
        )
        catalog = catalog_port.operation_catalog(device)
        capability_reason = catalog["operations"].get(operation_code, "probe_capability_unreported")

        # 权限/能力先行拒绝，避免无谓库访问（与 classify 顺序一致）。
        if not may_respond:
            raise DraftRejectedError("no_permission")
        if operation_code == "COLLECT_EVIDENCE" and not access_policy.can(
            principal, "evidence", device_id
        ):
            raise DraftRejectedError("no_permission")
        if capability_reason is not None:
            raise DraftRejectedError("no_capability")

        async with self._session_factory() as session, session.begin():
            event = await session.get(orm.SecurityEvent, event_id, with_for_update=True)
            if event is None or event.closed_at is not None:
                raise DraftRejectedError("no_evidence")
            ref = _mapping(event.creation_source_ref)
            if not event_is_in_scope(ref, access_policy, frozenset({device_id})):
                raise DraftRejectedError("no_permission")
            source_id = event.current_primary_source_record_id
            if autonomy is None and (event.evidence_digest or event.primary_conflict):
                published = await published_source(session, event)
                if published is None:
                    raise DraftRejectedError("no_evidence")
                source, locator = published
                source_id = source.source_record_id
                keys = ("source_product", "source_tenant_id", "connector_id", "source_kind", "source_object_id")
            else:
                source = await session.get(orm.SourceObject, source_id, with_for_update=True) if source_id else None
                if autonomy and autonomy.get("fact"):
                    from app.services.probe_autonomy import effective_event

                    event = await effective_event(session, event, autonomy["fact"])
                keys = ("source_product", "source_tenant_id", "connector_id", "source_kind", "source_object_id")
                if source is None or any(getattr(source, k) != ref.get(k) for k in keys):
                    raise DraftRejectedError("no_evidence")
                locator = SourceObjectLocator.model_validate({k: ref.get(k) for k in (*keys, "source_object_type")})
            if (source.normalized or {}).get("source_event_name") == "PROC_EXEC" and (
                evidence_port.projection_denial(source.normalized)
                or evidence_port.withdrawn(
                    evidence_port.current_frame(source.normalized) or source.raw_payload
                )
            ):
                raise DraftRejectedError("no_evidence")
            revision = int(await session.scalar(select(func.max(orm.Action.plan_revision)).where(
                orm.Action.event_id == event_id)) or 1)
            normalized = _mapping(
                _mapping(get_parameter_view_port().safe_snapshot(event.raw_alert_snapshot)).get(
                    "normalized"
                )
            )
            evidence = _mapping(normalized.get("probe_policy_evidence"))
            rejection, _ = manual_operation_hint(operation_code, event, device)
            if rejection:
                raise DraftRejectedError(rejection)
            _validate_target(operation_code, target_type, target, parameters, device_id, evidence)
            canonical = f"{target_type}:{target}"
            if operation_code == ioc_update_operation and (parameters or target_type not in {"ip", "domain", "file"}):
                raise DraftValidationError("single_indicator_only")
            try:
                operations, ioc = _command_body(operation_code, parameters, canonical,
                                                generated_version="draft-preview")
                if operations:
                    validated = catalog_port.validate_and_normalize_operation(
                        operation_code, parameters
                    )
                    if (parameters.keys() - validated["params"].keys()
                            or any(_hash(v) != _hash(validated["params"][k]) for k, v in parameters.items())):
                        raise DraftValidationError("unexpected_parameter")
                    parameters = validated["params"]
                    operations = [validated]
            except EndpointCommandValidationError as exc:
                raise DraftValidationError("parameters_invalid") from exc
            body = {"operations":operations, "iocUpdate":ioc}
            command = {"entity_action_code":operation_code, "canonical_target":canonical}
            denial = probe_dispatch_rejection(event, SimpleNamespace(
                tool_name=operation_code, target_type=target_type, target=target, parameters=parameters),
                SimpleNamespace(probe_command_body=body, command_payload={"operation_params":command},
                                probe_command_id="draft-preview"), device)
            if denial:
                if denial.startswith("probe_capability_"):
                    raise DraftRejectedError("no_capability")
                raise DraftRejectedError("evidence_expired" if "mismatch" in denial else "no_evidence")
            preview = build_draft_preview(
                operation_code=operation_code, target_type=target_type, target=target,
                parameters=parameters, catalog=catalog, device=device,
                validity_seconds=int(get_settings().approval_timeout_minutes)*60,
            )
            scope = await disposition_port.reviewed_scope(
                session, device_id, operation_code, parameters, device
            )
            if not all(scope.values()):
                raise DraftRejectedError("no_evidence")
            frozen_evidence = approval_evidence(event, source)
            linked = _target_linked(event, target_type, target)
            preview.update(scope)
            preview["parameters"] = parameters
            preview["requester"] = principal.subject
            preview["device_id"] = device_id
            preview["investigation_version"] = int(event.investigation_version or 1)
            preview["target_evidence"] = "entity_match" if linked else "manual_unlinked"
            preview["preview_hash"] = _hash([event_id, revision, source_id, device.boot_id,
                                              request_id, reason, frozen_evidence, preview])
            fingerprint = compute_action_fingerprint(
                event_id=event_id, plan_revision=revision, tool_name=operation_code,
                target_type=target_type, canonical_target=target,
                normalized_params_hash=compute_normalized_params_hash(parameters),
                execution_owner=ExecutionOwner.XDR_MANAGED,
                source_locator_hash=compute_source_locator_hash(locator),
                execution_phase=ActionExecutionPhase.IMMEDIATE,
                approved_template_hash=_hash(["manual", principal.subject, request_id]),
            )
            action_id = derive_stable_action_id(fingerprint)
            key = "draft-" + _hash([event_id, principal.subject, request_id])
            existing = await session.scalar(select(orm.Action).where(orm.Action.idempotency_key == key))
            if existing is not None and existing.action_fingerprint == fingerprint:
                action_id = existing.action_id
            if preview_only:
                return {"action_id":action_id, "preview":preview, "idempotent":False}
            if not request_id or preview_hash != preview["preview_hash"]:
                raise DraftRejectedError("preview_changed")
            if existing is not None:
                prior = await disposition_port.latest_approval(session, existing)
                if (not prior or (prior.detail or {}).get("manual_draft") != preview
                        or existing.action_fingerprint != fingerprint or existing.reason != (reason or "人工处置申请")):
                    raise DraftRejectedError("preview_changed")
                return {"action_id": action_id, "preview": preview, "idempotent": True}
            row = orm.Action(
                action_id=action_id, event_id=event_id, plan_revision=revision,
                action_fingerprint=fingerprint, action_category=ActionCategory.RESPONSE.value,
                action_name=_expected_outcome(operation_code), tool_name=operation_code,
                action_level=ActionLevel.L3.value, execution_phase=ActionExecutionPhase.IMMEDIATE.value,
                approved_terminal_dispositions=[], target_type=target_type, target=target,
                parameters=parameters, status=ActionStatus.PENDING.value, auto_execute=False,
                reason=reason or "人工处置申请", provider_name="ohos_probe",
                execution_owner=ExecutionOwner.XDR_MANAGED.value, idempotency_key=key,
                writeback_required=True, writeback_applicable=True,
                writeback_readiness=WritebackReadiness.READY.value,
                disposition_source_ref=locator.model_dump(mode="json"),
            )
            session.add(row)
            await session.flush()
            if autonomy is not None:
                decision = await self._approval_engine.stage_autonomy(
                    session, row, event, autonomy, preview=preview, source_id=source_id,
                    evidence=frozen_evidence,
                )
                if decision.decision.value != "require_approval":
                    return {"action_id": action_id, "preview": preview, "idempotent": False}
                from app.services.action_mapper import action_from_orm

                action = action_from_orm(row)
            else:
                action = await self._approval_engine.stage_manual_draft(
                    session, row, preview, source_id, evidence=frozen_evidence
                )
        await self._approval_engine.publish_manual_draft(action)
        return {"action_id":action_id, "preview":preview, "idempotent":False}
