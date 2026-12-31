"""读取实际注册、健康快照和站点授权的交集。一次决策只使用同一份快照。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from app.adapters.extension import health, installed, matches
from app.adapters.sdk import (
    AdapterV1,
    BaseDispositionAdapter,
    BaseSourceAdapter,
    CapabilityState,
    ConnectorCapability,
    ConnectorStatus,
    DispositionAdapterCapabilities,
    DispositionIntentKind,
    SourceObjectKind,
)
from app.core.config import Settings
from app.models.disposition import allowed_entity_target_types
from app.models.enums import ExecutionOwner
from app.models.tool_meta import CapabilityBindingEntry, CapabilityManifest, ExecutionChannel
from app.tools.specs import baseline_tool_index

YES = CapabilityState.SUPPORTED
NO = CapabilityState.UNSUPPORTED
UNKNOWN = CapabilityState.UNKNOWN
ENTITY = DispositionIntentKind.ENTITY_ACTION_SUBMIT
STATUS = DispositionIntentKind.EVENT_STATUS_UPDATE


@dataclass(frozen=True)
class AdapterView:
    provider: str
    configured: bool
    online: bool
    simulated: bool
    source_status: str
    disposition_status: str
    capabilities: dict[str, str]
    manifest: CapabilityManifest

    def operations(self) -> list[dict[str, str]]:
        result: list[dict[str, str]] = []
        if not self.manifest.online or self.manifest.entity_response != YES:
            return result
        index = baseline_tool_index()
        for name in self.manifest.allowed_operations:
            meta = index.get(name)
            if meta is None or not meta.executable or meta.tool_category.value != "response":
                continue
            for kind in sorted(set(meta.target_types) & allowed_entity_target_types(name)):
                result.append(
                    {
                        "operation_code": name,
                        "target_type": kind,
                        "display_name": meta.description or name,
                        "action_level": getattr(meta.action_level, "value", "l3"),
                    }
                )
        return result

    def binding(self, settings: Settings, ref: Any) -> str:
        if not self.manifest.online or not self.manifest.allowed_intents:
            return ""
        key = [
            self.provider,
            settings.adapter_version,
            self.simulated,
            [
                ref.get(k) if isinstance(ref, dict) else getattr(ref, k, None)
                for k in (
                    "source_tenant_id",
                    "source_product",
                    "connector_id",
                    "source_kind",
                    "source_object_id",
                    "source_object_type",
                )
            ],
            self.manifest.model_dump(mode="json"),
        ]
        return hashlib.sha256(
            json.dumps(key, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


def certified(plugin: AdapterV1, settings: Settings) -> DispositionAdapterCapabilities:
    adapter = plugin.disposition
    empty = DispositionAdapterCapabilities()
    if (
        adapter is None
        or settings.disposition_adapter_kind.strip().lower() != "adapter"
        or settings.disposition_mode.strip().lower() != "live_xdr"
        or settings.simulation_enabled
        or settings.tool_mode.strip().lower() != "live"
        or settings.block_live_action_execution
        or not settings.allow_live_side_effects
        or not settings.allow_xdr_writeback
    ):
        return empty
    try:
        caps = adapter.capabilities()
        if not isinstance(caps, DispositionAdapterCapabilities):
            return empty

        # 报称支持但仍沿用基类空实现的能力不能开放。
        def implemented(name: str) -> bool:
            return callable(getattr(adapter, name, None)) and getattr(
                type(adapter), name
            ) is not getattr(BaseDispositionAdapter, name)

        if not (
            caps.supports_idempotency
            and caps.supports_lookup_by_idempotency
            and implemented("lookup_submission")
        ):
            return empty
        approved = {x.strip() for x in settings.adapter_operations.split(",") if x.strip()}
        intents: dict[DispositionIntentKind, CapabilityState] = {}
        operations: dict[str, CapabilityState] = {}
        if (
            caps.intents.get(ENTITY) is YES
            and caps.operations.get("submit_entity_action") is YES
            and caps.supports_entity_effect_readback
            and implemented("read_entity_effect_completion")
        ):
            for name, meta in baseline_tool_index().items():
                if (
                    name in approved
                    and caps.operations.get(name) is YES
                    and meta.executable
                    and meta.tool_category.value == "response"
                    and ExecutionOwner.XDR_MANAGED in meta.supported_execution_owners
                    and set(meta.target_types) & allowed_entity_target_types(name)
                ):
                    intents[ENTITY] = YES
                    operations[name] = YES
            if ENTITY in intents:
                operations["submit_entity_action"] = YES
        status = "set_event_disposition"
        if (
            status in approved
            and caps.intents.get(STATUS) is YES
            and caps.operations.get(status) is YES
            and caps.supports_readback_confirmation
            and implemented("confirm_readback")
        ):
            intents[STATUS] = YES
            operations[status] = YES
        return caps.model_copy(
            update={
                "intents": intents,
                "operations": operations,
                "supports_status_query": caps.supports_status_query and implemented("get_status"),
                "supports_entity_effect_readback": ENTITY in intents,
                "supports_readback_confirmation": STATUS in intents,
            }
        )
    except Exception:
        return empty


def external_view(settings: Settings, ref: Any = None) -> AdapterView:
    plugin = installed(settings)
    status = health(plugin)
    name = plugin.scope.source_product
    source = status.source
    writing = settings.disposition_adapter_kind.strip().lower() == "adapter"
    outbound = status.disposition if writing else ConnectorStatus.UNKNOWN
    in_scope = ref is None or matches(plugin.scope, ref)
    kind = ref.get("source_kind") if isinstance(ref, dict) else getattr(ref, "source_kind", None)
    if ref is not None and (
        kind not in plugin.object_kinds
        or kind not in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
    ):
        in_scope = False
    try:
        info = plugin.source.capabilities()
        ingest = info.get(ConnectorCapability.LOG_INGESTION, UNKNOWN)
        query = info.get(ConnectorCapability.QUERY, UNKNOWN)
        if query is YES and type(plugin.source).get_object is BaseSourceAdapter.get_object:
            query = NO
        if not isinstance(ingest, CapabilityState) or not isinstance(query, CapabilityState):
            ingest = query = UNKNOWN
    except Exception:
        ingest = query = UNKNOWN
    if source is not ConnectorStatus.ONLINE or not in_scope:
        ingest = query = UNKNOWN
    writable_kinds: list[SourceObjectKind] = [
        k for k in plugin.object_kinds if k in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
    ]
    ready = (
        writing
        and in_scope
        and ingest is YES
        and outbound is ConnectorStatus.ONLINE
        and bool(writable_kinds)
    )
    caps = certified(plugin, settings) if ready else DispositionAdapterCapabilities()
    operations = sorted(caps.operations)
    if STATUS in caps.intents:
        from app.models.tool_meta import TERMINAL_DISPOSITION_TOOL as VIRTUAL_DISPOSITION_TOOL

        operations.append(VIRTUAL_DISPOSITION_TOOL)
    index = baseline_tool_index()
    manifest = CapabilityManifest(
        provider_name=name,
        online=bool(caps.intents),
        source_read=ingest,
        entity_response=caps.intents.get(ENTITY, NO if not writing or ready else UNKNOWN),
        event_disposition=caps.intents.get(STATUS, NO if not writing or ready else UNKNOWN),
        allowed_operations=operations,
        allowed_intents=list(caps.intents),
        allowed_source_kinds=writable_kinds,
        allowed_target_types=sorted(
            {t for op in operations if op in index for t in index[op].target_types}
        ),
        supports_idempotency=caps.supports_idempotency,
        supports_status_query=caps.supports_status_query,
        supports_lookup_by_idempotency=caps.supports_lookup_by_idempotency,
        supports_concurrency_control=caps.supports_concurrency_token,
        allowed_execution_channels=[ExecutionChannel.DISPOSITION_ADAPTER] if caps.intents else [],
        bindings=[
            CapabilityBindingEntry(
                intent_kind=STATUS if k == "set_event_disposition" else ENTITY,
                operation_code=k,
                state=YES,
            )
            for k in caps.operations
        ],
    )
    return AdapterView(
        name,
        in_scope,
        bool(
            in_scope
            and source is ConnectorStatus.ONLINE
            and (not writing or outbound is ConnectorStatus.ONLINE)
        ),
        False,
        source.value,
        outbound.value if writing else "disabled",
        {
            "LOG_INGESTION": ingest.name,
            "QUERY": query.name,
            "EVENT_DISPOSITION": manifest.event_disposition.name,
            "ENTITY_RESPONSE": manifest.entity_response.name,
        },
        manifest,
    )
