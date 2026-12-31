"""独立包样例。只依赖公开 SDK，使用内存模拟外部系统，不访问网络。"""

from datetime import UTC, datetime

from app.adapters import sdk


class Source(sdk.BaseSourceAdapter):
    def __init__(self, scope):
        self.name = scope.source_product
        self.ref = sdk.SourceReference(
            source_kind=sdk.SourceObjectKind.INCIDENT,
            source_product=self.name,
            connector_id=scope.connector_id,
            source_tenant_id=scope.source_tenant_id,
            source_object_type="access_incident",
            source_object_id="case-1",
            source_updated_at=datetime.now(UTC),
            source_concurrency_token="v1",
        )
        self.item = sdk.SourceIncident(
            reference=self.ref,
            title="Account activity",
            level="high",
            normalized={
                "title": "Account activity",
                "event_type": "account_anomaly",
                "severity": "high",
            },
            raw_payload={"account": "acct"},
        )

    def capabilities(self):
        return {
            sdk.ConnectorCapability.LOG_INGESTION: sdk.CapabilityState.SUPPORTED,
            sdk.ConnectorCapability.QUERY: sdk.CapabilityState.SUPPORTED,
        }

    async def health_check(self):
        return sdk.ConnectorStatus.ONLINE

    async def list_objects(
        self, object_types, *, connector_id=None, cursor=None, updated_after=None, limit=100
    ):
        return sdk.SourcePage(
            object_kind=object_types[0],
            items=[self.item],
            connector_id=connector_id,
            schema_version=self.item.reference.schema_version,
        )

    async def get_object(self, source_kind, source_object_id):
        return self.item if self.item.reference.source_object_id == source_object_id else None


class Response(sdk.BaseDispositionAdapter):
    def __init__(self, scope):
        self.name = scope.source_product
        self.accepted = {}
        self.calls = 0
        self.reads = 0
        self.applied = False

    def capabilities(self):
        return sdk.DispositionAdapterCapabilities(
            intents={sdk.DispositionIntentKind.ENTITY_ACTION_SUBMIT: sdk.CapabilityState.SUPPORTED},
            operations={
                code: sdk.CapabilityState.SUPPORTED
                for code in ("submit_entity_action", "disable_account", "force_logout")
            },
            supports_idempotency=True,
            supports_lookup_by_idempotency=True,
            supports_entity_effect_readback=True,
        )

    async def health_check(self):
        return sdk.ConnectorStatus.ONLINE

    def validate_command(self, command):
        if not isinstance(command.operation_params, sdk.SubmitEntityActionParams):
            raise ValueError("unsupported_intent")

    async def submit(self, command):
        self.calls += 1
        receipt = sdk.DispositionReceipt(
            writeback_id="remote-1",
            sequence=1,
            disposition_id=command.disposition_id,
            action_id=command.action_id,
            source_record_id=command.source_locator.source_object_id,
            status=sdk.WritebackStatus.ACCEPTED,
        )
        return self.accepted.setdefault(command.idempotency_key, receipt)

    async def lookup_submission(self, idempotency_key, source_locator):
        return self.accepted.get(idempotency_key)

    async def read_entity_effect_completion(self, command, receipt):
        self.reads += 1
        if not self.applied:
            return None
        return sdk.EntityEffectCompletion(
            verified=True,
            disposition_id=command.disposition_id,
            writeback_id=receipt.writeback_id,
            provider_writeback_id="remote-1",
            action_id=command.action_id,
            entity_action_code="disable_account",
            canonical_target=command.operation_params.canonical_target,
            target_type="account",
            target="acct",
            applied_status="disabled",
            provider_record_id="effect-1",
            observed_version=1,
        )


def register(scope):
    online = sdk.ConnectorStatus.ONLINE
    return sdk.AdapterV1(
        api_version=sdk.SDK_VERSION,
        scope=scope,
        display_name="PortLab",
        policy=sdk.DispositionPolicy.REQUIRED,
        source=Source(scope),
        disposition=Response(scope),
        health=lambda: sdk.AdapterHealth(datetime.now(UTC), online, online),
        object_kinds=(sdk.SourceObjectKind.INCIDENT,),
    )


def register_smoke(scope):
    # 各 API 和 worker 进程看到同一版本的测试事件。只模拟本地回读，不触发外部操作。
    adapter = register(scope)
    adapter.source.item.reference.source_updated_at = datetime(2026, 1, 1, tzinfo=UTC)
    adapter.disposition.applied = True
    return adapter
