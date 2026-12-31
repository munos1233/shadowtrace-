"""按安装版本和来源范围保护外部适配器。实体提交、事件确认与效果证据独立。"""

from __future__ import annotations

import asyncio
from typing import Any

from app.adapters.catalog import ENTITY, STATUS, certified, external_view
from app.adapters.extension import matches
from app.adapters.sdk import (
    AdapterV1,
    BaseDispositionAdapter,
    ConfirmationEvidence,
    ConnectorStatus,
    DispositionAdapterCapabilities,
    DispositionCommand,
    DispositionReceipt,
    EntityEffectCompletion,
    SourceObjectLocator,
    SubmitEntityActionParams,
    WritebackStatus,
    parse_entity_effect_target,
)
from app.core.config import Settings
from app.core.errors import WritebackUnsupportedError
from app.models.enums import ExecutionOwner


class BoundDisposition(BaseDispositionAdapter):
    def __init__(self, plugin: AdapterV1, settings: Settings) -> None:
        if plugin.disposition is None:
            raise ValueError("缺少 SDK 写入端")
        self.delegate = plugin.disposition
        self.plugin = plugin
        self.settings = settings
        self.name = plugin.scope.source_product

    def capabilities(self) -> DispositionAdapterCapabilities:
        if not external_view(self.settings).manifest.online:
            return DispositionAdapterCapabilities()
        return certified(self.plugin, self.settings)

    def _check(self, locator: SourceObjectLocator) -> None:
        if not matches(self.plugin.scope, locator) or not locator.source_object_id.strip():
            raise WritebackUnsupportedError("来源与适配器范围不符")

    def validate_command(self, command: DispositionCommand) -> None:
        self._check(command.source_locator)
        view = external_view(self.settings, command.source_locator)
        if (
            not view.manifest.online
            or command.intent_kind not in view.manifest.allowed_intents
            or command.source_locator.source_kind not in view.manifest.allowed_source_kinds
            or not command.idempotency_key.strip()
            or command.execution_owner is not ExecutionOwner.XDR_MANAGED
        ):
            raise WritebackUnsupportedError("当前 SDK 未授权此操作")
        params = command.operation_params
        if isinstance(params, SubmitEntityActionParams):
            kind, _, _ = parse_entity_effect_target(
                params.entity_action_code, params.canonical_target
            )
            if not any(
                x["operation_code"] == params.entity_action_code and x["target_type"] == kind
                for x in view.operations()
            ):
                raise WritebackUnsupportedError("操作或目标不在当前目录")
        if view.manifest.supports_concurrency_control and not command.source_concurrency_token:
            raise WritebackUnsupportedError("缺少来源并发令牌")
        self.delegate.validate_command(command.model_copy(deep=True))

    async def health_check(self) -> ConnectorStatus:
        async with asyncio.timeout(5):
            return await self.delegate.health_check()

    @staticmethod
    def _receipt(
        value: DispositionReceipt,
        command: DispositionCommand | None = None,
        *,
        readback: bool = False,
        lookup: bool = False,
    ) -> DispositionReceipt:
        if (
            value.simulated
            or not value.writeback_id.strip()
            or (
                command is not None
                and (
                    value.action_id != command.action_id
                    or value.disposition_id != command.disposition_id
                    or value.source_record_id != command.source_locator.source_object_id
                )
            )
        ):
            raise ValueError("适配器回执关联不匹配")
        # 查单返回终态只是一条线索。同步层须按持久化命令重新匹配并独立读回。
        if (
            value.status is WritebackStatus.CONFIRMED
            and not lookup
            and (
                not readback
                or command is None
                or command.intent_kind is not STATUS
                or value.confirmation_evidence is not ConfirmationEvidence.READBACK_VERIFIED
                or not value.provider_record_id
                or not value.confirmed_at
            )
        ):
            raise ValueError("缺少独立读回证据")
        return value

    async def submit(self, command: DispositionCommand) -> DispositionReceipt:
        if await self.health_check() is not ConnectorStatus.ONLINE:
            raise WritebackUnsupportedError("适配器尚未就绪")
        self.validate_command(command)
        result = await self.delegate.submit(command.model_copy(deep=True))
        return self._receipt(result, command)

    async def get_status(self, provider_job_id: str) -> DispositionReceipt | None:
        result = await self.delegate.get_status(provider_job_id)
        if result is not None and result.provider_job_id != provider_job_id:
            raise ValueError("作业读回不匹配")
        return self._receipt(result, lookup=True) if result else None

    async def lookup_submission(
        self, idempotency_key: str, source_locator: SourceObjectLocator
    ) -> DispositionReceipt | None:
        self._check(source_locator)
        result = await self.delegate.lookup_submission(
            idempotency_key, source_locator.model_copy(deep=True)
        )
        if result and result.source_record_id != source_locator.source_object_id:
            raise ValueError("查单对象不匹配")
        return self._receipt(result, lookup=True) if result else None

    async def confirm_readback(self, command: DispositionCommand) -> DispositionReceipt | None:
        self._check(command.source_locator)
        if command.intent_kind is not STATUS:
            return None
        result = await self.delegate.confirm_readback(command.model_copy(deep=True))
        return self._receipt(result, command, readback=True) if result else None

    async def read_entity_effect_completion(
        self, command: DispositionCommand, receipt: DispositionReceipt
    ) -> EntityEffectCompletion | None:
        self._check(command.source_locator)
        self._receipt(receipt, command)
        if command.intent_kind is not ENTITY or receipt.status is not WritebackStatus.ACCEPTED:
            return None
        return await self.delegate.read_entity_effect_completion(
            command.model_copy(deep=True), receipt.model_copy(deep=True)
        )

    async def observe_verification(
        self, tool_name: str, params: dict[str, Any]
    ) -> dict[str, Any] | None:
        return await self.delegate.observe_verification(tool_name, params)
