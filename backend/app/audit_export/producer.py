"""只读业务系统已提交的审计结果。事务 outbox 由业务端持有，收到匹配的入库确认后方可推进。"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import ssl
import stat
import time
from pathlib import Path
from types import TracebackType
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

import httpx
from pydantic import AwareDatetime, Field, TypeAdapter

from .contract import (
    MAX_BODY,
    SIGNING_DOMAIN,
    Authority,
    AuthorizationUse,
    Closed,
    Count,
    ExceptionScope,
    Identifier,
    PrivilegeDirection,
    PrivilegeLevel,
    Record,
    SessionBinding,
    object_digest,
    unique_fields,
)

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Outcome = Literal["success", "failure", "partial", "denied", "unknown"]
ROUTE = "/api/v1/ingestion/trusted-audit"


class Session(Closed):
    tenant_id: Identifier
    device: Identifier
    account: Identifier
    session_id: Identifier
    session_instance: Identifier | None = None


class Completed(Closed):
    session: Session
    event_id: Identifier
    revision: int = Field(strict=True, ge=1, le=2**31 - 1)
    completed_at: AwareDatetime
    exception: Identifier | None = None
    task_id: Identifier | None = None
    exception_scope: ExceptionScope | None = None


class Login(Completed):
    kind: Literal["login"]
    outcome: Outcome
    # 账号服务给出的判定，不能从解锁、IP 变化或 Shell 登录推断。
    anomalous: bool = Field(strict=True)
    coarse_location: Identifier | None = None
    baseline_samples: Count | None = None
    new_device: bool = Field(default=False, strict=True)
    binding: SessionBinding | None = None


class PrivilegeChange(Completed):
    kind: Literal["privilege"]
    privilege: Identifier
    privilege_direction: PrivilegeDirection | None = None
    privilege_level: PrivilegeLevel | None = None
    grant_id: Identifier | None = None
    privilege_resource: Identifier | None = None
    privilege_valid_from: AwareDatetime | None = None
    privilege_valid_until: AwareDatetime | None = None
    outcome: Outcome


class Read(Completed):
    kind: Literal["read"]
    outcome: Outcome
    resource_id: Identifier
    classification: Literal["sensitive", "restricted", "ordinary", "unknown"]
    authorization_use: AuthorizationUse | None = None
    returned_rows: Count
    bulk: bool = Field(default=False, strict=True)


class ReceiverReceipt(Closed):
    session: Session
    transfer_id: Identifier
    volume_kind: Literal["delta", "snapshot", "retry"] | None = None
    part_id: Identifier | None = None
    destination: Identifier
    committed_bytes: Count
    sha256: Digest
    outcome: Outcome


class Upload(Completed):
    kind: Literal["upload"]
    transfer_id: Identifier
    volume_kind: Literal["delta", "snapshot", "retry"] | None = None
    part_id: Identifier | None = None
    destination: Identifier
    destination_new: bool | None = Field(default=None, strict=True)
    destination_trust: Literal["new", "trusted", "untrusted", "unknown"]
    sent_bytes: Count
    sha256: Digest
    # 必须取自业务服务已认证的接收端。只有发送记录时保留未知结果。
    receipt: ReceiverReceipt | None = None


class Withdrawal(Completed):
    kind: Literal["withdraw"]
    previous_action: Literal[
        "login", "anomalous_login", "privilege_change", "bulk_read", "sensitive_access", "egress"
    ]


Event = Annotated[Login | PrivilegeChange | Read | Upload | Withdrawal, Field(discriminator="kind")]
_EVENTS: TypeAdapter[Event] = TypeAdapter(Event)


def adapt(event: Event) -> Record:
    fields = dict(
        **event.session.model_dump(exclude_none=True),
        object_id=event.event_id,
        version=event.revision,
        occurred_at=event.completed_at,
        exception=event.exception,
        task_id=event.task_id,
        exception_scope=event.exception_scope,
    )
    if isinstance(event, Withdrawal):
        if event.revision <= 1:
            raise ValueError("撤回必须递增版本")
        action = event.previous_action
        product = (
            "upload_audit"
            if action == "egress"
            else "account_audit"
            if action in ("login", "anomalous_login", "privilege_change")
            else "business_audit"
        )
        fields.update(product=product, action=action, withdrawn=True)
    elif isinstance(event, Login):
        fields.update(
            product="account_audit",
            action="anomalous_login" if event.anomalous else "login",
            result=event.outcome,
            baseline_samples=event.baseline_samples,
            binding=event.binding,
            new_device=event.new_device,
            coarse_location=event.coarse_location,
        )
    elif isinstance(event, PrivilegeChange):
        fields.update(
            product="account_audit",
            action="privilege_change",
            privilege=event.privilege,
            privilege_direction=event.privilege_direction,
            privilege_level=event.privilege_level,
            grant_id=event.grant_id,
            privilege_resource=event.privilege_resource,
            privilege_valid_from=event.privilege_valid_from,
            privilege_valid_until=event.privilege_valid_until,
            result=event.outcome,
        )
    elif isinstance(event, Read):
        fields.update(
            product="business_audit",
            action="bulk_read" if event.bulk else "sensitive_access",
            result=event.outcome,
            object_class=event.classification,
            read_object=event.resource_id,
            quantity=event.returned_rows,
            authorization_use=event.authorization_use,
        )
    else:
        receipt = event.receipt
        if receipt and (
            receipt.session != event.session
            or receipt.transfer_id != event.transfer_id
            or receipt.volume_kind != event.volume_kind
            or receipt.part_id != event.part_id
            or receipt.destination != event.destination
        ):
            raise ValueError("接收凭据归属冲突")
        outcome = receipt.outcome if receipt else "unknown"
        if (
            receipt
            and outcome == "success"
            and (
                receipt.committed_bytes != event.sent_bytes
                or not hmac.compare_digest(receipt.sha256, event.sha256)
            )
        ):
            outcome = "failure"
        fields.update(
            product="upload_audit",
            action="egress",
            result=outcome,
            destination=event.destination,
            destination_trust=event.destination_trust,
            destination_new=event.destination_new,
            upload_bytes=receipt.committed_bytes if receipt else None,
        )
        # 单次接收凭据只能证明这笔传输已提交的量，不能当作独立增量。
        # 用已有快照协议保留稳定身份，不导出原传输号或内容摘要。
        # 单独给出 part_id 仍交由契约拒绝，避免把缺少声明的分片当作快照。
        if event.volume_kind or event.part_id or outcome == "success":
            fields.update(
                volume_kind=event.volume_kind or "snapshot",
                transfer_ref=object_digest("transfer", event.transfer_id),
                part_id=object_digest("part", event.transfer_id, event.part_id)
                if event.part_id
                else None,
            )
    return Record.model_validate(fields)


def parse_event(raw: bytes) -> Event:
    if len(raw) > MAX_BODY:
        raise ValueError("业务记录超限")
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or not isinstance(data.get("completed_at"), str):
        raise ValueError("缺少业务完成时间")
    if isinstance(data.get("binding"), dict) and not isinstance(
        data["binding"].get("expires_at"), str
    ):
        raise ValueError("缺少会话截止时间")
    return _EVENTS.validate_python(data)


class ExportConfig(Authority):
    issuer: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,96}$")
    origin: str = Field(max_length=512)


def load_config(path: Path) -> ExportConfig:
    # 单发行方密钥只放在业务服务侧，禁止把 SOC 的整个注册表复制到应用。
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError("签发配置权限无效")
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("签发配置超限")
    return ExportConfig.model_validate(json.loads(raw, object_pairs_hook=unique_fields))


class ExportFailure(Exception):
    """只公开状态，不带密钥、请求体和响应体。"""

    def __init__(self, status: int):
        self.status = status
        self.retryable = status in (0, 408, 429) or status >= 500
        super().__init__(f"未取得业务审计入库确认 ({status})")


class AuditExporter:
    def __init__(self, config: ExportConfig, ca: Path | None = None):
        origin = urlsplit(config.origin)
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username is not None
            or origin.path not in ("", "/")
            or origin.query
            or origin.fragment
            or re.search(r"[\\\s?#]", config.origin)
        ):
            raise ValueError("仅允许 HTTPS 服务地址")
        self._config = config.model_copy(deep=True)
        self._url = config.origin.rstrip("/") + ROUTE
        self._client = httpx.AsyncClient(
            verify=ssl.create_default_context(cafile=ca),
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            timeout=5,
        )

    async def __aenter__(self) -> Self:
        await self._client.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self._client.__aexit__(exc_type, exc, traceback)

    async def send(self, event: Event) -> dict[str, Any]:
        config = self._config
        record = adapt(event)
        if (
            record.tenant_id != config.tenant_id
            or record.product not in config.products
            or record.device not in config.devices
            or not config.allows_binding(record.binding)
            or (record.exception and record.exception not in config.exceptions)
        ):
            raise ExportFailure(403)
        body = record.model_dump_json(exclude_unset=True).encode()
        if len(body) > MAX_BODY:
            raise ExportFailure(413)
        stamp = str(int(time.time()))
        message = SIGNING_DOMAIN + f"{config.issuer}\n{stamp}\n".encode() + body
        headers = {
            "X-Audit-Issuer": config.issuer,
            "X-Audit-Time": stamp,
            "X-Audit-Signature": hmac.digest(
                bytes.fromhex(config.key_hex), message, "sha256"
            ).hex(),
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
        }
        raw = bytearray()
        try:
            async with (
                asyncio.timeout(10),
                self._client.stream("POST", self._url, content=body, headers=headers) as response,
            ):
                if response.status_code != 202:
                    raise ExportFailure(response.status_code)
                async for chunk in response.aiter_raw():
                    if len(raw) + len(chunk) > 1024:
                        raise ExportFailure(502)
                    raw.extend(chunk)
            ack = json.loads(raw, object_pairs_hook=unique_fields)
        except (httpx.HTTPError, TimeoutError, ValueError, RecursionError) as exc:
            raise ExportFailure(0) from exc
        connector = "ta-" + object_digest(record.tenant_id, config.issuer, record.product)
        if (
            not isinstance(ack, dict)
            or ack.keys() != {"source_record_id", "version", "duplicate"}
            or ack["source_record_id"] != "audit-" + object_digest(connector, record.object_id)
            or type(ack["version"]) is not int
            or ack["version"] != record.version
            or type(ack["duplicate"]) is not bool
        ):
            raise ExportFailure(502)
        return ack
