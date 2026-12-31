"""签发端与接收端共用的封闭字段、签名域与对象标识。"""

import hashlib
import json
from datetime import timedelta
from typing import Annotated, Any, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from .identity import Closed as Closed
from .identity import Identifier as Identifier
from .identity import Namespace, SessionBindingV2
from .legacy_identity_v1 import Binding as Binding

EXCEPTIONS = frozenset(
    {
        "vpn",
        "shared_egress",
        "shared_device",
        "legitimate_roam",
        "authorized_backup",
        "permission_revocation",
        "software_upgrade",
        "authorized_export",
    }
)
SessionBinding = Binding | SessionBindingV2
Count = Annotated[int, Field(strict=True, ge=0, le=2**53 - 1)]
Product = Literal["account_audit", "business_audit", "upload_audit"]
MAX_BODY = 16384
SIGNING_DOMAIN = b"POST /api/v1/ingestion/trusted-audit\nv1\n"


class Authority(Closed):
    tenant_id: Identifier
    key_hex: str = Field(pattern=r"^[a-fA-F0-9]{64}$", repr=False)
    products: set[Product] = Field(min_length=1)
    devices: set[Identifier] = Field(min_length=1, max_length=10000)
    exceptions: set[str] = Field(default_factory=set)
    # 仅接收端配置可开启旧版单记录例外。按签发者和类型分别到期。
    legacy_exception_until: dict[
        Literal["authorized_backup", "software_upgrade"], AwareDatetime
    ] = Field(default_factory=dict)
    # 多个签发方通过相同的租户内账号域共享身份，缺省按签发方隔离。
    audit_realm: Identifier | None = None
    bind_sessions: bool = Field(default=False, strict=True)
    identity_namespaces: set[Namespace] | None = Field(default=None, min_length=1, max_length=64)
    accept_legacy_bindings: bool | None = Field(default=None, strict=True)
    # 仅接入真实鉴权决定的业务审计源可以为读取提供使用证明。
    attest_authorization_use: bool = Field(default=False, strict=True)
    # 事件驱动的来源可以不设周期。未声明时不能根据安静时段断言掉线。
    expected_interval_seconds: int | None = Field(default=None, strict=True, ge=1, le=604800)

    @model_validator(mode="after")
    def check_namespace_grants(self) -> Self:
        if (self.identity_namespaces or self.accept_legacy_bindings is not None) and (
            not self.bind_sessions or "account_audit" not in self.products
        ):
            raise ValueError("签发绑定必须同时授权账号审计与会话绑定")
        if self.accept_legacy_bindings is False and not self.identity_namespaces:
            raise ValueError("禁用旧版绑定必须声明新版本地身份命名空间")
        return self

    def allows_binding(self, binding: SessionBinding | None) -> bool:
        if binding is None:
            return True
        if not self.bind_sessions:
            return False
        if isinstance(binding, SessionBindingV2):
            return (
                self.identity_namespaces is not None
                and binding.namespace in self.identity_namespaces
            )
        # 旧配置只接收旧版。新增命名空间后，兼容过渡期必须显式声明。
        if self.accept_legacy_bindings is None:
            return not self.identity_namespaces
        return self.accept_legacy_bindings


ACTIONS = {
    "account_audit": {"login", "anomalous_login", "privilege_change"},
    "business_audit": {"sensitive_access", "bulk_read"},
    "upload_audit": {"egress"},
}


class ExceptionScope(Closed):
    # 声明随整条记录签名，必须精确匹配当前任务、动作、对象和时效。
    approval_id: Identifier
    task_id: Identifier
    action: Identifier
    target: Identifier
    valid_from: AwareDatetime
    valid_until: AwareDatetime


PrivilegeDirection = Literal["grant", "elevate", "reduce", "revoke", "unknown"]
PrivilegeLevel = Literal["read", "write", "admin", "unknown"]


class AuthorizationUse(Closed):
    # 访问控制服务针对本次读取实际采用的允许决策，随业务成功记录签发。
    grant_id: Identifier
    privilege: Identifier
    decision_id: Identifier


class Record(Closed):
    tenant_id: Identifier
    product: Product
    object_id: Identifier
    version: int = Field(strict=True, gt=0, le=2**31 - 1)
    occurred_at: AwareDatetime
    device: Identifier
    account: Identifier
    session_id: Identifier
    session_instance: Identifier | None = None
    action: Identifier
    result: Literal["success", "failure", "denied", "partial", "unknown"] = "unknown"
    withdrawn: bool = Field(default=False, strict=True)
    exception: Identifier | None = None
    exception_scope: ExceptionScope | None = None
    task_id: Identifier | None = None
    binding: SessionBinding | None = None
    coarse_location: Identifier | None = None
    new_device: bool = Field(default=False, strict=True)
    baseline_samples: Count | None = None
    privilege: Identifier | None = None
    privilege_direction: PrivilegeDirection | None = None
    privilege_level: PrivilegeLevel | None = None
    grant_id: Identifier | None = None
    privilege_resource: Identifier | None = None
    privilege_valid_from: AwareDatetime | None = None
    privilege_valid_until: AwareDatetime | None = None
    authorization_use: AuthorizationUse | None = None
    object_class: Literal["sensitive", "restricted", "ordinary", "unknown"] | None = None
    read_object: Identifier | None = None
    quantity: Count | None = None
    destination: Identifier | None = None
    destination_trust: Literal["new", "trusted", "untrusted", "unknown"] = "unknown"
    destination_new: bool | None = Field(default=None, strict=True)
    upload_bytes: Count | None = None
    volume_kind: Literal["delta", "snapshot", "retry"] | None = None
    transfer_ref: Identifier | None = None
    part_id: Identifier | None = None
    object_count: Count | None = None

    @model_validator(mode="after")
    def validate_contract(self) -> Self:
        if self.action not in ACTIONS[self.product]:
            raise ValueError("审计源与动作不符")
        fields = {
            "account_audit": {
                "binding",
                "coarse_location",
                "new_device",
                "baseline_samples",
                "privilege",
                "privilege_direction",
                "privilege_level",
                "grant_id",
                "privilege_resource",
                "privilege_valid_from",
                "privilege_valid_until",
            },
            "business_audit": {"object_class", "read_object", "quantity", "authorization_use"},
            "upload_audit": {
                "destination",
                "destination_trust",
                "destination_new",
                "upload_bytes",
                "volume_kind",
                "transfer_ref",
                "part_id",
                "object_count",
            },
        }
        if self.model_fields_set & (set.union(*fields.values()) - fields[self.product]):
            raise ValueError("审计字段与来源不符")
        if self.volume_kind or self.transfer_ref or self.part_id:
            if (
                not self.volume_kind
                or not self.transfer_ref
                or (self.result == "success" and self.upload_bytes is None)
            ):
                raise ValueError("分片计量需绑定传输、字节数和计量方式")
            if bool(self.part_id) != (self.volume_kind in ("delta", "retry")):
                raise ValueError("增量与重试需分片标识，累计快照不得携带分片标识")
        if self.exception and self.exception not in EXCEPTIONS:
            raise ValueError("例外类型未知")
        if self.exception == "permission_revocation" and self.action != "privilege_change":
            raise ValueError("权限收回例外只适用于该条权限变化")
        if self.exception_scope and not self.exception:
            raise ValueError("审批范围缺少例外类型")
        if self.destination_new is False and self.destination_trust == "new":
            raise ValueError("目的地熟悉度冲突")
        if self.action != "privilege_change" and (self.privilege_direction or self.privilege_level):
            raise ValueError("权限方向只允许出现在权限变化中")
        if self.action != "privilege_change" and (self.grant_id or self.privilege_resource):
            raise ValueError("授权范围只能由权限变更记录声明")
        if self.privilege_valid_from or self.privilege_valid_until:
            if self.privilege_direction not in ("grant", "elevate") or (
                self.privilege_valid_until
                and self.privilege_valid_until
                <= max(self.occurred_at, self.privilege_valid_from or self.occurred_at)
            ):
                raise ValueError("授权有效期无效")
        if self.binding:
            b = self.binding
            if (
                self.action not in ("login", "anomalous_login")
                or self.result != "success"
                or self.withdrawn
                or self.exception
                or (isinstance(b, SessionBindingV2) and not self.session_instance)
                or not self.occurred_at < b.expires_at <= self.occurred_at + timedelta(minutes=15)
            ):
                raise ValueError("会话绑定无效")
        if not self.withdrawn:
            if self.action == "anomalous_login" and not (self.coarse_location or self.new_device):
                raise ValueError("缺异常登录依据")
            if self.action == "privilege_change" and not self.privilege:
                raise ValueError("缺权限变化")
            if self.product == "business_audit" and (not self.read_object or self.quantity is None):
                raise ValueError("缺读取对象或数量")
            if self.product == "upload_audit" and not self.destination:
                raise ValueError("缺目的地")
        return self


def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("重复字段")
    return data


def object_digest(*parts: object) -> str:
    return hashlib.sha256(
        json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
