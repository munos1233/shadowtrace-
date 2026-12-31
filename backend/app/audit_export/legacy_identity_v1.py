"""旧签发格式的唯一兼容层。保留旧分段检查、投影字段和摘要，禁止对新版套用。"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Self

from pydantic import AwareDatetime, Field, model_validator

from .identity import Closed

USER_FIELD = "ohos_user_id"
PROCESS_FIELDS = (
    "boot_id",
    "process_observer_id",
    "uid",
    "pid",
    "process_start_ticks",
    "process_exec_generation",
)


class Binding(Closed):
    # 旧版没有发送版本号，显式 1 与原记录按同一内容进行幂等校验。
    identity_version: int = Field(default=1, strict=True, ge=1, le=1, exclude=True)
    boot_id: str = Field(pattern=r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
    process_observer_id: str = Field(pattern=r"^[0-9]{1,10}-[0-9]{1,20}$")
    ohos_user_id: int = Field(strict=True, ge=0, le=2**53 - 1)
    uid: int = Field(strict=True, ge=200000, le=2**31 - 1)
    pid: int = Field(strict=True, gt=0, le=2**31 - 1)
    process_start_ticks: int = Field(strict=True, gt=0, le=2**63 - 1)
    process_exec_generation: int = Field(strict=True, gt=0, le=2**63 - 1)
    expires_at: AwareDatetime

    @model_validator(mode="after")
    def validate_user(self) -> Self:
        if self.uid // 200000 != self.ohos_user_id:
            raise ValueError("旧版本地身份冲突")
        return self


def local_user(attributes: dict[str, Any]) -> int | None:
    value = attributes.get(USER_FIELD)
    return value if type(value) is int and 0 <= value <= 2**31 - 1 else None


def process_key(device: str, data: dict[str, Any]) -> str | None:
    values = [data.get(key) for key in PROCESS_FIELDS]
    if not device or not all(isinstance(v, str) and v for v in values[:2]):
        return None
    uid = values[2]
    if (
        type(uid) is not int
        or uid < 200000
        or not all(type(v) is int and v > 0 for v in values[3:])
    ):
        return None
    return hashlib.sha256(json.dumps([device, *values], separators=(",", ":")).encode()).hexdigest()
