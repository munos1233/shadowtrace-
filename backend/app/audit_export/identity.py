"""跨平台的本地身份与进程代次。账号和设备属于已签发会话，不能由 UID 推导。"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

ADAPTER_OBSERVATION = "adapter-observation-v2"
Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_.@:-]+$")]
Namespace = Annotated[str, Field(max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$")]


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class ProcessGeneration(Closed):
    # 观察者重启、设备重启、PID 复用和同 PID 再执行分别改变代次。
    boot_id: Identifier
    process_observer_id: Identifier
    pid: int = Field(strict=True, gt=0, le=2**31 - 1)
    process_start_ticks: int = Field(strict=True, gt=0, le=2**63 - 1)
    process_exec_generation: int = Field(strict=True, gt=0, le=2**63 - 1)


class PlatformIdentity(Closed):
    # 本地用户标识由命名空间对应的系统适配器直接给出，零值用户也必须显式标识。
    identity_version: int = Field(strict=True, ge=2, le=2)
    namespace: Namespace
    local_user_id: Identifier
    process: ProcessGeneration

    def process_key(self, device: str) -> str:
        if not device:
            raise ValueError("缺少设备身份")
        encoded = json.dumps(
            [
                "platform-identity-v2",
                device,
                self.namespace,
                self.local_user_id,
                self.process.model_dump(),
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(encoded.encode()).hexdigest()


class SessionBindingV2(PlatformIdentity):
    expires_at: AwareDatetime

    def identity(self) -> PlatformIdentity:
        return PlatformIdentity.model_validate(self.model_dump(exclude={"expires_at"}))
