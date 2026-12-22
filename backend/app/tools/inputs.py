"""Per-tool input schemas for OpenHarmony EDR Probe response & rollback tools."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

TargetType = Literal["ip", "domain", "host", "file", "process", "account", "event", "source_object"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TimeRange(_Strict):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _ordered(self) -> TimeRange:
        if self.end < self.start:
            raise ValueError("time_range.end must be >= time_range.start")
        return self


class TargetInput(_Strict):
    """Common target envelope for OpenHarmony probe response tools."""

    target_type: TargetType = "host"
    target: str = "ohos-device"
    parameters: dict[str, Any] = Field(default_factory=dict)


class ProbeProcessOrHostInput(TargetInput):
    target_type: Literal["process", "host"] = "process"


class ProbeFileOrHostInput(TargetInput):
    target_type: Literal["file", "host", "process"] = "file"


class ProbeNetworkOrHostInput(TargetInput):
    target_type: Literal["ip", "domain", "file", "host", "process"] = "ip"


class ProbeHostOnlyInput(TargetInput):
    target_type: Literal["host", "process"] = "host"


TOOL_INPUT_MODELS: dict[str, type[BaseModel]] = {
    "ADD_APP_RUNNING_CONTROL_RULE": ProbeProcessOrHostInput,
    "DELETE_APP_RUNNING_CONTROL_RULE": ProbeProcessOrHostInput,
    "ADD_APP_INSTALL_CONTROL_RULE": ProbeProcessOrHostInput,
    "DELETE_APP_INSTALL_CONTROL_RULE": ProbeProcessOrHostInput,
    "REVOKE_PERMISSION": ProbeProcessOrHostInput,
    "SET_MUTE_POLICY": ProbeHostOnlyInput,
    "SET_DISABLE_POLICY": ProbeHostOnlyInput,
    "UPDATE_WATCH_DIRS": ProbeFileOrHostInput,
    "UPDATE_IOC_RULES": ProbeNetworkOrHostInput,
}
