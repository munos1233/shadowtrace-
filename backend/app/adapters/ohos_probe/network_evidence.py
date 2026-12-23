"""共用网络快照判定。操作准入和既有命令的持续效果分别取证。"""

from __future__ import annotations

from dataclasses import dataclass

RECENT_SAMPLE_MS = 150_000


@dataclass(frozen=True)
class NetworkSnapshot:
    state: str | None
    checked: int | None
    reason: str | None
    boot: str
    epoch: int | None

    def operation_reason(self, op: str) -> str | None:
        # 只读查询本身可用于消除恢复中或缺少读回的不确定性。
        if op == "GET_HOST_ISOLATION" and self.reason in (
            "probe_soc_tls_unverified",
            "probe_isolation_state_unverified",
        ):
            return None
        if self.reason:
            return self.reason
        if op == "RELEASE_HOST_ISOLATION" and self.state == "released":
            return "probe_already_released"
        return None

    def review(self, desired, sample, binding, executed):
        """能力快照能否决旧证明，不能单独代替命令级复核。"""
        decision = {
            "network_state": self.state,
            "network_checked_at_ms": self.checked,
            "basis": "command_and_network_v1",
        }
        boot = binding.get("claimBootId")
        epoch = binding.get("networkEpoch")
        if boot is not None and (not boot or boot != self.boot):
            reason = "probe_boot_changed"
        elif "bootId" in sample and (not self.boot or sample["bootId"] != self.boot):
            reason = "probe_boot_changed"
        elif epoch is not None and epoch != self.epoch:
            return dict(decision, status="superseded", reason="probe_network_superseded")
        elif self.reason:
            reason = self.reason
        elif not executed or self.checked <= executed:
            reason = "probe_network_before_review"
        elif self.state != desired:
            if self.checked >= sample["checkedAtMs"]:
                return dict(decision, status="unverified", reason="probe_network_reversed")
            reason = "probe_network_inconsistent"
        else:
            return decision
        return dict(decision, status="unknown", reason=reason)


def network_snapshot(caps, now_ms, *, boot="", epoch=None, readbacks=None) -> NetworkSnapshot:
    caps = caps if isinstance(caps, dict) else {}
    network = caps.get("network")
    network = network if isinstance(network, dict) else {}
    checked = network.get("checkedAtMs")
    if type(checked) is not int or checked <= 0:
        checked = None
    state = network.get("state")
    if state not in ("released", "isolated", "unverified"):
        state = None
    reason = None
    if checked is None or not 0 <= now_ms - checked <= RECENT_SAMPLE_MS:
        reason = "probe_isolation_readback_stale"
    elif network.get("dualStack") is not True:
        reason = "probe_dual_stack_unavailable"
    elif caps.get("socTlsChannel") is not True:
        reason = "probe_soc_tls_unverified"
    elif (
        caps.get("recoveryPending") is not False
        or state not in ("isolated", "released")
        or ("bootId" in network and (not boot or network["bootId"] != boot))
    ):
        reason = "probe_isolation_state_unverified"
    current = readbacks.get("network") if isinstance(readbacks, dict) else None
    if reason is None and isinstance(current, dict):
        at = current.get("checkedAtMs")
        if type(at) is int and at > checked and current.get("state") != state:
            # 新读回和较旧快照矛盾，目录只开放查询，不允许依赖旧状态的变更。
            reason = "probe_isolation_state_unverified"
    return NetworkSnapshot(state, checked, reason, boot, epoch)
