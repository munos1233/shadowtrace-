import type { ReceiptStep } from "../../services/fleetApi";

const clocks: Record<string, string> = {
  untrusted: "设备时钟异常", missing: "时间证据不足", before_execution: "早于执行", execution_only: "仅执行时读回",
  future: "时钟超前", ordered: "执行后采样",
};

const reasons: Record<string, string> = {
  probe_boot_changed: "启动实例已变更，需重新核实",
  probe_network_superseded: "已有后续网络处置",
  probe_network_reversed: "较新的网络快照与命令读回相反",
  probe_network_inconsistent: "网络快照与读回不一致",
  probe_network_before_review: "尚无执行后的网络快照",
  probe_dual_stack_unavailable: "双栈能力未确认",
  probe_soc_tls_unverified: "SOC 通道未确认",
  probe_isolation_state_unverified: "网络状态未知或恢复中",
  probe_isolation_readback_stale: "网络快照缺失或时间无效",
};

export function receiptReason(reason?: string) {
  return reason === "conflicting_receipts" ? "回执冲突，执行结果待核实" : reason;
}

export function ReviewClock({ sample }: { sample: ReceiptStep["latest_readback"] }) {
  if (!sample?.clock_quality) return null;
  return <div>{clocks[sample.clock_quality]}
    {sample.execution_at_ms && ` · 执行基准 ${new Date(sample.execution_at_ms).toLocaleString()}`}
    {sample.review_sequence == null ? " · 无复核序号" : ` · 第 ${sample.review_sequence} 次`}
    {sample.network_checked_at_ms != null && <div>
      网络快照 · {sample.network_state === "released" ? "已解除" : sample.network_state === "isolated" ? "已隔离" : "未知"}
      {" · "}{new Date(sample.network_checked_at_ms).toLocaleString()}
    </div>}
    {sample.reason && <div>{reasons[sample.reason] ?? "需要重新核实"}</div>}
  </div>;
}
