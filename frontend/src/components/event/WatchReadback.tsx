import type { ReceiptStep } from "../../services/fleetApi";

export default function WatchReadback({ step }: { step: ReceiptStep }) {
  if (step.op !== "UPDATE_WATCH_DIRS") return null;
  const current = step.latest_readback;
  const initial = step.evidence;
  const expected = current?.expected_present ?? initial?.expectedPresent;
  const label = (value?: boolean | null) => value === true ? "存在" : value === false ? "不存在" : "待核实";
  return (
    <div>
      {initial?.rootVersion && (
        <div>执行时显式根{label(initial.actualPresent)} · 版本 {initial.rootVersion}
          {initial.checkedAtMs ? ` · ${new Date(initial.checkedAtMs).toLocaleString()}` : ""}
        </div>
      )}
      {expected !== undefined && <div>期望显式根{label(expected)}，最近复核{label(current?.actual_present)}</div>}
      {current?.root_version && <div>根版本 {current.root_version} · 共 {current.root_count} 个根</div>}
      {current?.target_count !== undefined && (
        <div>目标 {current.target_count} 个，已配置 {current.listed_count} 个，活动 {current.live_count} 个</div>
      )}
      {current?.status === "superseded" && (expected ? "原新增监听已撤销" : "该根已重新加入监听")}
      <div>仅核对显式根，子目录及其他根的覆盖另查设备页。</div>
    </div>
  );
}
