import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import MappingContext from "../../src/components/event/MappingContext";
import ProbeExecutionPanel from "../../src/components/event/ProbeExecutionPanel";

afterEach(cleanup);

it("审批尚未生成命令号时展示调度阻塞，不虚构设备回执", () => {
  render(<ProbeExecutionPanel eventStatus="executing" receipts={[]} onRefresh={vi.fn()}
    scheduling={[{ action_id: "action-1", ready_age_s: 42, reason: "consumer_missing", status: "awaiting_schedule" }]} />);
  expect(screen.getByText("已审批，等待调度")).toBeTruthy();
  expect(screen.getByText(/等待 42 秒/)).toBeTruthy();
  expect(screen.getByText(/worker 和 beat/)).toBeTruthy();
  expect(screen.queryByText(/等待设备回执|暂无探针执行记录|执行失败/)).toBeNull();
});

it("原监听执行成功，最新根集已经撤销，不影响事件状态", () => {
  render(<ProbeExecutionPanel eventStatus="new" onRefresh={vi.fn()} receipts={[{
    command_id: "cmd-f61b8358", device_id: "board", timestamp_ms: 100, all_succeeded: true,
    verified: true, execution_status: "confirmed", results: [{
      op: "UPDATE_WATCH_DIRS", success: true, execution_status: "verified",
      evidence: { expectedPresent: true, actualPresent: true, rootVersion: "101", checkedAtMs: 100 },
      latest_readback: { status: "superseded", checked_at_ms: 200, expected_present: true,
        actual_present: false, root_count: 9, root_version: "102" },
    }],
  }]} />);
  expect(screen.getByText("执行已验证")).toBeTruthy();
  expect(screen.getByText(/原新增监听已撤销/)).toBeTruthy();
  expect(screen.getByText(/执行时显式根存在 · 版本 101/)).toBeTruthy();
  expect(screen.getByText(/根版本 102 · 共 9 个根/)).toBeTruthy();
  expect(screen.getByText("new")).toBeTruthy();
});

it("可执行映射只提供同执行代次上下文入口", () => {
  render(<MappingContext items={[
    { event_id: "evt-mapping", relation: "same_execution" },
    { incident_id: "pinc-0377317cb8ccc9ba", relation: "same_execution" },
    { event_id: "other", relation: "same_pid" },
  ]} />);
  expect(screen.getByText(/未证实注入/)).toBeTruthy();
  expect(screen.getByText(/查看映射告警/).getAttribute("href")).toBe("/events/evt-mapping");
  expect(screen.getByText(/查看关联案件/).getAttribute("href")).toBe("/incidents/pinc-0377317cb8ccc9ba");
  expect(screen.queryByText(/other/)).toBeNull();
});
