import axios, { AxiosError, type AxiosAdapter } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { apiClient, setApiErrorToastHandler } from "../../src/services/apiClient";
import { getCollectionCoverage, getCollectorGaps, getInventory, getNetSnapshot, listConnectors } from "../../src/services/fleetApi";

const toast = vi.fn();
const networkFailure: AxiosAdapter = async (config) => {
  throw new AxiosError("Network Error", "ERR_NETWORK", config);
};
const originalAdapter = apiClient.defaults.adapter;

describe("API error feedback", () => {
  beforeEach(() => {
    toast.mockClear();
    setApiErrorToastHandler(toast);
    apiClient.defaults.adapter = networkFailure;
  });
  afterEach(() => {
    apiClient.defaults.adapter = originalAdapter;
    vi.useRealTimers();
    setApiErrorToastHandler(() => {});
  });

  it("preserves cancellation without showing a toast", async () => {
    const controller = new AbortController();
    controller.abort();
    const err = await apiClient.get("/events", { signal: controller.signal }).catch((error) => error);
    expect(axios.isCancel(err)).toBe(true);
    expect(toast).not.toHaveBeenCalled();
  });

  it("merges only identical transport toasts for a fixed window, rejecting every request", async () => {
    vi.useFakeTimers();
    await expect(apiClient.get("/silent", { skipGlobalErrorToast: true })).rejects.toMatchObject({ error_code: "network_error" });
    expect(toast).not.toHaveBeenCalled();
    const results = await Promise.allSettled(["/events", "/connectors", "/approvals"].map((path) => apiClient.get(path)));
    for (const result of results) {
      expect(result).toMatchObject({ status: "rejected", reason: { error_code: "network_error", message: "Network Error" } });
    }
    expect(toast).toHaveBeenCalledTimes(1);
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("网络连接失败"));
    await expect(apiClient.get("/different", { adapter: async (config) => {
      throw new AxiosError("连接被重置", "ERR_NETWORK", config);
    } })).rejects.toThrow("连接被重置");
    expect(toast).toHaveBeenCalledWith("连接被重置");
    vi.advanceTimersByTime(1_900);
    await expect(apiClient.get("/events")).rejects.toThrow("Network Error");
    expect(toast).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(100);
    await expect(apiClient.get("/events")).rejects.toThrow("Network Error");
    expect(toast).toHaveBeenCalledTimes(3);
  });

  it("does not merge HTTP responses or silence timeouts", async () => {
    const adapter: AxiosAdapter = async (config) => {
      throw new AxiosError("Forbidden", "ERR_BAD_REQUEST", config, undefined, {
        config, status: 403, statusText: "Forbidden", headers: {},
        data: { error_code: "access_denied", error_message: "没有权限" },
      });
    };
    for (let i = 0; i < 2; i++) {
      await expect(apiClient.get("/events", { adapter })).rejects.toMatchObject({ error_code: "access_denied", status: 403 });
    }
    expect(toast).toHaveBeenCalledTimes(2);
    expect(toast).toHaveBeenCalledWith("没有权限");
    await expect(apiClient.get("/events", { adapter: async (config) => {
      throw new AxiosError("timeout", "ECONNABORTED", config);
    } })).rejects.toMatchObject({ error_code: "timeout" });
    expect(toast).toHaveBeenCalledTimes(3);
  });

  it("handles Fleet failures locally but keeps default connector calls visible", async () => {
    const { signal } = new AbortController();
    const adapter = vi.fn(networkFailure);
    apiClient.defaults.adapter = adapter;
    const results = await Promise.allSettled([
      listConnectors(signal, { skipGlobalErrorToast: true }),
      getCollectorGaps("board", signal), getInventory("board", signal), getNetSnapshot("board", signal), getCollectionCoverage("board", signal),
    ]);
    expect(results.every(({ status }) => status === "rejected")).toBe(true);
    expect(adapter).toHaveBeenCalledTimes(5);
    for (const [config] of adapter.mock.calls) expect(config.signal).toBe(signal);
    expect(toast).not.toHaveBeenCalled();
    await expect(listConnectors()).rejects.toThrow("Network Error");
    expect(toast).toHaveBeenCalledTimes(1);
  });

  it("rejects malformed Fleet responses instead of treating them as empty results", async () => {
    apiClient.defaults.adapter = async (config) => ({ config, status: 200, statusText: "OK", headers: {}, data: {} });
    await expect(listConnectors()).rejects.toThrow("设备列表响应格式异常");
    await expect(getInventory("board")).rejects.toThrow("软件清单响应格式异常");
    await expect(getNetSnapshot("board")).rejects.toThrow("网络快照响应格式异常");
    await expect(getCollectorGaps("board")).rejects.toThrow("采集缺口响应格式异常");
    await expect(getCollectionCoverage("board")).rejects.toThrow("采集覆盖响应格式异常");
  });

  it("keeps commit metrics when unpacking collection coverage", async () => {
    const data = { coverage_view: { sources: [], uplink_lanes: [] }, alert_ingest: { recent_realtime_count: 0 },
      detection_counts: { rules: 1, indicators: 0 } };
    apiClient.defaults.adapter = async (config) => ({ config, status: 200, statusText: "OK", headers: {}, data });
    await expect(getCollectionCoverage("board")).resolves.toMatchObject({
      ...data.coverage_view, alert_ingest: data.alert_ingest, detection_counts: data.detection_counts,
    });
  });

  it("accepts valid empty snapshots from devices that have not reported", async () => {
    apiClient.defaults.adapter = async (config) => ({
      config, status: 200, statusText: "OK", headers: {},
      data: { items: [], software_inventory: {}, net_snapshot: null, coverage_view: null },
    });
    await expect(listConnectors()).resolves.toEqual([]);
    await expect(getInventory("board")).resolves.toMatchObject({ software_inventory: {} });
    await expect(getNetSnapshot("board")).resolves.toEqual({});
    await expect(getCollectionCoverage("board")).resolves.toBeNull();
  });
});
