import { useEffect, useState } from "react";
import { Button, Typography } from "antd";
import { socketClient, type RealtimeState } from "../services/socketClient";

export const BOARD_REFRESH_EVENT = "soc:board-refreshed";

export function markBoardRefreshed() {
  window.dispatchEvent(new Event(BOARD_REFRESH_EVENT));
}

function initialRealtimeState(): RealtimeState {
  if (socketClient.state) return socketClient.state;
  return {
    connected: socketClient.isConnected,
    mode: socketClient.isConnected ? "realtime" : "disconnected",
  };
}

export default function RealtimeStatus() {
  const [rtState, setRtState] = useState<RealtimeState>(initialRealtimeState);
  const [lastRefresh, setLastRefresh] = useState<string>();

  useEffect(() => {
    if (typeof socketClient.onMode === "function") {
      return socketClient.onMode(setRtState);
    }
    return socketClient.onStatus((connected) =>
      setRtState({ connected, mode: connected ? "realtime" : "disconnected" }),
    );
  }, []);
  useEffect(() => {
    const mark = () => setLastRefresh(new Date().toLocaleString("zh-CN", { hour12: false }));
    window.addEventListener(BOARD_REFRESH_EVENT, mark);
    return () => window.removeEventListener(BOARD_REFRESH_EVENT, mark);
  }, []);

  const api = `${window.location.origin}/api/v1`;
  const handleRetry = () => {
    if (typeof socketClient.retry === "function") {
      socketClient.retry();
    } else {
      socketClient.connect();
    }
  };
  if (rtState.mode === "realtime") {
    const scopeLabel = rtState.scope === "scoped" ? "（按设备范围）" : "";
    return (
      <Typography.Text
        type="secondary"
        data-testid="realtime-status"
        style={{ fontSize: 12, lineHeight: 1.4, overflowWrap: "anywhere" }}
      >
        API {api} · 实时通道已连接{scopeLabel} {socketClient.endpoint}
        {lastRefresh ? ` · 最近成功刷新 ${lastRefresh}` : ""}
      </Typography.Text>
    );
  }
  if (rtState.mode === "connecting") {
    return (
      <Typography.Text
        type="secondary"
        data-testid="realtime-status"
        style={{ fontSize: 12, lineHeight: 1.4, overflowWrap: "anywhere" }}
      >
        实时通道正在确认订阅… · 最近成功刷新于 {lastRefresh ?? "尚未成功刷新"} · API {api}
      </Typography.Text>
    );
  }
  if (rtState.mode === "polling") {
    return (
      <Typography.Text
        type="warning"
        data-testid="realtime-status"
        style={{ fontSize: 12, lineHeight: 1.4, overflowWrap: "anywhere" }}
      >
        已降级为轮询更新{rtState.reason ? `（${rtState.reason}）` : ""} · 最近成功刷新于{" "}
        {lastRefresh ?? "尚未成功刷新"} · API {api}{" "}
        <Button type="link" size="small" style={{ padding: 0 }} onClick={handleRetry}>
          重试
        </Button>
      </Typography.Text>
    );
  }
  return (
    <Typography.Text
      type="warning"
      data-testid="realtime-status"
      style={{ fontSize: 12, lineHeight: 1.4, overflowWrap: "anywhere" }}
    >
      实时连接中断，最近成功刷新于 {lastRefresh ?? "尚未成功刷新"} · API {api}{" "}
      <Button type="link" size="small" style={{ padding: 0 }} onClick={handleRetry}>
        重试
      </Button>
    </Typography.Text>
  );
}
