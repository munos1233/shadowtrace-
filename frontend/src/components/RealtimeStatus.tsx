import { useEffect, useState } from "react";
import { Typography } from "antd";
import { socketClient } from "../services/socketClient";

export default function RealtimeStatus() {
  const [connected, setConnected] = useState(socketClient.isConnected);
  const [lastRefresh, setLastRefresh] = useState<string>();

  useEffect(() => socketClient.onStatus(setConnected), []);
  useEffect(() => {
    const mark = () => setLastRefresh(new Date().toLocaleString("zh-CN", { hour12: false }));
    mark();
    const timer = window.setInterval(mark, 30_000);
    return () => window.clearInterval(timer);
  }, [connected]);

  const api = `${window.location.origin}/api/v1`;
  if (connected) {
    return (
      <Typography.Text type="secondary" data-testid="realtime-status">
        API {api} · 实时通道已连接 {socketClient.endpoint}
      </Typography.Text>
    );
  }
  return (
    <Typography.Text type="warning" data-testid="realtime-status">
      实时连接中断，最近刷新于 {lastRefresh ?? "尚未刷新"} · API {api}
    </Typography.Text>
  );
}
