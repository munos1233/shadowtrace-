/** SocDashboardPage — SOC overview wall (ISSUE-085).

  Dark theme (``.soc-dark``), fullscreen toggle, 30s polling.
  Scoped socket notifications trigger a coalesced refresh.
*/

import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button, Col, Row, Space, Typography, message } from "antd";
import {
  ArrowLeftOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import type { AxiosResponse } from "axios";
import apiClient from "../services/apiClient";
import { listEvents } from "../services/eventApi";
import { socketClient } from "../services/socketClient";
import type { StatsResponse } from "../types/stats";
import StatCardGrid from "../components/dashboard/StatCardGrid";
import SeverityPieChart from "../components/dashboard/SeverityPieChart";
import EventTrendChart from "../components/dashboard/EventTrendChart";
import HighRiskTicker, {
  type TickerItem,
} from "../components/dashboard/HighRiskTicker";
import AgentActivityStrip from "../components/dashboard/AgentActivityStrip";
import AuditSourcePanel from "../components/fleet/AuditSourcePanel";
import BehaviorCoveragePanel from "../components/fleet/BehaviorCoveragePanel";
import "./SocDashboardPage.css";

const REFRESH_MS = 30_000;

type Snapshot = {
  scope: string;
  stats: StatsResponse | null;
  ticker: TickerItem[] | null;
};

class ScopeChanged extends Error {}

export default function SocDashboardPage() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [problem, setProblem] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const current = useRef<AbortController>();
  const activeScope = useRef<string>();
  const stats = snapshot?.stats ?? null;
  const scope = snapshot?.scope;

  const clear = useCallback((reason?: string) => {
    current.current?.abort();
    current.current = undefined;
    activeScope.current = undefined;
    socketClient.disconnect();
    setSnapshot(null);
    setProblem(reason);
    setLoading(false);
  }, []);

  const scopeChanged = useCallback(() => {
    clear("授权范围已变化，已清空旧数据，请刷新。");
  }, [clear]);

  const refreshAll = useCallback(async (manual = false) => {
    if (current.current && !manual) return;
    current.current?.abort();
    const request = new AbortController();
    const { signal } = request;
    current.current = request;
    setLoading(true);
    let batchScope: string | undefined;

    // 三个请求可能跨过代理切换账号或授权收窄的时刻，禁止拼接不同范围的响应。
    async function read<T>(pending: Promise<AxiosResponse<T>>): Promise<T | null> {
      let result;
      try {
        result = await pending;
      } catch (error) {
        const status = (error as { status?: number }).status;
        if (status === 401 || status === 403) throw error;
        return null;
      }
      if (signal.aborted) return null;
      const stamp = result.headers?.["x-soc-scope"];
      if (typeof stamp !== "string" || !/^v1\.[a-f0-9]{64}$/.test(stamp) ||
          (batchScope && batchScope !== stamp)) throw new ScopeChanged();
      // 从其他路由进入时也需重新握手，避免复用身份切换前建立的实时连接。
      if (!batchScope && activeScope.current !== stamp) {
        activeScope.current = undefined;
        socketClient.disconnect();
        setSnapshot(null);
      }
      batchScope = stamp;
      return result.data;
    }

    try {
      const [metrics, high, critical] = await Promise.all([
        read(apiClient.get<StatsResponse>("/stats", { signal })),
        read(listEvents({ severity: "high", page: 1, page_size: 20 }, signal)),
        read(listEvents({ severity: "critical", page: 1, page_size: 20 }, signal)),
      ]);
      if (signal.aborted) return;
      if (!batchScope) {
        clear("大屏数据暂不可用，请重试。");
        return;
      }
      const ticker = high && critical
        ? [...new Map([...critical.items, ...high.items].map(row => [row.event_id, row])).values()]
          .map(row => ({
            event_id: row.event_id, severity: row.severity, title: row.title,
            event_type: row.event_type, created_at: row.created_at ?? undefined,
          }))
        : null;
      const confirmed = batchScope;
      activeScope.current = confirmed;
      // 统计短暂异常时，仅两个事件接口均重新确认同一授权范围才容许显示旧统计。
      setSnapshot(previous => ({
        scope: confirmed,
        stats: metrics ?? (ticker && previous?.scope === confirmed ? previous.stats : null),
        ticker,
      }));
      setProblem(!metrics ? "统计暂不可用" : undefined);
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ScopeChanged) scopeChanged();
      else clear("无法确认当前访问权限，已清空大屏，请重新登录或核对授权。");
    } finally {
      if (!signal.aborted) {
        current.current = undefined;
        setLoading(false);
      }
    }
  }, [clear, scopeChanged]);

  useEffect(() => {
    const reload = () => void refreshAll(true);
    // 返回后台标签页时，不能直接展示离开前的人员和设备数据。
    const visibility = () => {
      if (document.hidden) clear();
      else reload();
    };
    const timer = window.setInterval(() => {
      if (!document.hidden) void refreshAll();
    }, REFRESH_MS);
    document.addEventListener("visibilitychange", visibility);
    reload();
    return () => {
      current.current?.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [refreshAll, clear]);

  useEffect(() => {
    if (!scope) return;
    socketClient.ensureGlobalRoom();
    // 不直接展示旧连接中的高危事件。服务端按当前凭据重查，突发通知合并刷新。
    let timer: number | undefined;
    const unsubscribe = socketClient.onEvent(evt => {
      if (evt.type !== "event_created" && evt.type !== "state_change" &&
          evt.type !== "writeback_updated") return;
      if (timer != null) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        if (scope === activeScope.current) void refreshAll();
      }, 500);
    });
    return () => {
      unsubscribe();
      window.clearTimeout(timer);
    };
  }, [scope, refreshAll]);

  const toggleFullscreen = async () => {
    const el = rootRef.current;
    if (!el) return;
    try {
      if (!document.fullscreenElement) {
        await el.requestFullscreen();
        setFullscreen(true);
      } else {
        await document.exitFullscreen();
        setFullscreen(false);
      }
    } catch {
      message.warning("当前浏览器不支持全屏");
    }
  };

  useEffect(() => {
    const onFsChange = () => {
      setFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener("fullscreenchange", onFsChange);
    return () => document.removeEventListener("fullscreenchange", onFsChange);
  }, []);

  return (
    <div className="soc-dark" ref={rootRef} data-testid="soc-dashboard">
      <div className="soc-header">
        <div>
          <h1 className="soc-brand">ShadowTrace 可信审计</h1>
          <p className="soc-subtitle">
            当前授权范围 · 动作执行、效果验证与写回确认
            {loading ? " · 刷新中…" : ""}
          </p>
        </div>
        <Space>
          <Link to="/events" data-testid="soc-back-events">
            <Button icon={<ArrowLeftOutlined />}>返回事件看板</Button>
          </Link>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => void refreshAll(true)}
            data-testid="soc-refresh"
          >
            刷新
          </Button>
          <Button
            type="primary"
            icon={fullscreen ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
            onClick={() => void toggleFullscreen()}
            data-testid="soc-fullscreen"
          >
            {fullscreen ? "退出全屏" : "全屏模式"}
          </Button>
        </Space>
      </div>

      {problem ? (
        <Typography.Text type="danger" data-testid="soc-stats-unavailable">
          {problem}{stats ? " · 显示当前授权范围内上次成功统计" : ""}
        </Typography.Text>
      ) : null}

      <StatCardGrid stats={stats} />
      {snapshot && (
        <section key={snapshot.scope}>
          <div style={{ marginTop: 16 }}>
            <Typography.Paragraph style={{ color: "#8c9bb3" }}>
              账号、业务操作、上传、模型和影子规则分别判断。
              没有签发源时不能把跨域 0 案写成零风险。
            </Typography.Paragraph>
            <BehaviorCoveragePanel scope={snapshot.scope} onScopeChange={scopeChanged} />
            <AuditSourcePanel scope={snapshot.scope} onScopeChange={scopeChanged} />
          </div>

          <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
            <Col xs={24} lg={10}>
              <SeverityPieChart bySeverity={stats?.by_severity ?? {}} />
            </Col>
            <Col xs={24} lg={14}>
              <EventTrendChart series={stats?.events_last_24h ?? []} />
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
            <Col xs={24} lg={12}>
              {snapshot.ticker ? <HighRiskTicker items={snapshot.ticker} />
                : <Typography.Text type="warning">高风险事件暂不可用</Typography.Text>}
            </Col>
            <Col xs={24} lg={12}>
              <AgentActivityStrip />
            </Col>
          </Row>

        </section>
      )}
      <Typography.Paragraph
        style={{ color: "#8c9bb3", marginTop: 16, marginBottom: 0, fontSize: 12 }}
      >
        每 30 秒刷新一次，收到事件通知后按当前权限更新。
      </Typography.Paragraph>
    </div>
  );
}
