import AuditSourcePanel from "../components/fleet/AuditSourcePanel";
import BehaviorCoveragePanel from "../components/fleet/BehaviorCoveragePanel";
/** F1: live device fleet view — sessions, capabilities, inventory / net / coverage. */

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { markBoardRefreshed } from "../components/RealtimeStatus";
import { Alert, Button, Card, Space, Spin, Table, Tag, Typography } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import { ApiError } from "../services/apiClient";
import CorrelationHealth from "../components/fleet/CorrelationHealth";
import CollectionCoveragePanel, { CollectorGapPanel } from "../components/fleet/CollectionCoveragePanel";
import {
  getCollectionCoverage,
  getCommandHistory,
  type CommandHistory,
  getCollectorGaps,
  getInventory,
  getNetSnapshot,
  listConnectors,
  type ConnectorItem,
  type InventoryDetail,
} from "../services/fleetApi";

const CAPABILITY_COLOR: Record<string, string> = {
  SUPPORTED: "green",
  UNSUPPORTED: "orange",
  NOT_REQUIRED: "default",
};

const INVENTORY_STATUS: Record<string, string> = {
  current: "完整清单",
  assembling: "等待分片",
  stale: "上一份完整清单已过期",
  resync_required: "需要重新同步",
  no_baseline: "尚无完整清单",
};
const COVERAGE_REFRESH_MS = 30_000;
const LIST_STALE_MS = 90_000;

function requestMessage(error: unknown) {
  if (!(error instanceof Error) || !error.message) return "请求失败，请稍后重试";
  if (error.message === "Network Error") return "网络连接失败，请检查网络或服务状态";
  if (error.message === "Request timed out") return "请求超时，请稍后重试";
  return error.message;
}

// 列表和各展开面板独立保存最近一次成功结果；null 和空数组也可能是有效结果。
function useFleetSnapshot<T>(load: (signal: AbortSignal) => Promise<T>, revision: number, refreshMs?: number) {
  const [snapshot, setSnapshot] = useState<{ data: T; updatedAt: number }>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [attempt, setAttempt] = useState(0);
  const retry = useCallback(() => setAttempt((value) => value + 1), []);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    async function refresh() {
      setLoading(true);
      try {
        const data = await load(signal);
        if (signal.aborted) return;
        setSnapshot({ data, updatedAt: Date.now() });
        setError(undefined);
        markBoardRefreshed();
      } catch (err) {
        if (!signal.aborted) {
          if (err instanceof ApiError && [401, 403, 404].includes(err.status ?? 0)) setSnapshot(undefined);
          setError(requestMessage(err));
        }
      } finally {
        if (!signal.aborted) {
          setLoading(false);
          if (refreshMs !== undefined) timer = window.setTimeout(refresh, refreshMs);
        }
      }
    }
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [load, refreshMs, revision, attempt]);

  useEffect(() => {
    if (!error || loading) return;
    window.addEventListener("online", retry);
    return () => window.removeEventListener("online", retry);
  }, [error, loading, retry]);
  return { snapshot, loading, error, retry };
}

function LoadFailure({ title, error, updatedAt, loading, retry }: {
  title: string;
  error: string;
  updatedAt?: number;
  loading: boolean;
  retry: () => void;
}) {
  const stale = updatedAt !== undefined;
  return (
    <Alert
      type={stale ? "warning" : "error"}
      showIcon
      style={{ marginBottom: 12 }}
      message={`${title}${stale ? "刷新失败" : "加载失败"}`}
      description={stale
        ? `${error}。上次成功更新于 ${new Date(updatedAt).toLocaleString()}，数据可能已过期。`
        : error}
      action={<Button size="small" loading={loading} onClick={retry} aria-label={`重试${title}`}>重试</Button>}
    />
  );
}

function DevicePanel<T>({ title, deviceId, revision, load, children, refreshMs, hideOnError }: {
  title: string;
  deviceId: string;
  revision: number;
  load: (id: string, signal: AbortSignal) => Promise<T>;
  children: (data: T) => ReactNode;
  hideOnError?: boolean;
  refreshMs?: number;
}) {
  const fetchPanel = useCallback((signal: AbortSignal) => load(deviceId, signal), [deviceId, load]);
  const { snapshot, loading, error, retry } = useFleetSnapshot(fetchPanel, revision, refreshMs);
  return (
    <Card
      size="small"
      title={title}
      style={{ minWidth: 0, maxWidth: "100%", overflow: "hidden" }}
      extra={refreshMs && `${title === "采集覆盖" ? "覆盖心跳 · " : ""}每 ${refreshMs / 1000} 秒刷新`}
    >
      {loading && !error && <Spin size="small" aria-label={`正在加载${title}`} />}
      {error && <LoadFailure title={title} error={error} updatedAt={snapshot?.updatedAt} loading={loading} retry={retry} />}
      {snapshot && !(error && hideOnError) && children(snapshot.data)}
    </Card>
  );
}

const inventoryStage: Record<string, string> = {
  bms_ipc_disabled: "当前构建未启用 BMS IPC",
  sam_unavailable: "系统服务管理器不可用",
  bms_service_unavailable: "未取得 BMS 服务对象",
  bms_interface_unavailable: "BMS 服务对象已取得，接口转换失败",
  bms_proxy_unavailable: "旧版代理不可用，无法区分服务获取和接口转换",
  bms_query_failed: "已取得 BMS 接口，查询失败",
  inventory_query_failed: "清单查询失败",
  inventory_bundle_cap: "查询超过包数量上限，本轮未发布",
  inventory_invalid_bundle: "包记录异常或身份重复，本轮未发布",
  inventory_page_blocked: "清单页未入队，等待重试",
  inventory_snapshot_write_failed: "端侧清单快照写入失败",
  governor_deferral_expired: "清单采集延期超过预算",
  publishing: "查询完成，正在发送分片",
  queued: "端侧分片已入队",
  unknown: "未提供本轮采集阶段",
};

function timestamp(value: unknown) {
  return typeof value === "number" && value > 0 ? new Date(value).toLocaleString() : "未知";
}

function ageText(value: unknown) {
  if (typeof value !== "number" || value < 0) return "未知";
  if (value < 60_000) return `${Math.floor(value / 1000)} 秒`;
  if (value < 3600_000) return `${Math.floor(value / 60_000)} 分钟`;
  return `${Math.floor(value / 3600_000)} 小时 ${Math.floor(value / 60_000) % 60} 分钟`;
}

function NetworkPanel({ net }: { net: Record<string, unknown> }) {
  // 基于 SOC 读时年龄定时过期，即使下一次刷新失败也不能一直显示为当前。
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    setExpired(false);
    if (net.freshness !== "fresh" || typeof net.maxAgeMs !== "number" ||
        typeof net.observationAgeMs !== "number") return;
    const timer = window.setTimeout(() => setExpired(true),
      Math.max(0, net.maxAgeMs - net.observationAgeMs + 1));
    return () => window.clearTimeout(timer);
  }, [net]);
  if (!Object.keys(net).length) return <Typography.Text type="secondary">未上报网络快照</Typography.Text>;
  const historical = expired || net.freshness === "stale";
  const reason = net.reclaimed === true ? "网络快照已过留存期，等待新数据"
    : net.downsampled === true ? "仅保留历史网络统计，当前网络状态未知"
    : net.bootRelation === "different" ? "来自其他启动实例，仅供历史参考"
    : historical ? "网络快照已过期，仅供历史参考"
    : net.freshness === "clock_untrusted" ? "采集时钟异常，无法确定当前网络状态"
    : net.freshness !== "fresh" || net.bootRelation !== "same" ? "网络快照时效或启动实例未核实"
    : net.stale !== false ? "采集不完整，请核对各来源的最近成功时间" : "";
  const collection = net.collectionStatus === "current" ? "成功" :
    net.collectionStatus === "degraded" ? "读取失败或部分失败" : "未知";
  return (
    <Space direction="vertical" style={{ width: "100%" }}>
      {reason ? <Alert type="warning" showIcon message={reason} /> : <Tag color="green">当前网络快照</Tag>}
      <Typography.Text>
        采集结果 {collection} · 采集于 {timestamp(net.timestampMs ?? net.lastObservedMs)} · 采集年龄 {ageText(net.observationAgeMs)}
      </Typography.Text>
      <Typography.Text>
        接收于 {timestamp(net.receivedAtMs)} · 接收年龄 {ageText(net.receiveAgeMs)} ·
        {net.bootRelation === "same" ? " 同一启动实例" : net.bootRelation === "different" ? " 跨启动实例" : " 启动实例未知"}
      </Typography.Text>
      {net.reclaimed !== true && net.downsampled !== true && <>
        {net.interfacesValid === false && <Tag color="orange">
          {net.interfacesKnown === true ? "接口读取失败，显示上次结果" : "接口状态未知"}
        </Tag>}
        {net.routesValid === false && <Tag color="orange">
          {net.routesKnown === true ? "路由读取失败，显示上次结果" : "路由状态未知"}
        </Tag>}
        {(["interfaces", "routes"] as const).map((key) => (
          <Typography.Text key={key}>
            {key === "interfaces" ? "接口" : "路由"}最近成功 {timestamp(net[key + "ObservedAtMs"])} ·
            {ageText(net[key + "AgeMs"])}{net[key + "BootRelation"] === "different" && " · 跨启动实例"}
          </Typography.Text>
        ))}
      </>}
      <pre style={{ margin: 0, maxHeight: 200, overflow: "auto" }}>{JSON.stringify(net, null, 2)}</pre>
    </Space>
  );
}

function InventoryPanel({ inventory }: { inventory: InventoryDetail }) {
  const health = inventory.inventory_health;
  const diagnostics = health?.diagnostics;
  const code = diagnostics?.queryCode ?? health?.queryErrorCode;
  const stage = diagnostics?.stage ?? health?.collectorGap;
  const snap = inventory.software_inventory;
  const rawInstances = snap.bundleInstances;
  const legacyBundleMap = snap.bundles && typeof snap.bundles === "object" && !Array.isArray(snap.bundles)
    ? snap.bundles as Record<string, unknown> : {};
  const legacyRows = Object.keys(legacyBundleMap).length
    ? Object.entries(legacyBundleMap)
    : Object.entries(snap).filter(([name, value]) =>
      name.includes(".") && value && typeof value === "object" && !Array.isArray(value));
  const instances: Record<string, Record<string, unknown>> =
    rawInstances && typeof rawInstances === "object" && !Array.isArray(rawInstances)
      ? rawInstances as Record<string, Record<string, unknown>>
      : Object.fromEntries(legacyRows.map(([name, versionCode]) => [
        `unknown:${name}`, { instanceKey: `unknown:${name}`, name, versionCode, userId: "unknown" },
      ]));
  const inventoryRows = Object.entries(instances).map(([key, item]) => ({
    ...item, instanceKey: typeof item.instanceKey === "string" ? item.instanceKey : key,
  }));
  const inventoryColumns: ColumnsType<Record<string, unknown>> = [
    { title: "用户", dataIndex: "userId", key: "userId", render: (value) => String(value ?? "unknown") },
    { title: "应用", dataIndex: "name", key: "name", render: (value) => String(value ?? "unknown") },
    { title: "版本", dataIndex: "versionCode", key: "versionCode", render: (value) => String(value ?? "unknown") },
    { title: "安装来源", dataIndex: "installSource", key: "installSource", render: (value) => String(value ?? "unknown") },
    { title: "签名", dataIndex: "signatureState", key: "signatureState", render: (value) => String(value ?? "unknown") },
    { title: "禁用", dataIndex: "disabled", key: "disabled", render: (value) => String(value ?? "unknown") },
  ];
  return (
    <Space direction="vertical">
      {health && (
        <>
          <Tag>{INVENTORY_STATUS[health.status] ?? health.status}</Tag>
          {health.reason === "queued_on_device" && (
            <Alert type="info" message="设备清单已落盘，等待传输与完整组装" />
          )}
          {health.reason === "baseline_lost" && (
            <Alert type="warning" showIcon message="清单基线已失效，等待设备重新上报全量清单" />
          )}
          {inventory.asset_identity ? <Typography.Text type={inventory.asset_identity.unknown_count ? "warning" : "secondary"}>
            {{ device_aggregate: "设备聚合清单", mixed: "用户明细与聚合记录混合", device_user_install: "按已知用户展示安装实例" }[inventory.asset_identity.scope]}
            {" · "}用户未知 {inventory.asset_identity.missing_fields.user ?? 0}
            {" · "}签名状态未知 {inventory.asset_identity.missing_fields.signature ?? 0}
            {inventory.asset_identity.stale ? " · 来自上一份可用快照" : ""}
          </Typography.Text> : <Typography.Text>清单身份粒度未知</Typography.Text>}
          <Typography.Text type="secondary">聚合记录无法确认每个用户的安装或卸载，签名状态仅为来源自报。</Typography.Text>
          {health.baselineComplete && (
            <Typography.Text>
              {health.status === "current" ? "分片已收齐" : "保留上次完整基线"} · {String(snap.total)} {inventory.asset_identity && inventory.asset_identity.scope !== "device_aggregate" ? "条记录" : "个包"} ·
              最近扫描 {String(snap.pageCount)} 页 · {timestamp(snap.timestampMs)}
            </Typography.Text>
          )}
          {stage && <Alert type={health.collectorGap ? "warning" : "info"} showIcon
            message={inventoryStage[stage] ?? stage}
            description={[
              diagnostics?.ipcEnabled == null ? "IPC 构建状态未知" : diagnostics.ipcEnabled ? "IPC 已启用" : "IPC 未启用",
              code != null && `查询返回码 ${code}`,
              diagnostics?.returned != null && `返回 ${diagnostics.returned} 项`,
              diagnostics?.pagesQueued != null && `已入队 ${diagnostics.pagesQueued} 页`,
              `最近尝试 ${timestamp(diagnostics?.attemptedAtMs ?? health.lastAttemptMs)}`,
              health.lastSuccessMs && `上次成功 ${timestamp(health.lastSuccessMs)}`,
              health.collectorGap,
            ].filter(Boolean).join(" · ")} />}

          {health.pending.map((scan) => (
            <Typography.Text key={scan.scanId} type="secondary">
              {scan.missingPages.length > 0 ? `缺少第 ${scan.missingPages.join("、")} 页` :
                scan.lastPageKnown && "等待前序扫描"}
              {!scan.lastPageKnown && " 等待末页"}
            </Typography.Text>
          ))}
        </>
      )}
      {inventoryRows.length ? (
        <Table<Record<string, unknown>>
          size="small"
          rowKey="instanceKey"
          columns={inventoryColumns}
          dataSource={inventoryRows}
          scroll={{ x: "max-content" }}
          pagination={{ pageSize: 20, showSizeChanger: false }}
        />
      ) : <Typography.Text type="secondary">未上报完整清单</Typography.Text>}
    </Space>
  );
}

const selfReport = {
  none: "无命令记录", succeeded: "命令执行成功", failed: "命令未全部成功", unknown: "命令结果未知",
};

function commandTime(ms?: number | null) {
  return ms && Number.isFinite(new Date(ms).getTime()) ? new Date(ms).toLocaleString() : "时间未知";
}

function CommandHistoryPanel({ data }: { data: CommandHistory }) {
  const execution = { succeeded: "执行已核验成功", failed: "执行失败", partial: "部分成功", unknown: "结果待核" };
  const review = {
    effective: "复核时仍生效", stale: "读回已过期", superseded: "后续命令已替代",
    not_applicable: "不适用", unverified: "读回与预期不符", unknown: "无法确认",
  };
  return <Space direction="vertical" size={4}>
    <div>设备自报 · {selfReport[data.reported_status]} · {commandTime(data.reported_at_ms)}</div>
    <div>本库回执 · {data.archived == null ? "无法核对" : data.archived
      ? `已归档 · ${execution[data.execution_result]} · ${commandTime(data.executed_at_ms)}`
      : "未找到"}</div>
    {data.conflict && <Tag color="warning">执行记录冲突，需人工核对</Tag>}
    <div>最近同目标复核 · {review[data.review_status] ?? "无法确认"}
      {data.checked_at_ms != null && ` · ${commandTime(data.checked_at_ms)}`}</div>
  </Space>;
}

function DeviceDetails({ deviceId, revision, archived, command }: {
  deviceId: string; revision: number; archived?: boolean; command?: ConnectorItem["last_command_status"];
}) {
  return (
    <div style={{ width: "100%", maxWidth: "100%", overflowX: "auto", minWidth: 0 }}>
      <Space direction="vertical" style={{ width: "100%", minWidth: 0, display: "flex" }}>
        {!archived && command && command !== "none" && (
          <DevicePanel title="历史命令核对" deviceId={deviceId} revision={revision} hideOnError
            load={getCommandHistory} refreshMs={COVERAGE_REFRESH_MS}>
            {(data) => <CommandHistoryPanel data={data} />}
          </DevicePanel>
        )}
        {archived ? <Alert type="info" message="没有实时会话，下方仅显示留存的历史数据" /> : <DevicePanel title="采集覆盖" deviceId={deviceId} revision={revision} load={getCollectionCoverage} refreshMs={COVERAGE_REFRESH_MS}>
          {(coverage) => <CollectionCoveragePanel view={coverage} />}
        </DevicePanel>}
        <DevicePanel title="采集缺口明细" deviceId={deviceId} revision={revision} load={getCollectorGaps} refreshMs={COVERAGE_REFRESH_MS}>
          {(gaps) => <CollectorGapPanel view={gaps} />}
        </DevicePanel>
        <DevicePanel title="软件清单" deviceId={deviceId} revision={revision} load={getInventory} refreshMs={120_000}>
          {(inventory) => <InventoryPanel inventory={inventory} />}
        </DevicePanel>
        <DevicePanel title="网络环境" deviceId={deviceId} revision={revision} load={getNetSnapshot} refreshMs={60_000}>
          {(net) => <NetworkPanel net={net} />}
        </DevicePanel>
        <AuditSourcePanel deviceId={deviceId} />
        <BehaviorCoveragePanel key={revision} deviceId={deviceId} />
      </Space>
    </div>
  );
}

function laneName(lane: string) {
  switch (lane) {
    case "alert": return "告警";
    case "receipt": return "回执";
    case "gap": return "缺口";
    case "normal": return "普通";
    case "medium": return "中等";
    default: return lane;
  }
}

function healthReason(reason: string) {
  const [code, detail] = reason.split(":");
  switch (code) {
    case "historical_only": return "仅保留历史记录，时间为最近归档";
    case "no_contact_history": return "已注册，未找到接入记录";
    case "tcp_disconnected": return "TCP 连接已断开";
    case "collector_unavailable": return "网关已上报心跳，采集快照暂不可用";
    case "heartbeat_stale": return "心跳已过期";
    case "heartbeat_not_reported": return "心跳未上报或时间未知";
    case "clock_untrusted": return "设备时钟异常";
    case "source_stale": return detail ? `采集源数据已过期（${detail}）` : "采集源数据已过期";
    case "uplink_unavailable": return "磁盘队列水位不可用";
    case "uplink_backlog": return detail ? `上行${laneName(detail)}仍有积压` : "上行队列仍有积压";
    case "uplink_rejected": return detail ? `${laneName(detail)}通道拒绝新记录，尚未入队` : "受保护通道拒绝新记录";
    case "uplink_loss_unacked": return "上行损失报告已入队，尚未确认";
    case "uplink_gap_open": return "上行缺口仍在持续";
    case "uplink_gap": return "历史上行缺口，确认状态待核";
    default: return reason;
  }
}

function DeviceHealth({ device }: { device: ConnectorItem }) {
  const status = device.health ?? device.status;
  return (
    <Space direction="vertical" size={2}>
      {status === "online" ? <Tag color="green">在线</Tag>
        : status === "degraded" ? <Tag color="orange">降级</Tag>
        : status === "offline" ? <Tag color="red">离线</Tag>
        : status === "never_connected" ? <Tag>未接入</Tag>
        : <Tag>未知状态（{status}）</Tag>}
      {device.last_command_status && <Typography.Text type="secondary">
        设备自报 · {selfReport[device.last_command_status]}
        {device.last_command_status !== "none" && <div>执行时间 {commandTime(device.last_command_at_ms)} · 展开核对回执和效果</div>}
      </Typography.Text>}
      {device.uptime_sec != null && <Typography.Text type="secondary">
        上次心跳时探针已运行 {device.uptime_sec} 秒
      </Typography.Text>}
      {device.health_reasons?.map((reason) => (
        <Typography.Text key={reason} type="secondary">{healthReason(reason)}</Typography.Text>
      ))}
    </Space>
  );
}

function ListUpdatedAt({ updatedAt }: { updatedAt: number }) {
  const [stale, setStale] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setStale(true), LIST_STALE_MS);
    return () => window.clearTimeout(timer);
  }, []);
  return (
    <Typography.Text type={stale ? "warning" : "secondary"}>
      列表更新于 {new Date(updatedAt).toLocaleString()}{stale && "，状态可能已过期，请刷新"}
    </Typography.Text>
  );
}

const loadDevices = (signal: AbortSignal) => listConnectors(signal, { skipGlobalErrorToast: true });

export default function DeviceFleetPage() {
  const [revision, setRevision] = useState(0);
  const { snapshot, loading, error, retry } = useFleetSnapshot(loadDevices, revision);

  const columns: ColumnsType<ConnectorItem> = [
    {
      title: "设备 / 连接器", key: "id", width: "24%",
      render: (_, device) => (
        <Space direction="vertical" size={2}>
          <Typography.Text strong>{device.connector_id}</Typography.Text>
          <Typography.Text type="secondary">{device.source_product === "ohos_probe"
            ? `${device.health === "offline" ? "上次" : ""}系统版本 ${device.os_version || "未上报"} · 探针构建 ${device.probe_build_version || "未上报"}`
            : device.display_name}</Typography.Text>
        </Space>
      ),
    },
    { title: "状态与原因", key: "status", width: "28%", render: (_, device) => <DeviceHealth device={device} /> },
    {
      title: "最近通信", dataIndex: "last_sync_at", key: "lastSync", width: "15%",
      render: (value?: string | null) => value && Number.isFinite(Date.parse(value))
        ? new Date(value).toLocaleString() : "未上报",
    },
    { title: "来源", dataIndex: "source_product", key: "product", width: "11%" },
    {
      title: "能力",
      dataIndex: "capabilities",
      key: "caps",
      width: "22%",
      render: (caps: Record<string, string>) => (
        <Space size={[4, 4]} wrap>
          {Object.entries(caps ?? {}).map(([key, value]) => (
            <Tag key={key} color={CAPABILITY_COLOR[value] ?? "default"}>
              {key}:{value}
            </Tag>
          ))}
        </Space>
      ),
    },
  ];

  return (
    <Card
      title="设备 Fleet"
      extra={
        <Button icon={<ReloadOutlined />} onClick={() => setRevision((value) => value + 1)} loading={loading}>
          刷新
        </Button>
      }
    >
      <CorrelationHealth key={revision} />
      {error && <LoadFailure title="设备列表" error={error} updatedAt={snapshot?.updatedAt} loading={loading} retry={retry} />}
      {!snapshot && loading && <Spin aria-label="正在加载设备列表" />}
      {snapshot && !error && <ListUpdatedAt key={snapshot.updatedAt} updatedAt={snapshot.updatedAt} />}
      {snapshot && snapshot.data.length === 0 && !error && !loading && (
        <Alert type="info" showIcon message="当前没有可见设备或连接器" />
      )}
      {snapshot && snapshot.data.length > 0 && (
        <>
          <Typography.Paragraph type="secondary">
            异常设备 {snapshot.data.filter(item => item.health === "degraded" || item.health === "offline" || item.status === "offline").length} 台 ·
            在线 {snapshot.data.filter(item => (item.health ?? item.status) === "online").length} 台。
            先看状态与最近通信，再展开采集、资产、覆盖和处置。
          </Typography.Paragraph>
          <Table
            rowKey="connector_id"
            loading={loading}
            columns={columns}
            dataSource={snapshot.data}
            pagination={false}
            tableLayout="fixed"
            scroll={{ x: 960 }}
            expandable={{
              rowExpandable: (record) => record.source_product === "ohos_probe" && record.status !== "never_connected",
              expandedRowRender: (record, _index, _indent, expanded) => (
                expanded ? <DeviceDetails command={record.last_command_status} archived={record.health_reasons?.includes("historical_only")} key={`${record.connector_id}:${record.last_command_at_ms ?? ""}`} deviceId={record.connector_id} revision={revision} /> : null
              ),
            }}
          />
        </>
      )}
    </Card>
  );
}
