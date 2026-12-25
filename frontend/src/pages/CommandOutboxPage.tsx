/** F2/F3: command outbox / receipt readback view. */

import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Button, Card, Input, Select, Space, Table, Tag, Typography, message } from "antd";
import { ReloadOutlined, SearchOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import OperationCatalogPanel from "../components/fleet/OperationCatalogPanel";
import StagedDelivery from "../components/event/StagedDelivery";
import { ReviewClock, receiptReason } from "../components/event/ReviewClock";
import WatchReadback from "../components/event/WatchReadback";
import ProbeEvidenceStatus from "../components/event/ProbeEvidenceStatus";
import {
  exportEvidenceManifest,
  getReceipts,
  getVerification,
  listConnectors,
  type ConnectorItem,
  type ReceiptItem,
  type VerificationResult,
} from "../services/fleetApi";

const readbackLabels: Record<string, string> = {
  effective: "复核仍生效",
  unverified: "复核未通过",
  superseded: "已有后续处置",
  stale: "复核已过期",
  unknown: "待复核",
  not_applicable: "不适用",
};

export default function CommandOutboxPage() {
  const [devices, setDevices] = useState<ConnectorItem[]>([]);
  const [deviceId, setDeviceId] = useState<string | undefined>(undefined);
  const [receipts, setReceipts] = useState<ReceiptItem[]>([]);
  const [pages, setPages] = useState<string[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [catalogRevision, setCatalogRevision] = useState(0);
  // P1-14：请求序号守卫——切设备后旧设备的慢响应不得覆盖当前设备视图。
  const loadSeq = useRef(0);
  const verifySeq = useRef(0);

  const currentDevice = useRef<string>();

  useEffect(() => {
    void (async () => {
      try {
        const items = await listConnectors();
        const probes = items.filter((i) => i.source_product === "ohos_probe");
        setDevices(probes);
        if (probes.length > 0) setDeviceId(probes[0].connector_id);
      } catch {
        setDevices([]);
      }
    })();
  }, []);

  const loadReceipts = useCallback(async (history: string[] = []) => {
    if (!deviceId || currentDevice.current !== deviceId) return;
    const seq = ++loadSeq.current;
    ++verifySeq.current;
    setLoading(true);
    setError(null);
    setReceipts([]);
    setNext(null);
    setTotal(0);
    setPages([]);
    setVerification(null);
    try {
      const items = await getReceipts(deviceId, history[history.length - 1]);
      if (seq !== loadSeq.current) return; // 已有更新的设备请求，丢弃慢响应
      setReceipts(items.receipts);
      setPages(history.length ? history : [items.first]);
      setNext(items.next);
      setTotal(items.total);
    } catch (err) {
      if (seq !== loadSeq.current) return;
      setError(history.length ? "归档已更新或不可用，请刷新并从第一页核对" :
        err instanceof Error ? err.message : "加载回执失败");
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, [deviceId]);

  useEffect(() => {
    currentDevice.current = deviceId;
    void loadReceipts();
    return () => {
      currentDevice.current = undefined;
      ++loadSeq.current;
      ++verifySeq.current;
    };
  }, [deviceId, loadReceipts]);

  const runVerification = useCallback(async () => {
    if (!deviceId || !query.trim()) return;
    const seq = ++verifySeq.current;
    setVerification(null);
    const trimmed = query.trim();
    const params = trimmed.startsWith("evt-") ? { event_id: trimmed } : { command_id: trimmed };
    try {
      const result = await getVerification(deviceId, params);
      if (seq !== verifySeq.current) return; // 切设备/新查询后丢弃慢响应
      setVerification(result);
    } catch (err) {
      if (seq !== verifySeq.current) return;
      setError(err instanceof Error ? err.message : "查询 readback 失败");
    }
  }, [deviceId, query]);

  const columns: ColumnsType<ReceiptItem> = [
    { title: "命令 ID", dataIndex: "command_id", key: "cmd", render: (id, r) => <div>
      {id}{r.archived_at && <div>归档 {new Date(r.archived_at).toLocaleString()} · {r.delivery_count} 次交付</div>}
    </div> },
    { title: "事件状态", dataIndex: "event_status", key: "case", render: (v?: string) => v ?? "未知" },
    { title: "事件 ID", dataIndex: "event_id", key: "evt", render: (v: string | null) => v ?? "-" },
    {
      title: "执行时结果",
      dataIndex: "all_succeeded",
      key: "ok",
      render: (v: boolean, receipt) => {
        const status = receipt.execution_status;
        if (status === "unknown") return <Tag color="orange">结果未知</Tag>;
        if (status === "partial") return <Tag color="gold">部分步骤成功</Tag>;
        if (status === "queued") return <Tag>等待设备连接</Tag>;
        if (status === "in_flight") return <Tag>等待设备回执</Tag>;
        if (v && !receipt.verified) return <Tag color="orange">结果待核实</Tag>;
        return <Tag color={v ? "green" : "red"}>{v ? "成功" : "失败"}</Tag>;
      },
    },
    {
      title: "执行时回读",
      dataIndex: "verified",
      key: "verified",
      render: (v: boolean) => <Tag color={v ? "green" : "orange"}>{v ? "已验证" : "未验证"}</Tag>,
    },
    {
      title: "处置对象与最近复核",
      key: "live",
      render: (_, receipt) => (
        <Space direction="vertical" size={4}>
          {receipt.results.map((step, index) => {
            const sample = step.latest_readback;
            const artifact = step.evidence;
            return (
              <div key={`${step.op}-${index}`}>
                <div>{step.op}</div>
                {step.object_scope === "inbox_staged" ? (
                  <div>Inbox 暂存对象{artifact?.targetLeaf ? ` · ${artifact.targetLeaf}` : ""}，原对象未验证</div>
                ) : step.object_scope === "host_network" ? <div>主机双栈网络</div> : null}
                <StagedDelivery step={step} verified={receipt.verified} />
                {sample ? (
                  <div>
                    <Tag color={sample.status === "effective" ? "green" : undefined}>
                      {readbackLabels[sample.status] ?? "待复核"}
                    </Tag>
                    <ReviewClock sample={sample} />
                    {sample.checked_at_ms ? new Date(sample.checked_at_ms).toLocaleString() : null}
                  </div>
                ) : null}
                <WatchReadback step={step} />
                {step.rollbackSupported === false ? <Tag>不可回滚</Tag> : null}
                {step.op === "COLLECT_EVIDENCE" && (
                  <ProbeEvidenceStatus key={artifact?.artifactId} deviceId={receipt.device_id} step={step}
                    onRefresh={() => loadReceipts(pages)} downloadCommand={receipt.verified ? receipt.command_id : undefined}
                    downloadLabel={`下载取证${artifact?.partial ? "（部分）" : ""}${artifact?.bytes !== undefined ? ` · ${artifact.bytes} B` : ""}`} />
                )}
              </div>
            );
          })}
        </Space>
      ),
    },
    { title: "原因", dataIndex: "verification_reason", key: "reason", render: (v: string) => receiptReason(v) || "-" },
  ];

  return (
    <Card
      title="命令 Outbox / 回执 readback"
      styles={{ header: { flexWrap: "wrap", gap: 8 } }}
      extra={
        <Space wrap>
          <Select
            style={{ width: "min(220px, 100%)", minWidth: 160 }}
            placeholder="选择探针设备"
            value={deviceId}
            onChange={(v) => setDeviceId(v)}
            options={devices.map((d) => ({ value: d.connector_id, label: d.display_name }))}
          />
          <Button icon={<ReloadOutlined />} onClick={() => {
            setCatalogRevision((value) => value + 1);
            void loadReceipts();
          }} loading={loading}>
            刷新
          </Button>
        </Space>
      }
    >
      {error ? <Alert type="error" message={error} style={{ marginBottom: 12 }} /> : null}
      {deviceId && <Typography.Paragraph type="secondary">当前设备 {deviceId} · 命令和回执保留设备与事件上下文</Typography.Paragraph>}
      {deviceId && !devices.some(d => d.connector_id === deviceId && ["offline", "never_connected"].includes(d.status)) &&
        <OperationCatalogPanel key={deviceId} deviceId={deviceId} revision={catalogRevision} />}
      <Space wrap style={{ marginBottom: 12, width: "100%" }}>
        <Input
          style={{ width: "min(280px, 100%)" }}
          placeholder="command_id 或 evt- 开头的事件 ID"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onPressEnter={() => void runVerification()}
        />
        <Button icon={<SearchOutlined />} onClick={() => void runVerification()}>
          查询 readback
        </Button>
        <Button onClick={() => void exportEvidenceManifest().then((warning) => {
          if (warning) message.warning("授权范围内证据目录占用已达到预警线");
        }).catch(() => message.error("无法获取授权范围内的签名清单"))}>导出授权范围签名清单</Button>
      </Space>
      {verification ? (
        <Alert
          style={{ marginBottom: 12 }}
          type={verification.verified ? "success" : "warning"}
          message={`执行时回读 ${verification.status} (${verification.reason})`}
        />
      ) : null}
      <Table
        rowKey="command_id"
        loading={loading}
        columns={columns}
        dataSource={receipts}
        pagination={false}
        scroll={{ x: 960 }}
      />
      <Space wrap style={{ marginTop: 12 }}>
        <Typography.Text style={{ whiteSpace: "nowrap" }}>
          共 {total} 个命令 · 第 {pages.length || 1} 页
        </Typography.Text>
        <Button disabled={loading || pages.length < 2} onClick={() => void loadReceipts(pages.slice(0, -1))}>上一页</Button>
        <Button disabled={loading || !next} onClick={() => next && void loadReceipts([...pages, next])}>下一页</Button>
      </Space>
    </Card>
  );
}
