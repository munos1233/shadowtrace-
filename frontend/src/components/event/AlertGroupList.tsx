import { useLayoutEffect, useRef, useState } from "react";
import { Alert, Button, Card, Col, Empty, List, Pagination, Row, Space, Tag, Typography } from "antd";
import { DownOutlined, UpOutlined } from "@ant-design/icons";
import {
  listGroupMembers,
  type AlertGroupPage,
  type BoardParams,
  type GroupCategory,
  type GroupMember,
} from "../../services/alertGroupApi";
import type { InvestigationTrack } from "../../types/event";
import { isTerminalTaskState } from "../../utils/investigationTaskTracking";
import InvestigationTaskBadge from "./InvestigationTaskBadge";
import { NON_TRIGGERABLE_STATUSES } from "./constants";
import SeverityTag from "./SeverityTag";
import StatusBadge from "./StatusBadge";

interface MemberProps {
  onScopeChange: () => void;
  onDetail: (id: string) => void;
  onInvestigate: (id: string) => void;
  triggeringIds: Set<string>;
  tracksByEventId?: ReadonlyMap<string, InvestigationTrack>;
}

interface GroupListProps extends MemberProps {
  category: GroupCategory;
  result?: { data: AlertGroupPage; query: BoardParams; scope: string };
  loading: boolean;
  onPageChange: (page: number, size: number) => void;
}

const stamp = (iso: string) => new Date(iso).toLocaleString("zh-CN", { hour12: false });

const transitions: Record<string, string> = {
  first_seen: "首次观察", changed: "设置变化", risk_enabled: "风险开启", risk_disabled: "风险关闭",
};

function SignalContext({ event }: { event: GroupMember }) {
  if (event.parameter_key) {
    const state = event.parameter_risk === "on" ? "开启" : event.parameter_risk === "off" ? "关闭" : "状态未知";
    return <div style={{ overflowWrap: "anywhere" }}>
      {event.parameter_batch != null && <Tag>通知批次 {event.parameter_batch}</Tag>}
      {event.parameter_sequence != null && <Tag>顺序 {event.parameter_sequence}</Tag>}
      <Typography.Text code>{event.parameter_key}</Typography.Text>
      <span>{transitions[event.parameter_transition ?? ""] ?? "变化未知"} · {state} · 操作者未确认</span>
    </div>;
  }
  if (!event.command_role) return null;
  const role = { parent: "父进程", child: "子进程", single: "独立记录" }[event.command_role];
  const basis = event.explicit_option == null ? "选项未知" : event.explicit_option ? "显式编码选项" : "编码或高熵参数";
  const identity = event.command_generation?.split("/");
  return <div>
    <Tag>{role}</Tag>{basis} · 未确认载荷执行
    {identity?.length === 3 && <div>PID {identity[0]} · 出生刻度 {identity[1]} · 执行代次 {identity[2]}</div>}
  </div>;
}

function Members({
  groupId, params, scope, onScopeChange, onDetail, onInvestigate, triggeringIds, tracksByEventId, telemetry,
}: MemberProps & { groupId: string; telemetry: boolean; params: BoardParams; scope: string }) {
  const [page, setPage] = useState(1);
  const [data, setData] = useState<{ items: GroupMember[]; total: number }>();
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const size = 5;
  const request = useRef<(params: BoardParams) => void>();

  // 父页每次刷新都会推进时间窗口。保留最新一次追赶，避免组员慢查询被连续取消。
  useLayoutEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let pending: BoardParams | undefined;
    let running = false;
    setLoading(true);
    setFailed(false);
    request.current = async (next) => {
      pending = next;
      if (running) return;
      running = true;
      while (pending && !signal.aborted) {
        const query: BoardParams = { ...pending, page, page_size: size };
        pending = undefined;
        try {
          const { data: result, headers } = await listGroupMembers(groupId, query, signal);
          if (signal.aborted) return;
          if (headers?.["x-soc-scope"] !== scope) return onScopeChange();
          if (result.page !== page || result.page_size !== size ||
              !Number.isSafeInteger(result.total) || result.total < 0 || result.items.length > size) {
            throw new Error("组员页与请求不一致");
          }
          const last = Math.max(1, Math.ceil(result.total / size));
          if (page > last) {
            setData(undefined);
            setPage(last);
            return;
          }
          setData(result);
          setFailed(false);
        } catch (error) {
          if (signal.aborted) return;
          const status = (error as { status?: number })?.status;
          if (status === 401 || status === 403) return onScopeChange();
          setData(undefined);
          setFailed(true);
        }
        setLoading(false);
      }
      running = false;
    };
    return () => {
      controller.abort();
      request.current = undefined;
    };
  }, [groupId, page, scope, onScopeChange]);

  useLayoutEffect(() => {
    request.current?.(params);
  }, [groupId, params, page, scope, onScopeChange]);

  if (failed) return <Alert type="error" message="无法加载组内事件，请刷新重试" />;
  return (
    <Card size="small" style={{ marginTop: 12 }} title="组内原始事件">
      <List
        size="small"
        rowKey="event_id"
        dataSource={data?.items}
        loading={loading}
        locale={{ emptyText: "暂无可见事件" }}
        renderItem={(event) => (
          <List.Item style={{ flexWrap: "wrap", gap: 8 }}>
            <div style={{ flex: "1 1 280px", minWidth: 0 }}>
              {telemetry || !event.status ? (
                <Typography.Text>{event.title}</Typography.Text>
              ) : (
                <Typography.Link onClick={() => onDetail(event.event_id)}>
                  {event.title}
                </Typography.Link>
              )}
              <SignalContext event={event} />
              <Typography.Text type="secondary" style={{ display: "block" }}>
                {event.event_id} · {stamp(event.seen_at)} · {event.occurrence_count} 次
              </Typography.Text>
            </div>
            <Space wrap>
              <SeverityTag severity={event.severity} />
              {event.status ? <StatusBadge status={event.status} /> : <Typography.Text type="secondary">无案件状态</Typography.Text>}
              {!telemetry && event.status && <>
                <InvestigationTaskBadge track={tracksByEventId?.get(event.event_id)} />
                <Button size="small" onClick={() => onDetail(event.event_id)}>详情</Button>
                <Button
                  size="small"
                  type="primary"
                  ghost
                  aria-label={`触发研判 ${event.event_id}`}
                  disabled={NON_TRIGGERABLE_STATUSES.includes(event.status) || (tracksByEventId?.has(event.event_id)
                    && !isTerminalTaskState(tracksByEventId.get(event.event_id)!.state))}
                  loading={triggeringIds.has(event.event_id)}
                  onClick={() => onInvestigate(event.event_id)}
                >
                  触发研判
                </Button>
              </>}
            </Space>
          </List.Item>
        )}
      />
      <Pagination
        size="small"
        current={page}
        pageSize={size}
        total={data?.total ?? 0}
        showSizeChanger={false}
        hideOnSinglePage
        responsive
        onChange={(next) => { setData(undefined); setPage(next); }}
      />
    </Card>
  );
}

export default function AlertGroupList({
  category, result, loading, onPageChange, ...actions
}: GroupListProps) {
  const [expanded, setExpanded] = useState<string>();
  const data = result?.data;
  const label = category === "alerts" ? "安全告警" : "普通遥测";
  return (
    <Card size="small" style={{ overflowWrap: "anywhere" }}>
      <Space wrap>
        <Typography.Text strong>{label}{data && ` · ${data.total} 组`}</Typography.Text>
        <Typography.Text type="secondary">
          按设备、事件、规则和主体每 {(data?.bucket_seconds ?? 600) / 60} 分钟聚合，显示组内最高严重度。
          次数包含来源已合并的重复上报。
        </Typography.Text>
      </Space>
      <List
        rowKey="group_id"
        loading={loading}
        dataSource={data?.items}
        locale={{ emptyText: <Empty description={`当前筛选范围内暂无${label}`} /> }}
        renderItem={(group) => {
          const open = expanded === group.group_id;
          return (
            <List.Item style={{ display: "block" }}>
              <Row align="middle" gutter={[12, 10]}>
                <Col xs={24} lg={10}>
                  <Space wrap size={4}>
                    <SeverityTag severity={group.severity} />
                    <Typography.Text strong>{group.device_id}</Typography.Text>
                    <Typography.Text strong>{group.event_name}</Typography.Text>
                    {group.rule_id && <Tag color="geekblue" style={{ whiteSpace: "normal" }}>{group.rule_id}</Tag>}
                  </Space>
                  <div>{group.event_type} · {group.subject || "主体未知"} · 设备 {group.device_id}</div>
                  <Typography.Text type="secondary">
                    来源：{group.source_product || "未知"} · {group.tenant_id} / {group.device_id}
                    {group.representative_event_id ? ` · 事件 ${group.representative_event_id}` : ""}
                  </Typography.Text>
                </Col>
                <Col xs={24} sm={13} lg={8}>
                  {category === "alerts" && group.open_count != null && <div>
                    未关闭 {group.open_count} · 已识别启动 {group.boot_count ?? 0} 次 · 进程代次 {group.process_instance_count ?? 0}
                    {group.representative_event_id && <Button type="link" size="small"
                      onClick={() => actions.onDetail(group.representative_event_id!)}>最高风险事件</Button>}
                  </div>}
                  <div>首次：{stamp(group.first_seen)}</div>
                  <div>最近：{stamp(group.last_seen)}</div>
                </Col>
                <Col xs={24} sm={11} lg={6}>
                  <Space wrap>
                    <Typography.Text strong>{group.occurrence_count} 次</Typography.Text>
                    <Button
                      size="small"
                      aria-expanded={open}
                      icon={open ? <UpOutlined /> : <DownOutlined />}
                      onClick={() => setExpanded(open ? undefined : group.group_id)}
                    >
                      {open ? "收起" : "原始事件"}（{group.event_count}）
                    </Button>
                  </Space>
                </Col>
              </Row>
              {open && result && (
                <Members {...actions} telemetry={category === "telemetry"} groupId={group.group_id} params={result.query} scope={result.scope} />
              )}
            </List.Item>
          );
        }}
      />
      {data && data.total > 0 && (
        <Pagination
          responsive
          style={{ marginTop: 12 }}
          current={data.page}
          pageSize={data.page_size}
          total={data.total}
          pageSizeOptions={[10, 20, 50, 100]}
          showSizeChanger
          onChange={onPageChange}
        />
      )}
    </Card>
  );
}
