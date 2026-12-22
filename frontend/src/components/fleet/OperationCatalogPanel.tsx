import { useEffect, useState } from "react";
import { Alert, Card, Descriptions, Space, Table, Tag } from "antd";
import { getProbeOperations, type DeviceOperationCatalog } from "../../services/fleetApi";

const directories: Record<string, string> = {
  root: "响应根目录", inbox: "投递目录", quarantine: "隔离目录", evidence: "取证目录",
};
const checks: Record<string, string> = {
  open: "无法定位目录", stat: "无法读取属性", dac: "属主、属组或权限不符",
  label: "SELinux 标签校验失败", search: "缺少搜索权限", open_private: "无法打开私有目录",
  write: "缺少写权限", quota: "配额已满", enumerate: "无法枚举", filesystem: "文件系统检查失败",
};

const reasons: Record<string, string> = {
  probe_approval_required: "缺少该设备的处置审批权限",
  probe_capability_heartbeat_stale: "当前连接暂无新鲜心跳",
  probe_dual_stack_unavailable: "双栈规则未通过读取",
  probe_soc_tls_unverified: "SOC TLS 保留通道未确认",
  probe_isolation_readback_stale: "缺少近期网络复核",
  probe_already_released: "设备已解除隔离，无需再次解除",
  probe_isolation_state_unverified: "当前网络状态或恢复账本未确认",
  probe_endpoint_capability_stale: "端侧能力采样缺失或过期",
  probe_endpoint_recovery_pending: "端侧有待恢复事务",
  probe_capability_staging_proof_unavailable: "设备未报告投递凭条校验能力",
  probe_endpoint_unavailable: "端侧前置条件未满足",
  probe_process_observer_unreported: "未报告启动实例或进程观察代次",
  probe_application_generation_unavailable: "探针未报告应用令牌核对能力",
  probe_capability_app_control_unreported: "缺少用户级 App Control 回读",
  probe_capability_app_users_unknown: "活跃账号未知或读回已过期",
  probe_capability_install_target_unverified: "缺少安装控制目标证明",
  probe_capability_permission_unreported: "未报告权限撤销能力",
  probe_capability_unreported: "设备未报告所需能力",
  probe_capability_ioc_unreported: "设备未报告 IOC 版本",
  probe_capability_watch_unavailable: "文件监听不可用",
};

export default function OperationCatalogPanel({ deviceId, revision }: { deviceId: string; revision: number }) {
  const [catalog, setCatalog] = useState<DeviceOperationCatalog | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    setCatalog(null);
    setFailed(false);
    void getProbeOperations(deviceId, controller.signal).then((value) => {
      if (!controller.signal.aborted) setCatalog(value);
    }, () => {
      if (!controller.signal.aborted) setFailed(true);
    });
    return () => controller.abort();
  }, [deviceId, revision]);
  const network = catalog?.network;
  return (
    <Card size="small" title="设备处置目录" style={{ marginBottom: 12 }}>
      {failed ? <Alert type="error" message="处置目录暂不可用" /> : (
        <>
          {!!catalog?.endpoint_checks?.length && (
            <Alert
              type="warning"
              showIcon
              message="响应目录复核异常"
              description={catalog.endpoint_checks.map((item, index) => (
                <div key={index}>{directories[item.directory]} · {checks[item.stage]}（errno {item.errno}）</div>
              ))}
              style={{ marginBottom: 12 }}
            />
          )}
          {catalog?.display_hint === "device_prerequisites_met" && (
            <Alert
              type="info"
              showIcon
              message="设备前提满足"
              description="当前没有可发起的操作入口；能力与审批权限满足后才会开放发起按钮。"
              style={{ marginBottom: 12 }}
            />
          )}
          {network && (
            <Descriptions size="small" column={2}>
              <Descriptions.Item label="双栈回读">{network.dual_stack == null ? "未知" : network.dual_stack ? "可读取" : "未通过"}</Descriptions.Item>
              <Descriptions.Item label="SOC 保留通道">{network.soc_tls == null ? "未知" : network.soc_tls ? "TLS 已确认" : "未确认"}</Descriptions.Item>
              <Descriptions.Item label="最近网络复核">
                {network.state === "isolated" ? "已隔离" : network.state === "released" ? "已解除" : "未确认"}
                {network.checked_at_ms && ` · ${new Date(network.checked_at_ms).toLocaleString()}`}
                {network.fresh === false && " · 缺少近期读回"}
              </Descriptions.Item>
              <Descriptions.Item label="App Control 可读用户">
                {catalog?.app_users.join("、") || (catalog?.app_user_source === "unknown" ? "未知" : "未报告")}
              </Descriptions.Item>
              <Descriptions.Item label="隐私策略可读目标">
                {catalog?.privacy_targets?.map((target) => target === "CAMERA" ? "摄像头" : "麦克风").join("、") || "未报告"}
              </Descriptions.Item>
            </Descriptions>
          )}
          <Table
            rowKey="op"
            size="small"
            loading={!catalog}
            dataSource={catalog?.operations ?? []}
            pagination={{ pageSize: 8 }}
            columns={[
              { title: "操作", dataIndex: "op" },
              { title: "状态", render: (_, row) => row.available ? <Tag color="green">可申请</Tag> : <Tag>暂不可用</Tag> },
              { title: "约束", render: (_, row) => <Space size={[4, 0]} wrap>
                {row.reason && <span>{reasons[row.reason] ?? row.reason}</span>}
                {row.target_scope === "inbox_staged" && <Tag>仅 inbox 暂存对象</Tag>}
                {row.manual_approval && <Tag>人工审批</Tag>}
                {row.reversibility === "readonly" || row.op === "GET_HOST_ISOLATION" ? <Tag>只读</Tag>
                  : row.reversibility === "approval_required_restore" ? <Tag>需另行审批恢复</Tag>
                  : !row.rollback_supported && <Tag>不可回滚</Tag>}
              </Space> },
            ]}
          />
        </>
      )}
    </Card>
  );
}
