import { useEffect, useState } from "react";
import { Alert, Card, Space, Typography } from "antd";
import apiClient from "../../services/apiClient";
import { formatWhen } from "../../utils/formatWhen";

const titles: Record<string, string> = {
  account_audit: "账号审计",
  business_audit: "敏感业务操作",
  upload_audit: "上传",
  model: "模型",
  shadow_rules: "影子规则",
};

interface CoverageItem {
  status: string;
  label: string;
  detail?: string;
  last_occurred_at?: string | null;
  last_ingested_at?: string | null;
}

interface CoverageView {
  transfer_judgment: string;
  sampled_at: string;
  items: Record<string, CoverageItem>;
}

export default function BehaviorCoveragePanel({ deviceId, scope, onScopeChange }: {
  deviceId?: string;
  scope?: string;
  onScopeChange?: () => void;
}) {
  const [data, setData] = useState<CoverageView>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    apiClient.get<CoverageView>("/incidents/behavior-coverage", {
      params: deviceId ? { device: deviceId } : undefined,
      signal: controller.signal,
      skipGlobalErrorToast: true,
    }).then(({ data: next, headers }) => {
      if (controller.signal.aborted) return;
      if (scope && scope !== headers?.["x-soc-scope"]) return onScopeChange?.();
      setData(next);
    }).catch((error) => {
      if (controller.signal.aborted) return;
      if (scope && error?.status === 401) return onScopeChange?.();
      setFailed(true);
    });
    return () => controller.abort();
  }, [deviceId, scope, onScopeChange]);
  return (
    <Card size="small" title="今日可见行为">
      {failed && <Alert type="warning" message="覆盖状态暂时不可用，不能据此判断零风险" />}
      {data?.items && (
        <Space direction="vertical" style={{ width: "100%" }}>
          {Object.entries(titles).map(([key, title]) => {
            const item = data.items[key];
            return (
              <Typography.Text key={key}>
                {title} · {item?.label ?? "部分覆盖"}
                {item?.detail ? ` · ${item.detail}` : ""}
                {item?.last_occurred_at ? ` · 最近发生 ${formatWhen(item.last_occurred_at)}` : ""}
                {item?.last_ingested_at ? ` · 最近入库 ${formatWhen(item.last_ingested_at)}` : ""}
              </Typography.Text>
            );
          })}
          <Typography.Text type="secondary">
            {data.transfer_judgment} · 采样 {formatWhen(data.sampled_at)}
          </Typography.Text>
        </Space>
      )}
    </Card>
  );
}
