import { Space, Tag } from "antd";
import { usableChannel, type Channel } from "../../utils/adapterChannel";

export default function AdapterStatus({ channel }: { channel: Channel }) {
  const { configured, online, simulated } = channel;
  return (
    <Space wrap size={4}>
      <Tag>{configured === true ? "已配置" : configured === false ? "未配置" : "配置未知"}</Tag>
      {simulated === true ? (
        <Tag color="orange">模拟通道 · 不执行真实操作</Tag>
      ) : (
        <Tag color={usableChannel(channel) ? "green" : "default"}>
          {simulated !== false || configured !== true || typeof online !== "boolean"
            ? "在线状态未知" : online ? "已在线" : "未在线"}
        </Tag>
      )}
    </Space>
  );
}
