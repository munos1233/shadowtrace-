import type { InvestigationCapability } from "../services/eventApi";

export type Channel = Pick<InvestigationCapability, "configured" | "online" | "simulated">;

// 仅判断通道可用性。每个动作还必须由后端按当前事件、身份和目标授权。
export function usableChannel(channel: Channel): boolean {
  return channel.configured === true &&
    (channel.simulated === true || (channel.simulated === false && channel.online === true));
}
