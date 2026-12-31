import { Tag, Tooltip } from "antd";
import type { InvestigationTrack } from "../../types/event";
import { labelTaskState } from "../../utils/investigationTaskTracking";

export default function InvestigationTaskBadge({ track }: { track?: InvestigationTrack }) {
  if (!track) return null;
  const celery = track.task_mode === "celery";
  const failed = track.state === "FAILURE" || track.event_status === "failed";
  const warning = track.poll_interrupted || track.state === "SKIPPED" || track.state === "UNKNOWN";
  const color = warning ? "warning" : failed ? "error" : track.state === "SUCCESS" ? "success" : "processing";
  return (
    <Tooltip title={`task_id: ${track.task_id}${track.intent_id ? ` · intent_id: ${track.intent_id}` : ""}`}>
      <Tag color={color} style={{ marginInlineEnd: 0 }}
        data-testid={`${track.task_mode}-task-${track.event_id}`}>
        {celery ? "Celery" : "后台任务"} {labelTaskState(track.state)}
        {track.revision > 1 && ` · 第 ${track.revision} 轮`}
        {track.event_status === "failed" && " · 事件调查失败"}
        {track.poll_interrupted && "（状态待核对，轮询重试中）"}
      </Tag>
    </Tooltip>
  );
}
