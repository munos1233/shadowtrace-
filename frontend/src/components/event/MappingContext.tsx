import { Alert, Space } from "antd";

interface ContextLink {
  event_id?: string;
  incident_id?: string;
  relation: string;
}

export default function MappingContext({ items, limited }: { items?: ContextLink[]; limited?: boolean }) {
  const rows = items?.filter((row) => row.relation === "same_execution" && (row.event_id || row.incident_id)) ?? [];
  if (!rows.length && !limited) return null;
  return <Alert type="info" message="同一执行代次的可执行映射" description={
    <Space direction="vertical">
      <span>仅作调查上下文。映射与执行路径一致，未证实注入，不增加处置权限。</span>
      {rows.map(({ event_id, incident_id }) => event_id
        ? <a key={event_id} href={`/events/${encodeURIComponent(event_id)}`}>查看映射告警 {event_id}</a>
        : <a key={incident_id} href={`/incidents/${encodeURIComponent(incident_id!)}`}>查看关联案件 {incident_id}</a>)}
      {limited && <span>候选较多，仅核对最近 32 条。</span>}
    </Space>
  } />;
}
