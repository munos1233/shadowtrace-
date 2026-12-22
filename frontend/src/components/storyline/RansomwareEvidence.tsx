import { Alert, Tag, Typography } from "antd";

export interface ActivityEvidence {
  directory: string | null;
  gaps: string[];
  windows: {
    event_id: string;
    reason: "bulk_rename" | "high_entropy_writes" | "combined";
    first_ms: number;
    last_ms: number;
    counts: Record<string, number>;
    evidence_truncated: boolean;
    claimed: number;
    matched_objects: number;
    references: {
      event_id: string; source_record_id: string; timestamp_ms: number;
      file_path: string; from_path: string | null; high_entropy: boolean;
      paired: boolean; object_id: string | null;
    }[];
  }[];
}

const gaps: Record<string, string> = {
  boot: "启动标识无效", window_limit: "重叠窗口候选过多",
  legacy_or_invalid: "旧格式、来源已修订或统计不一致，不能复原窗口",
  references: "代表来源尚未收到、已修订或不符", combination: "组合依据尚未核齐",
  pair: "部分改名配对未核实", identity: "部分文件身份缺失",
  truncated: "对象数仅为保留样本的下限", sampling: "部分写入未能采样",
};
const reason = { bulk_rename: "批量改名", high_entropy_writes: "高熵写入", combined: "改名与高熵写入组合" };

function clock(ms: number) {
  return new Date(ms).toLocaleString("zh-CN", { hour12: false }) + "." + String(ms % 1000).padStart(3, "0");
}

export default function RansomwareEvidence({ evidence }: { evidence: ActivityEvidence }) {
  return <section aria-label="文件活动证据" style={{ overflowWrap: "anywhere" }}>
    <Typography.Title level={5}>文件活动证据</Typography.Title>
    <Typography.Paragraph>
      {evidence.directory} · 同一启动实例内与本次命中重叠的窗口。各窗口计数可能重复，不能据此推算受损数或认定写者。
    </Typography.Paragraph>
    {!!evidence.gaps.length && <Alert type="warning" showIcon
      message={evidence.gaps.map(key => gaps[key] ?? "证据不完整").join("，")} />}
    {evidence.windows.map((w, i) => {
      const c = w.counts;
      const verified = w.reason === "combined" && w.matched_objects >= 3;
      return <article key={w.event_id} style={{ marginBlock: 12 }}>
        <Tag color={verified ? "red" : "gold"}>{verified ? "组合依据已核对" : "待复核"}</Tag>
        <strong>{i ? "重叠窗口" : "当前窗口"} · {reason[w.reason]}</strong> · {w.event_id}
        <div>{clock(w.first_ms)} 至 {clock(w.last_ms)}</div>
        <div>去重改名 {c.renameCount} / 24，关闭写 {c.writeCount} / 8，高熵样本 {c.highEntropySamples} / 3。
          实测 {c.sampleCount}，待采样 {c.samplePending}，采样缺口 {c.sampleMissed}，识别对象 {w.evidence_truncated ? "至少 " : ""}{c.distinctObjects}，
          缺身份 {c.missingIdentity}。同版本对象交集 {c.overlapObjects}，探针支持组合 {c.supportedObjects}，
          来源核对 {w.matched_objects}。</div>
        <div>扩展名保持 {c.extensionUnchanged}，替换 {c.extensionChanged}，新增 {c.extensionAdded}，移除 {c.extensionRemoved}。</div>
        <div>反证线索 · 暂存改名 {c.temporaryRenames}，常见高熵格式 {c.expectedFormats}，归档文件头 {c.archiveHeaders}。
          请核对备份轮换、升级任务及数据导出记录。</div>
        <details>
          <summary style={{ cursor: "pointer" }}>代表来源 {w.references.length} / {w.claimed}</summary>
          <ol>{w.references.map(item => <li key={item.event_id}>
            {clock(item.timestamp_ms)} · {item.event_id} · {item.object_id ?? "对象未知"} ·{" "}
            {item.from_path ? (item.paired ? "已配对改名" : "待核改名") : item.high_entropy ? "高熵样本" : "关闭写"}
            <div>{item.from_path && <>{item.from_path} → </>}{item.file_path}</div>
          </li>)}</ol>
        </details>
      </article>;
    })}
  </section>;
}
