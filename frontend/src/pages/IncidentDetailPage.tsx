import IncidentModelReviewPanel from "../components/IncidentModelReviewPanel";
import PrivilegeEvidence from "../components/PrivilegeEvidence";
import IncidentWorkPanel, { EventReferences } from "../components/IncidentWorkPanel";
import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { Alert, Button, Card, Tag, Typography } from "antd";
import { riskReasons, getCaseCoverage, getCrossDomainIncident, type AuditCoverage, type BusinessStep, type CrossDomainCase } from "../services/incidentApi";
import { IncidentHistory, IncidentTimeline } from "./IncidentListPage";

export default function IncidentDetailPage() {
  const { incidentId = "" } = useParams();
  return <IncidentTimeline incidentId={incidentId} />;
}

export function CrossDomainDetailPage() {
  const { incidentId = "" } = useParams();
  return <CrossDomainView key={incidentId} incidentId={incidentId} />;
}

const destinations: Record<string, string> = {
  new: "新目的地", trusted: "可信目的地", untrusted: "非信任目的地", unknown: "目的地信任未知",
};
const objects: Record<string, string> = {
  sensitive: "敏感对象", restricted: "受限对象", ordinary: "普通对象", unknown: "对象未分类",
};

const exceptions: Record<string, string> = {
  approved_task: "任务、目标与审批时段吻合", signed_record: "旧签发方限时兼容，仅豁免本条操作",
  legacy_expired: "旧签发方例外已过期",
  device_shared: "只解释共享设备", result_not_success: "操作未成功",
  login_location: "仅解释登录位置", revocation: "正常收权", action_mismatch: "动作不符",
  task_mismatch: "任务不符", target_mismatch: "目标不符", outside_window: "不在审批时段", scope_missing: "缺少审批范围",
};
const directions: Record<string, string> = { grant: "授予", elevate: "提升", reduce: "降低", revoke: "撤销" };
const levels: Record<string, string> = { read: "读取", write: "写入", admin: "管理" };

function AuditStep({ step, scored }: { step: BusinessStep; scored: boolean }) {
  const evidence = step.evidence ?? {};
  const details: string[] = [];
  if (evidence.audit_issuer) details.push(`签发方 ${evidence.audit_issuer}`);
  if (evidence.baseline_samples !== undefined) details.push(`基线 ${evidence.baseline_samples} 条`);
  if (evidence.binding_until) details.push(`绑定截至 ${new Date(evidence.binding_until).toLocaleString()}`);
  if (evidence.object_class) details.push(objects[evidence.object_class] ?? "对象未分类");
  if (["sensitive_access", "bulk_read"].includes(step.action ?? "") && evidence.quantity !== undefined) {
    details.push(`读取 ${evidence.quantity} 项`);
  }
  if (evidence.destination_trust) details.push(destinations[evidence.destination_trust] ?? "目的地信任未知");
  if (evidence.destination_new && evidence.destination_trust !== "new") details.push("首次观察到此目的地");
  if (evidence.destination_trust === "new" && evidence.destination_confidence === "unknown") details.push("信任待核");
  if (evidence.privilege_direction) details.push(
    `权限方向 ${directions[evidence.privilege_direction] ?? "未知"} · 级别 ${levels[evidence.privilege_level ?? ""] ?? "未知"}`);
  if (evidence.exception_declared) details.push(
    `${evidence.audit_exception || evidence.location_exception || evidence.device_exception ? "已应用" : "未应用"}例外 ${evidence.exception_declared} · ${exceptions[evidence.exception_reason ?? ""] ?? "范围待核"}`);
  if (evidence.privilege_valid_until) details.push(
    `授权时段 ${new Date(evidence.privilege_valid_from ?? step.observed_at ?? "").toLocaleString()} 至 ${new Date(evidence.privilege_valid_until).toLocaleString()}，截止时刻失效`);
  if (evidence.approval_valid_from && evidence.approval_valid_until) details.push(
    `审批时段 ${new Date(evidence.approval_valid_from).toLocaleString()} 至 ${new Date(evidence.approval_valid_until).toLocaleString()}`);
  if (evidence.legacy_exception_until) details.push(`兼容截止 ${new Date(evidence.legacy_exception_until).toLocaleString()}`);
  if (evidence.grant_alias) details.push(`授权 ${evidence.grant_alias}`);
  if (evidence.privilege_resource_alias) details.push(`授权资源 ${evidence.privilege_resource_alias}`);
  if (evidence.decision_alias) details.push(
    `鉴权决定 ${evidence.decision_alias} · 引用 ${evidence.used_grant_alias ?? "未知授权"} · ${evidence.used_privilege_alias ?? "未知权限"}` +
    (evidence.use_attested ? "" : " · 签发方无证明权"));
  if (evidence.excepted_action) details.push(`适用动作 ${evidence.excepted_action}`);
  for (const alias of [evidence.resource_alias, evidence.destination_alias, evidence.task_alias, evidence.approval_alias, evidence.privilege_alias,
    evidence.transfer_alias, evidence.part_alias]) {
    if (alias) details.push(alias);
  }
  const window = evidence.read_window;
  if (window?.session_only) details.push(
    `同会话 ${window.distinct_resources} 个资源，仅共现，单次最多 ${window.reported_quantity} 项`);
  else if (window) details.push(
    `上传前 ${window.seconds / 60} 分钟内${window.lower_bound ? "至少" : ""} ${window.read_count} 次读取，合计 ${window.reported_quantity} 项，` +
    `涉及 ${window.distinct_resources} 个资源别名，计数可能重复`);
  if (evidence.device_fingerprint) details.push(`设备指纹 ${evidence.device_fingerprint.slice(0, 12)}`);
  if (evidence.volume_kind) details.push({
    delta: "分片增量", snapshot: "累计快照，单独计量", retry: "重试，未增加计量",
  }[evidence.volume_kind]);
  const sent = evidence.upload_window;
  if (sent) details.push(
    `${sent.seconds / 60} 分钟内 ${sent.upload_count} 条上传记录，${sent.estimated ? "估算" : "分片去重合计"} ${sent.reported_bytes} 字节` +
    (sent.mode === "legacy" ? "，缺少分片标识，可能重复" : sent.estimated ? "，任务或会话实例待核" : ""));
  if (evidence.upload_bytes !== undefined) details.push(`记录量 ${evidence.upload_bytes} 字节`);
  if (evidence.object_count !== undefined) details.push(`对象 ${evidence.object_count} 个`);
  const color = step.action === "egress_review" ? "gold" : step.action === "egress_failed" ? "red" : "blue";
  return <div style={{ marginBlock: 16 }}>
    <Tag color={color}>{step.relation}</Tag>
    {scored && <Tag color="purple">本版评分依据</Tag>}
    <Typography.Text strong>{step.statement}</Typography.Text>
    {step.observed_at && <Typography.Text type="secondary"> · {new Date(step.observed_at).toLocaleString()}</Typography.Text>}
    {details.length > 0 && <div>{details.join(" · ")}</div>}
    {evidence.privilege_check && <PrivilegeEvidence check={evidence.privilege_check} />}
    {step.source_id && <Typography.Text copyable type="secondary">{step.source_id}</Typography.Text>}
  </div>;
}

const sourceLabels: Record<string, string> = {
  account_audit: "账号审计", business_audit: "业务读取", upload_audit: "上传审计",
};

function CaseCoverage({ id, version, devices, reload }: {
  id: string; version: number; devices: string[]; reload: () => void;
}) {
  const [result, setResult] = useState<{ device: string; data: AuditCoverage }>();
  const [loading, setLoading] = useState("");
  const load = async (device: string) => {
    setLoading(device);
    setResult(undefined);
    try {
      const response = await getCaseCoverage(id, version, device);
      setResult({ device, data: response.data });
    } catch {
      // 证据换版或撤权时，连同详情一起重新校验。
      reload();
    } finally {
      setLoading("");
    }
  };
  const time = (value?: string | null) => value ? new Date(value).toLocaleString() : "未见记录";
  return <Card size="small" title="审计源时效" style={{ marginBlock: 12 }}>
    {devices.map(device => <Button key={device} type="link" disabled={!!loading}
      loading={loading === device} onClick={() => void load(device)}>核对 {device}</Button>)}
    {result && <>
      <Typography.Paragraph type="secondary">
        {result.device} 当前覆盖。缺少上报周期时，无法仅凭静默判断是否漏采。
      </Typography.Paragraph>
      {!result.data.sources && <Alert type="warning" message={
        result.data.status === "unconfigured" ? "尚未接入签发审计" : "当前审计配置不可用"} />}
      {Object.entries(result.data.sources ?? {}).map(([kind, item]) =>
        <div key={kind} style={{ marginBottom: 10 }}>
          <strong>{sourceLabels[kind] ?? kind}</strong>
          {item.status === "unconfigured" ? " · 未接入" : <>
            <div>最近发生 {time(item.last_occurred_at)} · 最近入库 {time(item.last_ingested_at)}</div>
            {!!item.delayed_device_sources && <Tag color="orange">最近入库含迟到数据</Tag>}
            {Object.entries(item.coverage_by_issuer ?? {}).map(([issuer, count]) =>
              <div key={issuer}>{issuer} · 已观测 {count.observed}/{count.expected} ·
                {count.expected_interval_seconds ? ` 周期 ${count.expected_interval_seconds} 秒` : " 周期未知"}
                {count.stale > 0 && <Tag color="red">超过预期周期</Tag>}
              </div>)}
          </>}
        </div>)}
    </>}
  </Card>;
}

function CrossDomainView({ incidentId }: { incidentId: string }) {
  const [after, setAfter] = useState<string>();
  const [background, setBackground] = useState<{page: number; version: number}>();
  const [detail, setDetail] = useState<CrossDomainCase | null>(null);
  const [failed, setFailed] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setFailed("");
    setDetail(null);
    const request = getCrossDomainIncident(incidentId, after, background);
    request
      .then((response) => {
        if (!controller.signal.aborted) setDetail(response.data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed("跨域案件不可用。请重新核对案件版本和设备权限。");
      });
    return () => controller.abort();
  }, [incidentId, attempt, after, background]);
  const reviewUnavailable = useCallback(() => {
    setDetail(null);
    setFailed("当前案件或研判权限已变化，请重新核对。");
  }, []);
  const reload = () => {
    setAfter(undefined);
    setBackground(undefined);
    setAttempt((value) => value + 1);
  };
  if (failed) {
    return <>
      <Alert type="error" showIcon message={failed} action={<Button size="small" onClick={reload}>重试</Button>} />
      <IncidentHistory key={incidentId} incidentId={incidentId} />
    </>;
  }
  if (!detail || detail.incident_id !== incidentId) return <Alert type="info" message="正在读取跨域案件" />;
  const scope = detail.identity_scope ?? {};
  const bg = detail.background;
  return (
    <Card title={detail.title}>
      <Typography.Paragraph>{detail.publication_version ? `版本 ${detail.publication_version} · ` : ""}账号 {detail.account_id} · {(detail.sequence_ids ?? []).join("，") || "无序列"}</Typography.Paragraph>
      <Typography.Paragraph type="secondary">
        身份分区 {scope.authority ?? "旧版未标注签发域"} · 会话实例 {scope.session_instance ?? "未知"}
        {` · 设备指纹 ${scope.device_fingerprints?.length ?? 0} 个`}
        {scope.authorization_mode === "explicit_devices" ? " · 已按设备授权过滤" : " · 已按组织授权过滤"}
      </Typography.Paragraph>
      <Typography.Paragraph type="secondary">
        风险 {detail.risk_score == null ? "未评估" : `${detail.risk_level ?? ""} ${detail.risk_score} 分`}
        {` · 基线 ${detail.baseline_state?.status === "established" ? "已建立" : "冷启动"}`}
        {` · 签发方登录样本 ${detail.baseline_state?.sample_count ?? 0} · 历史读取样本 ${detail.baseline_state?.read_samples ?? 0}`}
        {detail.baseline_state?.median_read_quantity != null && ` · 读取中位数 ${detail.baseline_state.median_read_quantity}`}
        {detail.risk_reasons?.length ? ` · ${detail.risk_reasons.map(key => riskReasons[key] ?? key).join("、")}` : ""}
      </Typography.Paragraph>
      {detail.publication_version && !!scope.device_ids?.length &&
        <CaseCoverage id={incidentId} version={detail.publication_version} devices={scope.device_ids} reload={reload} />}
      <EventReferences ids={detail.security_event_ids} />
      <IncidentWorkPanel id={incidentId} version={detail.publication_version} task={detail.work} reload={reload} />
      <Typography.Paragraph>
        授权设备 {scope.device_ids?.join("、") || scope.device_fingerprints?.map(key => key.slice(0, 12)).join("、") || "未标注"}
        {detail.baseline_state?.unique_facts && ` · 评分证据 ${detail.baseline_state.unique_facts} 条`}
        {detail.baseline_state?.review_only && " · 传输组合待人工核实，尚未确认上传内容与读取对象一致"}
      </Typography.Paragraph>
      <Alert type="info" showIcon
        message={detail.timeline?.some(step => step.relation === "端侧同会话")
          ? "已关联端侧会话证据"
          : "缺少可核验的端侧会话绑定或匹配记录，无法确认本地行为人"}
        description={detail.sequence_ids?.includes("sensitive-new-upload-v1")
          ? "审计记录显示异常登录后访问敏感对象，随后向新目的地上传成功。上传内容与读取对象是否一致仍需核实。"
          : "按步骤核实上传结果。连接和会话建立记录不能证明上传完成。"} />
      <Typography.Paragraph style={{ marginTop: 12 }}>
        跨域线索供人工研判。此规则不下发处置，不自动关单。
      </Typography.Paragraph>
      {(detail.timeline ?? []).map((step, index) => (
        <AuditStep key={step.source_id ?? `${step.relation}-${index}`} step={step}
          scored={!!step.source_id && !!detail.baseline_state?.scored_observation_ids?.includes(step.source_id)} />
      ))}
      {detail.publication_version && (
        <IncidentModelReviewPanel key={`${incidentId}-${detail.publication_version}`} lazy
          incidentId={incidentId} version={String(detail.publication_version)}
          publication={detail.publication_version} refresh={reload}
          unavailable={reviewUnavailable} />
      )}
      {bg && bg.total > 0 && <Card size="small" style={{ marginTop: 16 }}
        title={`同会话背景 · ${bg.total} 条 · 背景版本 ${bg.version}`}>
        <Typography.Paragraph type="secondary">仅供调查参考，未计入命中或风险评分。</Typography.Paragraph>
        {bg.summary.map(item => <div key={item.action}>
          {item.action === "login" ? "普通登录" : item.action === "audit_exception" ? "已应用例外" : "上传失败或被拒绝"} {item.count} 条 ·
          {new Date(item.first_seen).toLocaleString()} 至 {new Date(item.last_seen).toLocaleString()}
        </div>)}
        {bg.items.map(step => <AuditStep key={step.source_id} step={step} scored={false} />)}
        <Button size="small" disabled={bg.page === 1}
          onClick={() => setBackground({ page: bg.page-1, version: bg.version })}>上一页背景</Button>
        <Button size="small" disabled={bg.page * 10 >= bg.total}
          onClick={() => setBackground({ page: bg.page+1, version: bg.version })}>下一页背景</Button>
      </Card>}
      {((detail.weak_context ?? []).length > 0 || after) && (
        <Alert style={{ marginTop: 12 }} type="warning" showIcon message="弱上下文不是案件步骤"
          description={<>
            <Typography.Paragraph>
              本页 {detail.weak_context?.length ?? 0} 条，按发生时间排列。补传和更正后可从首页重新查看。
            </Typography.Paragraph>
            {(detail.weak_context ?? []).map((step, index) => (
              <div key={step.source_id ?? index}>
                {step.observed_at && `${new Date(step.observed_at).toLocaleString()} · `}
                {step.statement} · {step.action ?? "—"}
              </div>
            ))}
            {after && <Button size="small" onClick={reload}>回到首批线索</Button>}
            {detail.weak_context_next && (
              <Button size="small" onClick={() => setAfter(detail.weak_context_next ?? undefined)}>
                下一批线索
              </Button>
            )}
          </>} />
      )}
      <IncidentHistory key={incidentId} incidentId={incidentId} />
    </Card>
  );
}
