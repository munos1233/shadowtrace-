import { Typography } from "antd";
import type { ReceiptStep } from "../../services/fleetApi";

// 仅展示已经核验的受信副本。后续恢复仍须创建独立草案并审批。
export default function StagedDelivery({ step, verified }: { step: ReceiptStep; verified?: boolean }) {
  const proof = step.evidence;
  if (!verified || !step.success || !step.readback_verified || step.object_scope !== "inbox_staged"
    || !proof?.targetLeaf || !proof.sha256) return null;
  const path = "/data/service/el1/public/edr_probe_response/inbox/" + proof.targetLeaf;
  return (
    <details>
      <summary>核对副本与恢复凭据</summary>
      <div>投递路径 <Typography.Text copyable>{path}</Typography.Text></div>
      {proof.stagingId && <div>投递凭条 ID <Typography.Text copyable>{proof.stagingId}</Typography.Text></div>}
      <div>副本 SHA-256 <Typography.Text copyable>{proof.sha256}</Typography.Text></div>
      {proof.copyDev && proof.copyIno && <div>副本设备号 {proof.copyDev} · inode {proof.copyIno}</div>}
      {proof.quarantineId &&
        <div>隔离记录 ID <Typography.Text copyable>{proof.quarantineId}</Typography.Text></div>}
    </details>
  );
}
