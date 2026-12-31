import { test, expect, type Page } from "@playwright/test";
import { createApprovalPlan, createManualL4, readSeedState } from "../fixtures/seed";

const BACKEND_BASE_URL =
  process.env.E2E_BACKEND_URL ?? "http://127.0.0.1:8000/api/v1";
const AUTH_TOKEN = process.env.E2E_AUTH_TOKEN ?? "e2e-token";

async function waitEventLeftWaitingApproval(eventId: string): Promise<string> {
  const deadline = Date.now() + 60_000;
  let lastStatus = "";
  while (Date.now() < deadline) {
    const res = await fetch(`${BACKEND_BASE_URL}/events/${eventId}`, {
      headers: {
        Authorization: `Bearer ${AUTH_TOKEN}`,
        Accept: "application/json",
      },
    });
    if (res.ok) {
      const body = (await res.json()) as { event?: { status?: string } };
      lastStatus = String(body.event?.status ?? "");
      if (lastStatus && lastStatus !== "waiting_approval") {
        return lastStatus;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
  throw new Error(
    `event ${eventId} still waiting_approval (last=${lastStatus || "unknown"})`,
  );
}

async function approve(page: Page, actionId: string) {
  const card = page.getByTestId(`approval-card-${actionId}`);
  await expect(card).toBeVisible({ timeout: 60_000 });
  await card.getByTestId(`approval-card-approve-${actionId}`).click();
  const dialog = page.getByRole("dialog", { name: "批准动作" });
  await expect(dialog).toBeVisible();
  const pending = page.waitForResponse(response =>
    new URL(response.url()).pathname === `/api/v1/actions/${actionId}/approve` &&
    response.request().method() === "POST"
  );
  await dialog.getByRole("button", { name: /批\s*准/ }).click();
  const response = await pending;
  const request = response.request().postDataJSON() as Record<string, string>;
  expect(response.status()).toBe(200);
  expect(request.approval_id).toBeTruthy();
  expect(request.decision_id).toBeTruthy();
  const result = await response.json();
  expect(result).toMatchObject({
    action_id: actionId, status: "approved", decision_id: request.decision_id,
  });
  expect(result.resume_status).not.toBe("failed");
  await expect(dialog).toHaveCount(0);
  return result;
}

test.describe("path 5 · approval and recovery", () => {
  test("approves the independent L4 manual draft with a matching receipt", async ({ page }) => {
    const { manualEventId, manualActionId } = await createManualL4();
    await page.goto(`/approvals?event_id=${manualEventId}`);
    const response = await approve(page, manualActionId);
    expect(response.resume_status).toBeNull();
    const actions = await page.request.get(`${BACKEND_BASE_URL}/events/${manualEventId}/actions`);
    expect(actions.status()).toBe(200);
    // 审批回执已经确认 approved。执行另查持久化的作业与动作关联，不能把审批当执行成功。
    const rows = (await actions.json()).items as Array<Record<string, string>>;
    const row = rows.find(item => item.action_id === manualActionId);
    expect(row).toMatchObject({
      action_id: manualActionId, tool_name: "revoke_token", action_level: "l4",
      execution_job_id: expect.stringMatching(/^job-/),
    });
    expect(["executing", "success"]).toContain(row?.status);
    const job = await page.request.get(`${BACKEND_BASE_URL}/execution-jobs/${row?.execution_job_id}`);
    expect(job.status()).toBe(200);
    const readback = await job.json();
    expect(readback).toMatchObject({
      job_id: row?.execution_job_id, event_id: manualEventId, action_id: manualActionId, attempt: 1,
    });
    expect(["running", "success"]).toContain(readback.status);
  });

  test("approves the automatic response plan and recovers pending state", async ({
    page,
  }) => {
    // 重试必须使用全新的审批轮次，不能重发上一轮已经提交的动作。
    const { approvalEventId, approvalActionId } = test.info().retry
      ? await createApprovalPlan()
      : readSeedState();

    async function fetchWaitingActionIds(): Promise<string[]> {
      const res = await fetch(
        `${BACKEND_BASE_URL}/events/${approvalEventId}/actions?status=waiting_approval&page_size=50`,
        {
          headers: {
            Authorization: `Bearer ${AUTH_TOKEN}`,
            Accept: "application/json",
          },
        },
      );
      if (!res.ok) {
        throw new Error(`actions fetch failed (${res.status})`);
      }
      const body = (await res.json()) as {
        items?: Array<{ action_id: string; tool_name: string; target: string }>;
      };
      // 关联日志和资产清单里的旁观者不能出现在处置方案中，批准前逐条核对。
      const targets = (body.items ?? []).map(item => `${item.tool_name}:${item.target}`);
      expect(new Set(targets).size).toBe(targets.length);
      for (const item of body.items ?? []) {
        expect(["ops-bot", "system", "PC-FIN-077", "PC-FIN-099", "192.0.2.53"]).not.toContain(item.target);
      }
      if (!checkedTargets) {
        expect(targets).toEqual(expect.arrayContaining([
          "disable_account:zhangsan", "isolate_host:PC-FIN-023", "block_ip:203.0.113.88",
        ]));
        checkedTargets = true;
      }
      return (body.items ?? [])
        .map((item) => item.action_id)
        .filter((id): id is string => Boolean(id));
    }

    let checkedTargets = false;
    await page.goto(`/approvals?event_id=${approvalEventId}`);
    expect(await fetchWaitingActionIds()).toContain(approvalActionId);

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const waitingIds = await fetchWaitingActionIds();
      if (waitingIds.length === 0) {
        break;
      }
      await approve(page, waitingIds[0]);
    }

    expect(await fetchWaitingActionIds()).toHaveLength(0);

    // Event must leave waiting_approval after the plan is fully decided.
    // UI label is "待审批" (STATUS_CONFIG), not "等待审批".
    const status = await waitEventLeftWaitingApproval(approvalEventId);
    expect(["executing_response", "verifying", "contained", "reporting", "closed"]).toContain(status);

    await page.goto(`/events/${approvalEventId}`);
    await expect(page.getByTestId("event-overview-card")).toBeVisible();
    await expect(page.getByTestId("event-overview-card")).not.toContainText(
      "待审批",
      { timeout: 60_000 },
    );
  });
});
