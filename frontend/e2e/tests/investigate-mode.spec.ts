import { test, expect, type Page } from "@playwright/test";
import { createInvestigationIncident, E2E_TENANT_ID } from "../fixtures/seed";

const BACKEND_BASE_URL =
  process.env.E2E_BACKEND_URL ?? "http://127.0.0.1:8000/api/v1";
const AUTH_TOKEN = process.env.E2E_AUTH_TOKEN ?? "e2e-token";

async function createNewEvent(): Promise<string> {
  const suffix = Date.now().toString(36);
  const res = await fetch(`${BACKEND_BASE_URL}/events`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${AUTH_TOKEN}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      event_type: "insider_threat",
      title: `E2E investigate mode ${suffix}`,
      description: "ISSUE-103 modal startup test",
      severity: "medium",
      creation_source_ref: {
        source_kind: "incident",
        source_product: "mock_xdr",
        source_tenant_id: E2E_TENANT_ID,
        connector_id: "conn-e2e",
        source_object_id: `INC-E2E-${suffix}`,
        ingested_at: new Date().toISOString(),
      },
    }),
  });
  const data = (await res.json()) as { event_id?: string; error_message?: string };
  if (!res.ok || !data.event_id) {
    throw new Error(
      `create event failed (${res.status}): ${data.error_message ?? JSON.stringify(data)}`,
    );
  }
  return data.event_id;
}

async function startInvestigation(page: Page, withResponse: boolean) {
  const eventId = await createInvestigationIncident();
  await page.goto("/events?status=new");
  await expect(page.getByTestId("event-table")).toBeVisible();
  await expect(page.getByTestId(`event-row-${eventId}`)).toBeVisible({ timeout: 60_000 });

  const previewRequest = page.waitForResponse(response =>
    new URL(response.url()).pathname === `/api/v1/events/${eventId}/investigation-capability` &&
    response.request().method() === "GET"
  );
  await page.getByTestId(`trigger-investigation-${eventId}`).click();
  // Ant Design 的 portal 根元素没有布局尺寸，核验用户实际看到的对话框。
  const dialog = page.getByRole("dialog", { name: "选择调查模式" });
  await expect(dialog).toBeVisible();
  const response = await previewRequest;
  expect(response.status()).toBe(200);
  const preview = await response.json();
  expect(preview).toMatchObject({
    event_id: eventId, can_analyze: true, can_propose_response: true, model_state: "simulated",
    policy_version: expect.any(String), evidence_version: expect.any(Number),
  });
  await expect(dialog.getByRole("radio", { name: /仅分析/ })).toBeChecked();
  if (withResponse) {
    const full = dialog.getByRole("radio", { name: /分析并生成处置方案/ });
    await expect(full).toBeEnabled();
    await dialog.getByText("分析并生成处置方案", { exact: true }).click();
    await expect(full).toBeChecked();
  }
  const submission = page.waitForResponse(result =>
    new URL(result.url()).pathname === `/api/v1/events/${eventId}/investigate` &&
    result.request().method() === "POST"
  );
  await dialog.getByRole("button", { name: "开始调查" }).click();
  const accepted = await submission;
  expect(accepted.request().postDataJSON()).toMatchObject({
    include_response_execution: withResponse,
    generate_report: true,
    evidence_version: preview.evidence_version,
    policy_version: preview.policy_version,
  });
  expect(accepted.status()).toBe(202);
  expect(await accepted.json()).toMatchObject({
    event_id: eventId, task_id: expect.any(String), task_mode: preview.task_mode,
    include_response_execution: withResponse, generate_report: true,
  });
}

test.describe("ISSUE-103 · investigate mode modal", () => {
  test("a manual source declaration cannot authorize response", async () => {
    const eventId = await createNewEvent();
    const url = `${BACKEND_BASE_URL}/events/${eventId}`;
    const headers = { Authorization: `Bearer ${AUTH_TOKEN}`, "Content-Type": "application/json" };
    const response = await fetch(`${url}/investigation-capability`, { headers });
    expect(response.status).toBe(200);
    const preview = await response.json();
    expect(preview).toMatchObject({
      event_id: eventId, can_analyze: true, can_propose_response: false,
      response_operations: [], auto_response_enabled: false, analysis_mode: "analysis_only",
    });
    const attempt = await fetch(`${url}/investigate`, {
      method: "POST", headers,
      body: JSON.stringify({
        include_response_execution: true,
        evidence_version: preview.evidence_version,
        policy_version: preview.policy_version,
      }),
    });
    expect(attempt.status).toBe(422);
    expect(await attempt.text()).toContain("full_loop_unavailable");
  });

  test("defaults to analysis-only investigate request", async ({ page }) => {
    await startInvestigation(page, false);
  });

  test("full-loop selection sends include_response_execution=true", async ({ page }) => {
    await startInvestigation(page, true);
  });
});
