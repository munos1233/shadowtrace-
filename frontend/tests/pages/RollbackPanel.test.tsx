import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createServer } from "node:http";
import { afterEach, expect, it } from "vitest";
import { RollbackPanel } from "../../src/components/event/RollbackPanel";
import { apiClient } from "../../src/services/apiClient";
import type { Action } from "../../src/types/action";

const action: Action = {
  action_id: "a1", event_id: "e1", action_level: "l3", action_category: "response",
  action_name: "应用管控", tool_name: "ADD_APP_RUNNING_CONTROL_RULE", target: "org.example",
  execution_phase: "immediate", parameters: {}, status: "success", updated_at: null,
};
afterEach(cleanup);

it("提交人工回滚并区分待回执和读回通过，禁止不可逆动作", async () => {
  const user = userEvent.setup();
  const posts: Array<[string, string]> = [];
  const base = apiClient.defaults.baseURL;
  let verified = false;
  const server = createServer(async (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "content-type, authorization");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Content-Type", "application/json");
    if (req.method === "OPTIONS") return res.end();
    if (req.method === "POST") {
      let payload = "";
      for await (const chunk of req) payload += chunk;
      posts.push([req.url!, JSON.parse(payload).reason]);
      return res.end(JSON.stringify({ rollback_action_id: "r1" }));
    }
    if (req.url !== "/events/e1/rollbacks") res.statusCode = 404;
    res.end(JSON.stringify({ items: posts.length ? [{
      action_id: "r1", source_action_id: "a1", operation: "DELETE_APP_RUNNING_CONTROL_RULE",
      status: verified ? "success" : "executing", readback: verified ? "readback_verified" : null,
      automatic: false,
    }] : [], manual: [] }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    if (!addr || typeof addr === "string") throw Error("no listener");
    apiClient.defaults.baseURL = "http://127.0.0.1:" + addr.port;
    const actions = [action, { ...action, action_id: "a2", tool_name: "KILL_NATIVE_PROCESS", action_name: "终止" }];
    const panel = (disabled: boolean) => <RollbackPanel eventId="e1" actions={actions}
      disabled={disabled} onChange={() => undefined} />;
    const { rerender } = render(panel(true));
    await screen.findByText("尚无回滚记录");
    expect(screen.queryByText(/回滚 应用管控/)).toBeNull();
    rerender(panel(false));
    expect(screen.queryByText(/回滚 终止/)).toBeNull();
    await user.click(screen.getByText(/回滚 应用管控/));
    const submit = await screen.findByRole("button", { name: "确认回滚" });
    expect(submit.hasAttribute("disabled")).toBe(true);
    await user.type(screen.getByPlaceholderText("填写回滚原因"), "迟到反证");
    await user.click(submit);
    await screen.findByText("等待回执");
    expect(posts).toEqual([["/actions/a1/rollback", "迟到反证"]]);
    verified = true;
    await user.click(screen.getByText("刷新状态"));
    await screen.findByText("已恢复，读回通过");
    expect(screen.queryByText(/回滚 应用管控/)).toBeNull();
  } finally {
    apiClient.defaults.baseURL = base;
    server.closeAllConnections();
    server.close();
  }
});
