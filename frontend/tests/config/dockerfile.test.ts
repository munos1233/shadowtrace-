/** ISSUE-221: Dockerfile must not default-embed dev auth token in production images. */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const DOCKERFILE = join(dirname(fileURLToPath(import.meta.url)), "../../Dockerfile");

describe("frontend/Dockerfile (ISSUE-221)", () => {
  it("does not accept development identities or use the demo gateway", () => {
    const dockerfile = readFileSync(DOCKERFILE, "utf8");
    expect(dockerfile).not.toMatch(/VITE_(DEV_AUTH_TOKEN|AUTH_SUBJECT|AUTH_ROLES|APPROVER_DISPLAY)/);
    expect(dockerfile).not.toContain("COPY nginx.conf");
    expect(dockerfile).toContain("VITE_EVENT_CHAT_ENABLED=false");
    expect(dockerfile).toContain("pnpm verify:production-build");
    expect(dockerfile).toContain("return 503");
  });

  it("keeps the development identity opt-in on the separate demo image", () => {
    const demo = readFileSync(DOCKERFILE + ".demo", "utf8");
    expect(demo).toMatch(/ARG VITE_DEV_AUTH_TOKEN=\s*$/m);
    expect(demo).toContain("pnpm build --mode demo");
  });
});
