/** Vitest options shared by config and ISSUE-111 regression guard (no vitest/config import). */

export const VITEST_E2E_EXCLUDE_PATTERN = "e2e/**";

export const vitestSharedTestOptions = {
  // 测试文件串行执行，避免大型 JSDOM 页面争用 CI 资源。保留每个测试的超时。
  fileParallelism: false,
  globals: true,
  environment: "jsdom" as const,
  setupFiles: ["./tests/setup.ts"],
};
