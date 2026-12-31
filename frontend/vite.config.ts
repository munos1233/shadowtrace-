import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig(({ command, mode }) => {
  if (command === "build" && mode !== "demo") {
    // Vite 会自动读取 .env.local，避免本机的开发身份进入发行包。
    const env = loadEnv(mode, __dirname, "VITE_");
    const forbidden = [
      "VITE_DEV_AUTH_TOKEN", "VITE_AUTH_SUBJECT", "VITE_AUTH_ROLES", "VITE_APPROVER_DISPLAY",
    ].filter(key => env[key]);
    if (forbidden.length) {
      throw new Error(`生产构建禁止注入开发身份 ${forbidden.join(", ")}`);
    }
  }
  return {
    plugins: [react()],
    resolve: {
      alias: {
        "@": path.resolve(__dirname, "src"),
      },
    },
    server: {
      port: 5173,
      host: true,
      proxy: {
        "/api": {
          target: "http://localhost:8000",
          changeOrigin: true,
          timeout: 300_000,
        },
        "/socket.io": {
          target: "http://localhost:8000",
          ws: true,
          changeOrigin: true,
        },
      },
    },
  };
});
