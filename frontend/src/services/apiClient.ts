/** Typed Axios client with unified error handling (ISSUE-067). */

import axios, { AxiosError } from "axios";
import { message } from "antd";

declare module "axios" {
  export interface AxiosRequestConfig {
    /** When true, the response interceptor skips the global error toast (ISSUE-187). */
    skipGlobalErrorToast?: boolean;
  }
}

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api/v1";
const DEV_AUTH_TOKEN = import.meta.env.VITE_DEV_AUTH_TOKEN ?? "";

export interface ApiErrorPayload {
  error_code: string;
  error_message: string;
  details?: Record<string, unknown>;
}

export class ApiError extends Error {
  error_code: string;
  details?: Record<string, unknown>;

  constructor(payload: ApiErrorPayload, readonly status?: number) {
    super(payload.error_message);
    this.name = "ApiError";
    this.error_code = payload.error_code;
    this.details = payload.details;
  }
}

let toastHandler: (errorMessage: string) => void = (errorMessage) => {
  if (import.meta.env.MODE !== "test") {
    message.error(errorMessage);
  }
};

export function showApiErrorToast(errorMessage: string): void {
  toastHandler(errorMessage);
}

// 多个接口同时断网时只合并提示，不合并请求或拒绝结果。固定窗口，持续断网仍会再次提示。
const NETWORK_TOAST_WINDOW_MS = 2_000;
const recentNetworkToasts = new Map<string, number>();

function showNetworkToast(message: string) {
  const now = Date.now();
  for (const [key, shownAt] of recentNetworkToasts) {
    if (now - shownAt >= NETWORK_TOAST_WINDOW_MS || now < shownAt) recentNetworkToasts.delete(key);
  }
  if (recentNetworkToasts.has(message)) return;
  if (recentNetworkToasts.size >= 16) recentNetworkToasts.delete(recentNetworkToasts.keys().next().value!);
  recentNetworkToasts.set(message, now);
  showApiErrorToast(message === "Network Error" ? "网络连接失败，请检查网络或服务状态" : message);
}

export function setApiErrorToastHandler(handler: (errorMessage: string) => void): void {
  recentNetworkToasts.clear();
  toastHandler = handler;
}

export const apiClient = axios.create({
  baseURL: BASE_URL,
  timeout: 30_000,
  headers: { "Content-Type": "application/json" },
});

apiClient.interceptors.request.use((config) => {
  // Local / Compose mock stage: map a fixed bearer token to Principal via
  // DEV_AUTH_TOKENS. Production rejects DEV_AUTH_TOKENS outright.
  if (DEV_AUTH_TOKEN && !config.headers?.Authorization) {
    config.headers.set("Authorization", `Bearer ${DEV_AUTH_TOKEN}`);
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError<ApiErrorPayload>) => {
    if (axios.isCancel(error) || error.code === "ERR_CANCELED" || error.name === "AbortError") {
      // 保留原始取消异常，调用方仍可用 axios.isCancel 判断。
      throw error;
    }
    let apiError: ApiError;
    if (error.response) {
      const { error_code, error_message, details } = error.response.data ?? {};
      apiError = new ApiError({
        error_code: error_code ?? "unknown_error",
        error_message: error_message ?? error.message,
        details,
      }, error.response.status);
    } else if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
      apiError = new ApiError({ error_code: "timeout", error_message: "Request timed out" });
    } else {
      apiError = new ApiError({
        error_code: "network_error",
        error_message: error.message,
      });
    }
    if (!error.config?.skipGlobalErrorToast) {
      if (!error.response && (error.code === "ERR_NETWORK" || (!error.code && error.message === "Network Error"))) {
        showNetworkToast(apiError.message);
      } else {
        showApiErrorToast(apiError.message);
      }
    }
    throw apiError;
  },
);

export default apiClient;
