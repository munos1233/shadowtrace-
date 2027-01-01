import type { AxiosResponse } from "axios";
import { useCallback, useLayoutEffect, useState } from "react";
import { ApiError } from "../services/apiClient";

export interface GovernanceScope {
  tenantId: string;
  packageId?: string;
  stamp: string;
  signal: AbortSignal;
  invalidate: () => void;
}

type Row = {
  tenant_id?: string;
  source_tenant_id?: string;
  candidate_binding?: Record<string, unknown>;
  package_id?: string;
};

type Page = {
  total: number;
  page: number;
  page_size: number;
  items: Row[];
};

interface Query {
  tenant_id: string;
  package_id?: string;
  page: number;
  page_size: number;
}

function packageOf(item: Row): string | undefined {
  const refs = item.candidate_binding?.candidate_refs;
  return item.package_id ?? (refs as {package_id?: string} | undefined)?.package_id;
}

// 每张表只保留当前页。撤销旧请求并在响应落地前再次核对制品、范围和页码。
export function useGovernancePage<T extends Page>(
  scope: GovernanceScope,
  name: string,
  size: number,
  read: (query: Query, signal: AbortSignal) => Promise<AxiosResponse<T>>,
  allPackages = false,
) {
  const [request, setRequest] = useState({ page: 1 });
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const packageId = allPackages ? undefined : scope.packageId;
  const reload = useCallback((first = false) => {
    setRequest(previous => ({ page: first ? 1 : previous.page }));
  }, []);

  useLayoutEffect(() => {
    const controller = new AbortController();
    const stale = () => controller.signal.aborted || scope.signal.aborted;
    const { page } = request;
    setData(null);
    setError(null);
    async function load() {
      try {
        const response = await read({
          tenant_id: scope.tenantId, package_id: packageId, page, page_size: size,
        }, controller.signal);
        if (stale()) return;
        const result = response.data;
        if (response.headers?.["x-soc-scope"] !== scope.stamp ||
            !Array.isArray(result.items) || result.items.some(row =>
              (row.tenant_id ?? row.source_tenant_id) !== scope.tenantId ||
              (packageId && packageOf(row) !== packageId))) {
          scope.invalidate();
          return;
        }
        const offset = (page - 1) * size;
        if (result.page !== page || result.page_size !== size ||
            !Number.isSafeInteger(result.total) || result.total < 0 ||
            result.items.length !== Math.max(0, Math.min(size, result.total - offset))) {
          throw new Error("分页结果不完整，请重新获取。");
        }
        // 在当前页记录全部撤回后，回到新的最后一页并重新请求对应数据。
        if (page > 1 && offset >= result.total) {
          setRequest({ page: Math.max(1, Math.ceil(result.total / size)) });
          return;
        }
        setData(result);
      } catch (e) {
        if (stale()) return;
        if (e instanceof ApiError && (e.status === 401 || e.status === 403 ||
            (e.status === 404 && e.details?.reason === "tenant_scope_denied"))) {
          scope.invalidate();
          return;
        }
        setError(e instanceof Error ? e : new Error("列表加载失败"));
      }
    }
    void load();
    return () => controller.abort();
  }, [scope, packageId, request, read, size]);

  return {
    name, data, error, reload,
    loading: !data && !error,
    pagination: {
      "aria-label": name + "分页",
      current: request.page,
      pageSize: size,
      total: data?.total ?? 0,
      showSizeChanger: false,
      showTotal: (total: number) => `共 ${total} 条`,
      onChange: (page: number) => setRequest({ page }),
    },
  };
}
