import type {
  AegisPolicy,
  AuditResponse,
  CodeSample,
  HealthStatus,
  OverviewMetrics,
  RunDetailRecord,
  RunListItem,
} from "./types";

export const API_BASE =
  process.env.NEXT_PUBLIC_AEGIS_API_URL?.replace(/\/$/, "") ||
  "http://127.0.0.1:8000";

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(body || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const aegisApi = {
  health: () => fetchJson<HealthStatus>("/api/health"),
  overview: () => fetchJson<OverviewMetrics>("/api/overview"),
  runs: () => fetchJson<{ runs: RunListItem[] }>("/api/runs"),
  runDetail: (runId: string) => fetchJson<RunDetailRecord>(`/api/runs/${runId}`),
  samples: () => fetchJson<{ samples: CodeSample[] }>("/api/samples"),
  policy: () => fetchJson<AegisPolicy>("/api/policy"),
  savePolicy: (policy: AegisPolicy) =>
    fetchJson<AegisPolicy>("/api/policy", {
      method: "PUT",
      body: JSON.stringify(policy),
    }),
  runAudit: (payload: {
    filename: string;
    code: string;
    provider: string;
    sandbox: string;
    audit_only: boolean;
  }) =>
    fetchJson<AuditResponse>("/api/audit", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
