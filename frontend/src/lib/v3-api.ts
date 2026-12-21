/** Typed client for Riddle v3.0 real-state /api/v1/* endpoints (zero mock/demo data). */

async function v1Request<T>(path: string, init?: RequestInit): Promise<T> {
  const token =
    typeof window !== "undefined"
      ? window.localStorage.getItem("riddle_token") || window.localStorage.getItem("token") || ""
      : "";
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (token && !token.endsWith(".local")) {
    headers["X-Riddle-Token"] = token;
  }
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export interface AutonomyTaskSummary {
  id: string;
  name: string;
  status: string;
  track_mode: string;
  src_type: string;
  engine: string;
}

export interface AutonomyTarget {
  id: string;
  host: string;
  url: string;
  status: string;
  verdict: string;
  priority_score: number;
}

export interface AutonomyIntent {
  id: string;
  task_id: string;
  parent_intent_id: string;
  anchor_finding_id: string;
  target_url: string;
  host: string;
  dimension: string;
  dimension_label: string;
  title: string;
  hypothesis: string;
  directive: string;
  priority: number;
  state: string;
  assigned_worker: string;
  attempt_count: number;
  result_summary: string;
  facts: string[];
  reflection: string;
  created_at: string;
  updated_at: string;
}

export interface AutonomyFinding {
  id: string;
  target_id: string;
  title: string;
  vuln_type: string;
  severity: string;
  status: string;
  target_url: string;
}

export interface AutonomyCoverageDimension {
  dimension: string;
  label: string;
  state: string;
  total_intents: number;
  open_count: number;
  running_count: number;
  done_count: number;
  findings_count: number;
}

export interface AutonomyApprovalItem {
  id: string;
  task_id?: string;
  tool?: string;
  command?: string;
  host?: string;
  rule?: string;
  reason?: string;
  status?: string;
  created_at?: string;
}

export interface AutonomyOverviewResponse {
  tasks: AutonomyTaskSummary[];
  selected_task: AutonomyTaskSummary | null;
  targets: AutonomyTarget[];
  intents: AutonomyIntent[];
  findings: AutonomyFinding[];
  coverage_matrix: {
    dimensions: AutonomyCoverageDimension[];
    covered_count: number;
    total_dimensions: number;
    coverage_ratio: number;
  };
  live_workers: Array<Record<string, unknown>>;
  autopilot: {
    controller: Record<string, unknown>;
    watchdog: Record<string, unknown>;
  };
  pending_approvals: {
    intercept: AutonomyApprovalItem[];
    internal_recon: AutonomyApprovalItem[];
    total: number;
  };
  runtime: {
    sandbox: {
      configured_mode: string;
      active_backend: string;
      docker_available: boolean;
      image: string;
      zero_trust_isolation: boolean;
    };
    identity_broker: {
      enabled: boolean;
      zero_secret_mode: boolean;
      injected_count: number;
      blocked_scope_count: number;
    };
    callback_plane: {
      decoupled_url: string;
      hmac_configured: boolean;
      service_module: string;
    };
    autonomous_tools: string[];
  };
}

export interface V3SandboxStatus {
  sandbox: {
    configured_mode: string;
    active_backend: string;
    docker_available: boolean;
    image: string;
    zero_trust_isolation: boolean;
  };
  identity_broker: {
    enabled: boolean;
    zero_secret_mode: boolean;
    injected_count: number;
    blocked_scope_count: number;
  };
  callback_plane: {
    decoupled_url: string;
    hmac_configured: boolean;
    service_module: string;
  };
  registered_v3_tools: string[];
}

export interface V3AuditEvent {
  id: number;
  actor: string;
  role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface V3Principal {
  id: string;
  name: string;
  role: string;
  enabled: boolean;
  created_at: string;
  last_used_at: string;
}

export const v3Api = {
  getSandboxStatus: () => v1Request<V3SandboxStatus>("/sandbox/status"),
  listWorkflows: () => v1Request<{ items: Array<Record<string, unknown>>; count: number }>("/workflows"),
  getAutonomyOverview: (taskId?: string) => {
    const qs = taskId ? `?task_id=${encodeURIComponent(taskId)}` : "";
    return v1Request<AutonomyOverviewResponse>(`/autonomy/overview${qs}`);
  },
  decideApproval: (body: {
    source: "intercept" | "internal_recon";
    item_id: string;
    decision: "approve" | "deny";
    note?: string;
    actor?: string;
  }) =>
    v1Request<{ ok: boolean; source: string; item_id: string; approved: boolean }>("/autonomy/approvals/decide", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAuditEvents: (limit = 50) =>
    v1Request<{ items: V3AuditEvent[]; count: number }>(`/audit/events?limit=${limit}`),
  listPrincipals: () => v1Request<{ items: V3Principal[]; count: number }>("/audit/principals"),
  createPrincipal: (name: string, role: string) =>
    v1Request<V3Principal & { token: string }>("/audit/principals", {
      method: "POST",
      body: JSON.stringify({ name, role }),
    }),
  revokePrincipal: (id: string) =>
    v1Request<{ ok: boolean }>(`/audit/principals/${encodeURIComponent(id)}`, { method: "DELETE" }),
};
