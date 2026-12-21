/** Typed client for Riddle v3.0 unified /api/v1/* endpoints. */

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

export interface V3WorkflowStep {
  id: string;
  run_id: string;
  step_index: number;
  step_key: string;
  title: string;
  step_type: string;
  state: string;
  approval_note: string;
  approved_by: string;
  output: Record<string, unknown>;
  error: string;
  updated_at: string;
}

export interface V3WorkflowRun {
  id: string;
  task_id: string;
  name: string;
  state: string;
  current_step_index: number;
  steps: V3WorkflowStep[];
  created_at: string;
  updated_at: string;
}

export interface V3HypothesisNode {
  id: string;
  task_id: string;
  parent_id: string;
  target_url: string;
  dimension: string;
  title: string;
  rationale: string;
  success_criteria: string;
  failure_criteria: string;
  priority: number;
  confidence: number;
  status: string;
  evidence: Array<Record<string, unknown>>;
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

export interface V3BenchmarkReport {
  ok: boolean;
  scenarios_total: number;
  true_positives: number;
  true_negatives: number;
  false_positives: number;
  false_negatives: number;
  recall: number;
  precision: number;
  f1_score: number;
  duration_ms: number;
  results: Record<string, boolean>;
}

export const v3Api = {
  getSandboxStatus: () => v1Request<V3SandboxStatus>("/sandbox/status"),
  listWorkflows: (params?: { task_id?: string; state?: string }) => {
    const qs = new URLSearchParams();
    if (params?.task_id) qs.set("task_id", params.task_id);
    if (params?.state) qs.set("state", params.state);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return v1Request<{ items: V3WorkflowRun[]; count: number }>(`/workflows${suffix}`);
  },
  createWorkflow: (body: { name: string; task_id?: string; steps: Array<Record<string, unknown>> }) =>
    v1Request<V3WorkflowRun>("/workflows", { method: "POST", body: JSON.stringify(body) }),
  approveWorkflowStep: (runId: string, stepId: string, decision: "approve" | "reject", note = "", actor = "operator") =>
    v1Request<V3WorkflowRun>(`/workflows/${encodeURIComponent(runId)}/steps/${encodeURIComponent(stepId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ decision, note, actor }),
    }),
  recoverWorkflows: () => v1Request<{ ok: boolean; recovered: number }>("/workflows/recover", { method: "POST" }),
  listHypotheses: (taskId: string) =>
    v1Request<{ task_id: string; items: V3HypothesisNode[]; count: number }>(
      `/hypotheses?task_id=${encodeURIComponent(taskId)}`,
    ),
  seedHypotheses: (body: {
    task_id: string;
    target_url: string;
    endpoints?: string[];
    has_credentials?: boolean;
    signals?: string[];
  }) =>
    v1Request<{ ok: boolean; created: V3HypothesisNode[]; count: number }>("/hypotheses/seed", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  synthesizeChains: (body: { task_id?: string; facts: Array<Record<string, unknown>> }) =>
    v1Request<{ ok: boolean; chains_found: number; chains: Array<Record<string, unknown>> }>(
      "/hypotheses/chains/synthesize",
      { method: "POST", body: JSON.stringify(body) },
    ),
  runStaticToDynamic: (body: { source_text: string; base_url?: string; filename?: string }) =>
    v1Request<{ ok: boolean; routes: string[]; auth_guard_detected: boolean; sinks: Array<Record<string, unknown>>; hypotheses: Array<Record<string, unknown>> }>(
      "/capabilities/static-to-dynamic",
      { method: "POST", body: JSON.stringify(body) },
    ),
  runVerifySpec: (body: {
    finding_id?: string;
    title?: string;
    method?: string;
    url: string;
    expected_status?: number;
    must_contain?: string[];
  }) =>
    v1Request<{ verdict: string; verified: boolean; status_code?: number; checks: Array<Record<string, unknown>>; error?: string; sandbox_backend: string }>(
      "/capabilities/verify-spec",
      { method: "POST", body: JSON.stringify(body) },
    ),
  runV3Benchmark: () => v1Request<V3BenchmarkReport>("/capabilities/benchmark-v3", { method: "POST" }),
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
