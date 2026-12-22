/** Typed client for Riddle 1.0 real-state /api/v1/* endpoints (zero mock/demo data). */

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
  // ── Riddle 1.0 Super-Agent × Swarm × Evidence Graph ──
  getSuperAgentStatus: () => v1Request<SuperAgentStatusResponse>("/superagent/status"),
  getAttentionInbox: (taskId?: string) => {
    const qs = taskId ? `?task_id=${encodeURIComponent(taskId)}` : "";
    return v1Request<AttentionInboxResponse>(`/superagent/inbox${qs}`);
  },
  launchMandateTask: (body: {
    goal: string;
    name?: string;
    targets: string[];
    forbidden_actions?: string[];
    max_active_bees?: number;
    max_fission_depth?: number;
    max_token_budget?: number;
    auto_start?: boolean;
  }) =>
    v1Request<{
      ok: boolean;
      task_id: string;
      name: string;
      started: boolean;
      targets_added: number;
      swarm_tickets_seeded: number;
      detail_url: string;
    }>("/superagent/launch", { method: "POST", body: JSON.stringify(body) }),
  getSwarmOverview: (taskId?: string) => {
    const qs = taskId ? `?task_id=${encodeURIComponent(taskId)}` : "";
    return v1Request<SwarmOverviewResponse>(`/swarm/overview${qs}`);
  },
  getEvidenceGraph: (taskId: string) =>
    v1Request<EvidenceGraphResponse>(`/evidence/graph?task_id=${encodeURIComponent(taskId)}`),
  // ── Riddle 1.0 Unified Engine Policy, Primitives, Model Tiers & Tool-Forge ──
  getEnginePolicy: () => v1Request<{ ok: boolean; policy: GlobalEnginePolicy }>("/engine/policy"),
  updateEnginePolicy: (patch: Partial<GlobalEnginePolicy>) =>
    v1Request<{ ok: boolean; policy: GlobalEnginePolicy }>("/engine/policy", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  listEnginePrimitives: () =>
    v1Request<{ ok: boolean; count: number; items: AtomicPrimitiveItem[] }>("/engine/primitives"),
  updateEnginePrimitive: (name: string, body: { enabled: boolean; custom_description?: string }) =>
    v1Request<{ ok: boolean; item: AtomicPrimitiveItem }>(`/engine/primitives/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  listModelTiers: () =>
    v1Request<{ ok: boolean; count: number; items: ModelTierProfileItem[] }>("/engine/model-tiers"),
  probeModelTiers: () =>
    v1Request<{ ok: boolean; probed: number; items: ModelTierProfileItem[] }>("/engine/model-tiers/probe", {
      method: "POST",
    }),
  listForgedTools: () =>
    v1Request<{ ok: boolean; count: number; items: Array<Record<string, unknown>> }>("/engine/tools/forged"),
  // ── Riddle 1.0 Self-Evolving Memory & Distillation ──
  getEvolutionOverview: () => v1Request<EvolutionOverviewResponse>("/evolution/overview"),
  listExperiences: (params?: { polarity?: string; status?: string; origin?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.polarity) qs.set("polarity", params.polarity);
    if (params?.status) qs.set("status", params.status);
    if (params?.origin) qs.set("origin", params.origin);
    if (params?.q) qs.set("q", params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return v1Request<{ ok: boolean; count: number; items: ExperienceItem[] }>(`/evolution/experiences${suffix}`);
  },
  recallExperiences: (body: { query: string; target_context?: Record<string, unknown>; top_k?: number; require_preconditions?: boolean }) =>
    v1Request<{ ok: boolean; count: number; items: ExperienceItem[] }>("/evolution/recall", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  lockExperience: (id: string, locked: boolean) =>
    v1Request<{ ok: boolean; id: string; locked: boolean }>(`/evolution/experiences/${encodeURIComponent(id)}/lock`, {
      method: "POST",
      body: JSON.stringify({ locked }),
    }),
  promoteExperience: (id: string) =>
    v1Request<{ ok: boolean; promoted?: boolean; skill_name?: string; reason?: string }>(
      `/evolution/experiences/${encodeURIComponent(id)}/promote`,
      { method: "POST" },
    ),
  compileVulnIntel: () =>
    v1Request<{ ok: boolean; compiled: number; skipped: number }>("/evolution/compile-intel", {
      method: "POST",
    }),
  getTaskTimeline: (taskId: string, limit = 120) =>
    v1Request<TaskTimelineResponse>(`/tasks/${encodeURIComponent(taskId)}/timeline?limit=${limit}`),
};

export interface SuperAgentStatusResponse {
  name: string;
  version: string;
  architecture: string;
  unified_agent_key: string;
  active_mandates: number;
  inbox_summary: {
    attention_count: number;
    boundary_approvals: number;
    blocked_items: number;
    verified_deliverables: number;
  };
}

export interface AttentionInboxResponse {
  task_id: string;
  attention_count: number;
  total_items: number;
  boundary_approvals: Array<{
    id: string;
    source: "intercept";
    task_id: string;
    tool: string;
    command: string;
    rule: string;
    reason: string;
    tier: string;
    created_at: string;
  }>;
  blocked_items: Array<{
    id: string;
    source: string;
    task_id: string;
    host: string;
    title: string;
    reason: string;
    updated_at: string;
  }>;
  verified_deliverables: Array<{
    id: string;
    task_id: string;
    title: string;
    vuln_type: string;
    target_url: string;
    severity: string;
    reproduced: boolean;
    status: string;
    created_at: string;
  }>;
}

export interface SwarmOverviewResponse {
  task_id: string;
  bees: Array<{
    id: string;
    parent_bee_id: string;
    ticket_id: string;
    depth: number;
    state: string;
    focus: string;
    rounds_used: number;
    tokens_used: number;
    heartbeat_at: string;
  }>;
  tickets: Array<{
    id: string;
    parent_ticket_id: string;
    spawned_by_bee_id: string;
    claimed_by_bee_id: string;
    kind: string;
    host: string;
    title: string;
    depth: number;
    priority: number;
    pheromone_boost: number;
    state: string;
    result_summary: string;
  }>;
  signals: Array<{
    id: string;
    kind: string;
    host: string;
    source_bee_id: string;
    payload: Record<string, unknown>;
    expires_at: string;
    created_at: string;
  }>;
  budget: {
    max_active_bees: number;
    active_bees: number;
    max_fission_depth: number;
    max_token_budget: number;
    budget_used_tokens: number;
  };
}

export interface EvidenceGraphResponse {
  task_id: string;
  facts: Array<{
    id: string;
    fact_key: string;
    subject: string;
    predicate: string;
    value: unknown;
    version: number;
    validity: string;
    supersedes_id: string;
    depends_on: string[];
    source_bee_id: string;
    revision_reason: string;
  }>;
  capabilities: Array<{
    id: string;
    kind: string;
    label: string;
    vault_ref: string;
    scope: string;
    verified: boolean;
    unlocked_tickets_count: number;
    source_bee_id: string;
  }>;
}

export interface GlobalEnginePolicy {
  id: string;
  custom_prompt: string;
  prompt_mode: "append" | "replace" | "prepend";
  reasoning_effort: "auto" | "low" | "medium" | "high";
  max_rounds_per_bee: number;
  max_active_bees: number;
  max_fission_depth: number;
  max_token_budget: number;
  auto_evolve_enabled: boolean;
  auto_tool_forge_enabled: boolean;
  auto_tier_routing_enabled: boolean;
  disabled_primitives: string[];
  active_skills: string[];
  active_mcps: string[];
  updated_at: string;
}

export interface AtomicPrimitiveItem {
  name: string;
  default_description: string;
  description: string;
  custom_description: string;
  enabled: boolean;
  read_only: boolean;
  category: string;
  parameters: Record<string, unknown>;
  stats: {
    calls: number;
    ok_calls: number;
    success_rate: number;
    avg_ms: number;
  };
}

export interface ModelTierProfileItem {
  endpoint_id: string;
  model_name: string;
  auto_tier: "fast" | "standard" | "deep" | "vision";
  supports_tools: boolean;
  supports_vision: boolean;
  latency_ms: number;
  success_rate: number;
  total_calls: number;
  failed_calls: number;
  error_streak: number;
  circuit_open: boolean;
  circuit_open_until: string;
  probed_at: string;
}

export interface ExperienceItem {
  id: string;
  kind: string;
  polarity: "positive" | "negative" | "evasion";
  status: "active" | "promoted" | "archived" | "revoked";
  origin: string;
  fingerprint: string;
  preconditions: Record<string, unknown>;
  method_summary: string;
  payload_template: string;
  success_criteria: string;
  failure_criteria: string;
  success_count: number;
  fail_count: number;
  reliability: number;
  source_ref?: string;
  source_version?: number;
  independent_eval_count?: number;
  verified_status?: "verified" | "unverified" | "revoked";
  revocation_reason?: string;
  revoked_at?: string;
  distinct_hosts: string[];
  promoted_skill: string;
  locked: boolean;
  similarity?: number;
  score?: number;
  preconditions_met?: boolean;
  unmet_preconditions?: string[];
  updated_at: string;
}

export interface EvolutionEventItem {
  id: string;
  kind: string;
  summary: string;
  source_task_id: string;
  experience_id: string;
  target_ref: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface TaskTimelineEvent {
  id: string;
  timestamp: string;
  category: "authorization" | "lifecycle" | "ticket" | "evidence" | "finding" | "stale_rejection" | string;
  actor: string;
  status: string;
  summary: string;
  evidence_version?: number | null;
  ref_id: string;
  detail: Record<string, unknown>;
}

export interface TaskTimelineResponse {
  task_id: string;
  task_name: string;
  requested_status: string;
  runtime_confirmed_status: string;
  execution_mode: string;
  mandate_id: string;
  scope_hosts: string[];
  forbidden_actions: string[];
  budget_used_tokens: number;
  max_token_budget: number;
  verified_count: number;
  unresolved_count: number;
  stale_rejections: number;
  events: TaskTimelineEvent[];
}

export interface EvolutionOverviewResponse {
  ok: boolean;
  counts: {
    total: number;
    positive: number;
    negative: number;
    evasion: number;
    promoted_skills: number;
    archived: number;
  };
  events: EvolutionEventItem[];
}
