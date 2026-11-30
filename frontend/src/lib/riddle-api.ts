import { auth } from "./auth";

export class RiddleApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public body?: unknown,
  ) {
    super(message);
    this.name = "RiddleApiError";
  }
}

function buildAuthHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra ?? {});
  const token = auth.getToken();
  if (token && !token.endsWith(".local") && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return headers;
}

function handleUnauthorized(): void {
  auth.clearToken(false);
  if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
    const from = encodeURIComponent(window.location.pathname + window.location.search);
    window.location.replace(`/login?from=${from}`);
  }
}

export async function riddleFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const url = path.startsWith("/api") ? path : `/api${path.startsWith("/") ? path : `/${path}`}`;
  const headers = buildAuthHeaders(init.headers);
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(url, { ...init, headers, credentials: "include" });
  if (res.status === 401) {
    handleUnauthorized();
    throw new RiddleApiError(401, "未授权或访问令牌已失效");
  }
  if (!res.ok) {
    const raw = await res.text();
    let parsed: unknown = raw;
    let message = `${res.status} ${res.statusText}`;
    try {
      parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        const obj = parsed as Record<string, unknown>;
        if (typeof obj.detail === "string") {
          message = obj.detail;
        } else if (obj.detail && typeof obj.detail === "object") {
          message = JSON.stringify(obj.detail);
        } else if (typeof obj.message === "string") {
          message = obj.message;
        }
      }
    } catch {
      if (raw.trim()) message = raw.trim().slice(0, 240);
    }
    throw new RiddleApiError(res.status, message, parsed);
  }
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

export async function downloadWithAuth(path: string, fallbackFilename: string): Promise<void> {
  const url = path.startsWith("/api") ? path : `/api${path.startsWith("/") ? path : `/${path}`}`;
  const headers = buildAuthHeaders();
  const res = await fetch(url, { method: "GET", headers, credentials: "include" });
  if (res.status === 401) {
    handleUnauthorized();
    throw new RiddleApiError(401, "未授权或访问令牌已失效");
  }
  if (!res.ok) {
    const text = await res.text();
    throw new RiddleApiError(res.status, text || `下载失败 (${res.status})`);
  }
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") ?? "";
  let filename = fallbackFilename;
  const utfMatch = cd.match(/filename\*=UTF-8''([^;]+)/i);
  if (utfMatch?.[1]) {
    try {
      filename = decodeURIComponent(utfMatch[1]);
    } catch {
      filename = utfMatch[1];
    }
  } else {
    const plainMatch = cd.match(/filename="?([^"]+)"?/i);
    if (plainMatch?.[1]) filename = plainMatch[1];
  }
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = objUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
}

// ============================================================================
// Domain Types (verified against Riddle backend app/api/*)
// ============================================================================

export interface RiddleTaskStats {
  total_targets?: number;
  done_targets?: number;
  queued_targets?: number;
  scanning_targets?: number;
  dead_targets?: number;
  skipped_targets?: number;
  raw_findings?: number;
  accepted?: number;
  rejected?: number;
  needs_deepen?: number;
  deepening?: number;
  user_passed?: number;
  user_rejected?: number;
  submitted?: number;
  killsweeps?: number;
}

export type TrackMode = "src_sweep" | "deep_pentest" | "hybrid";

export interface ProgramProfile {
  platform?: string;
  handle?: string;
  rps?: number;
  window_start?: string;
  window_end?: string;
  timezone?: string;
  allowed_hosts?: string[];
  denied_hosts?: string[];
  custom_headers?: Record<string, string>;
  dry_run?: boolean;
  allow_race?: boolean;
  use_proxy_pool?: boolean | null;
  evidence_verify_mode?: "block_high" | "warn" | "off" | string;
}

export interface TaskCredentialItem {
  id: string;
  task_id: string;
  role_name: string;
  auth_kind: "cookie" | "bearer" | "basic" | "form" | "json" | string;
  login_url: string;
  target_scope: string;
  username: string;
  secret_set: boolean;
  totp_configured: boolean;
  breaker_open: boolean;
  breaker_failures: number;
  breaker_until?: string | null;
  last_status: string;
  last_error: string;
  note: string;
  created_at: string;
  updated_at: string;
}

export interface CreateTaskCredentialInput {
  role_name: string;
  auth_kind: string;
  login_url?: string;
  target_scope?: string;
  username?: string;
  password?: string;
  token?: string;
  cookies?: string;
  totp_secret?: string;
  username_field?: string;
  password_field?: string;
  totp_field?: string;
  headers?: Record<string, string>;
  note?: string;
}

export interface ExplorationIntentItem {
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
  state: "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped" | string;
  assigned_worker: string;
  attempt_count: number;
  result_summary: string;
  facts: string[];
  reflection: string;
  created_at: string;
  updated_at: string;
}

export interface CoverageDimensionItem {
  dimension: string;
  label: string;
  state: "untested" | "open" | "running" | "done" | "finding" | string;
  total_intents: number;
  open_count: number;
  running_count: number;
  done_count: number;
  findings_count: number;
}

export interface AssetMatrixRow {
  host: string;
  cells: Record<string, "untested" | "open" | "running" | "done" | "finding" | string>;
  covered_count: number;
  coverage_ratio: number;
}

export interface TaskIntentsResponse {
  track_mode: TrackMode | string;
  planner_todo: Array<{ id: string; title: string; status: string }>;
  coverage_matrix: {
    dimensions: CoverageDimensionItem[];
    covered_count: number;
    total_dimensions: number;
    coverage_ratio: number;
    asset_matrix?: {
      hosts: string[];
      rows: AssetMatrixRow[];
      covered_cells: number;
      total_cells: number;
      cell_coverage_ratio: number;
      uncovered_cells: Array<{ host: string; dimension: string; label: string }>;
    };
  };
  stats: Record<string, number>;
  items: ExplorationIntentItem[];
}

export interface BackgroundJobItem {
  job_id: string;
  task_id: string;
  label: string;
  command: string;
  state: "running" | "completed" | "failed" | "stopped" | "timed_out" | string;
  exit_code: number | null;
  elapsed_seconds: number;
  output_chars: number;
  output_truncated: boolean;
}

export interface OOBTokenItem {
  token: string;
  task_id: string;
  label: string;
  callback_url: string;
  created_at: string;
}

export interface OOBInteractionItem {
  id: string;
  token: string;
  task_id: string;
  protocol: string;
  remote_ip: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body_preview: string;
  proof_sha256: string;
  created_at: string;
}

export interface ContractAuditResult {
  ok: boolean;
  contract_type: "openapi" | "sourcemap" | string;
  spec_version?: string;
  title?: string;
  discovered_spec_url?: string;
  discovered_map_url?: string;
  sources_count?: number;
  total_endpoints: number;
  unauth_count?: number;
  unauth_endpoints?: Array<{ method: string; path: string; url: string; summary?: string; params?: string[] }>;
  endpoints: Array<{ method: string; path: string; url: string; summary?: string; params?: string[]; auth_required?: boolean }>;
  passive_alerts?: Array<{ kind: string; label: string; severity: string; count: number; masked_samples: string[]; source_file?: string }>;
  asset_writeback?: { total_new?: number; processed?: number };
}

export interface MiniProgramAuditResult {
  ok: boolean;
  filename: string;
  file_count: number;
  pages_count: number;
  pages: string[];
  api_urls_count: number;
  api_urls: string[];
  cloud_functions: string[];
  passive_alerts: Array<{ kind: string; label: string; severity: string; count: number; masked_samples: string[]; source_file?: string }>;
  asset_writeback?: { total_new?: number; processed?: number };
}

export interface ProxyPoolSettings {
  global_enabled: boolean;
  strategy: "round_robin" | "least_fail" | string;
  fallback_direct: boolean;
}

export interface ProxyNodeItem {
  id: string;
  label: string;
  masked_url: string;
  enabled: boolean;
  circuit_open: boolean;
  fail_streak: number;
  cooldown_until: string;
  total_requests: number;
  total_failures: number;
  last_latency_ms: number;
  last_exit_ip: string;
  last_error: string;
  last_checked_at: string;
  created_at: string;
}

export interface EgressReceiptItem {
  id: string;
  task_id: string;
  egress_mode: "direct" | "proxy" | string;
  proxy_id: string;
  masked_endpoint: string;
  exit_ip: string;
  request_count: number;
  first_used_at: string;
  last_used_at: string;
}

export interface WhiteboxAuditResult {
  ok: boolean;
  scanned_files: number;
  routes_count: number;
  routes: Array<{ method: string; path: string; file: string }>;
  sinks_count: number;
  sinks: Array<{
    sink_kind: string;
    dimension: string;
    severity: string;
    description: string;
    file: string;
    line: number;
    snippet: string;
    linked_route: string;
    linked_method: string;
  }>;
  passive_alerts: Array<{ kind: string; label: string; severity: string; count: number; masked_samples: string[]; file?: string }>;
  asset_writeback?: { total_new?: number };
  seeded_intents_count?: number;
  seeded_intents?: Array<{ id: string; title: string; target_url: string; dimension: string; sink_kind: string }>;
}

export interface MCPServerItem {
  id: string;
  name: string;
  transport: "http" | "stdio" | string;
  endpoint: string;
  args: string[];
  header_keys: string[];
  enabled: boolean;
  tools_count: number;
  tools: Array<{ name: string; description?: string; inputSchema?: Record<string, unknown> }>;
  last_status: string;
  last_error: string;
  last_checked_at: string;
  created_at: string;
}

export interface ToolchainDoctorReport {
  ok: boolean;
  total: number;
  installed_count: number;
  missing_count: number;
  readiness_ratio: number;
  categories: Array<{ category: string; installed: number; total: number }>;
  items: Array<{
    id: string;
    name: string;
    kind: "cli" | "python_pkg" | string;
    category: string;
    installed: boolean;
    path: string;
    version: string;
    purpose: string;
  }>;
}

export interface RiddleTask {
  id: string;
  name: string;
  status: string;
  src_type: string;
  track_mode?: TrackMode | string;
  program_profile?: ProgramProfile;
  vuln_types: string[];
  target_source: string;
  engine: string;
  fofa_query: string;
  concurrency: number;
  deepen_cap: number;
  src_rules: string;
  guard_ops: string[];
  manual_targets: string[];
  auth_bindings: Array<Record<string, unknown>>;
  model_config_data: Record<string, unknown>;
  fofa_config?: Record<string, unknown>;
  llm_usage: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  stats?: RiddleTaskStats | null;
  pending_user_review?: number;
  total_targets?: number;
  total_vulns?: number;
  progress?: number | Record<string, unknown>;
  goal_summary?: {
    configured?: boolean;
    total?: number;
    met_count?: number;
    achieved?: number;
    terminal_state?: string;
    summary?: string;
  } | null;
}

export interface AuthBindingInput {
  target?: string;
  username?: string;
  password?: string;
  cookie?: string;
  authorization?: string;
  login_url?: string;
  raw?: string;
  note?: string;
}

export interface CreateRiddleTaskInput {
  name: string;
  src_type: "edusrc" | "enterprise" | string;
  track_mode?: TrackMode | string;
  program_profile?: ProgramProfile;
  vuln_types: string[];
  src_rules?: string;
  guard_ops?: string[];
  target_source: "fofa" | "manual" | "both" | "site" | string;
  engine?: string;
  fofa_query?: string;
  manual_targets?: string[];
  auth_bindings?: AuthBindingInput[];
  fofa_config?: {
    max_pages?: number;
    page_size?: number;
    intent_mode?: string;
    skip_site_recon?: boolean;
  };
  concurrency?: number;
  deepen_cap?: number;
}

export interface ParseTargetsResult {
  total_lines: number;
  valid: number;
  domains: number;
  ips: number;
  with_note: number;
  ignored: string[];
  ignored_total: number;
}

export interface ParseQueryResult {
  looks_like_syntax: boolean;
  token_count: number;
  joins: string[];
  fields: string[];
  keywords: Record<string, string[]>;
  issues: string[];
  summary: string;
  engine_hint: string;
  syntax_mismatch: string;
  field_sheet: Array<Record<string, string>>;
}

export interface ParseAuthBatchResult {
  total_lines: number;
  parsed: number;
  bindings: AuthBindingInput[];
  ignored: string[];
  ignored_total: number;
  by_kind: Record<string, number>;
}

export interface ParseForbiddenOpsResult {
  forbidden: Array<{ id: string; label: string }>;
  count: number;
  labels: string;
  all: Array<{ id: string; label: string }>;
}

export interface RiddleTarget {
  id: string;
  task_id?: string;
  task_name?: string;
  url: string;
  host: string;
  ip: string;
  org: string;
  school: string;
  title: string;
  source?: string;
  status: string;
  verdict: string;
  is_edu?: boolean;
  retry_count: number;
  deepen_count?: number;
  priority_score: number;
  priority_reason: string;
  dead_reason: string;
  last_error: string;
  created_at: string;
  updated_at?: string;
}

export interface HardTargetsStats {
  total: number;
  dead: number;
  skipped: number;
}

export interface HardTargetsResponse {
  items: RiddleTarget[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface KillsweepItem {
  id: string;
  task_id: string;
  origin_finding_id: string;
  origin_title: string;
  product_name: string;
  vuln_type: string;
  vuln_summary: string;
  fofa_query: string;
  fingerprint: string;
  asset_count: number;
  edu_count: number;
  is_killsweep: boolean;
  has_sites: boolean;
  confidence: string;
  verified_url: string;
  verified: boolean;
  affected_table: Array<Record<string, unknown>>;
  notes: string;
  status: string;
  retryable: boolean;
  derived_count: number;
  fail_reason: string;
  created_at: string;
  updated_at: string;
}

export interface RiddleFindingReview {
  verdict: string;
  confidence: string;
  severity_final: string;
  score: number;
  in_scope: boolean;
  is_duplicate: boolean;
  ignore_reasons?: string[];
  downgrade_reasons?: string[];
  reproduced: boolean;
  reviewer_notes?: string;
  deepen_directive?: string;
  user_status: string;
  user_severity?: string | null;
  user_notes?: string;
  user_edits?: Record<string, unknown>;
  submitted: boolean;
  effective_severity: string;
}

export interface RiddleFinding {
  id: string;
  task_id: string;
  target_id: string;
  vuln_type: string;
  title: string;
  severity_claimed: string;
  target_url: string;
  owner: string;
  status: string;
  created_at: string;
  llm_model?: string;
  llm_base_url?: string;
  edu_school?: string | null;
  diff?: {
    score?: number;
    label?: string;
    hints?: string[];
  };
  fusion_evidence?: {
    tier?: string;
    tier_label?: string;
    passed?: boolean;
    reasons?: string[];
  };
  review?: RiddleFindingReview | null;
  description?: string;
  steps?: unknown[];
  poc?: string;
  poc_http?: string;
  raw_request?: string;
  raw_response?: string;
  evidence?: Record<string, unknown>;
  affected_scope?: string;
  kill_chain?: Array<{ method: string; detail: string }>;
  assistant_messages?: Array<{ role: string; content: string }>;
}

export interface RiddleVulnStats {
  total: number;
  submitted: number;
  ready: number;
  by_severity: Record<string, number>;
}

export interface KillsweepEngineStatus {
  name: string;
  display_name: string;
  key_set: boolean;
  base_url: string;
}

export interface KillsweepPreviewResponse {
  finding: {
    id: string;
    task_id: string;
    task_name: string;
    title: string;
    vuln_type: string;
    target_url: string;
    owner: string;
    effective_severity: string;
    user_status: string;
  };
  killsweep: {
    id: string;
    product_name: string;
    fingerprint: string;
    fofa_query: string;
    vuln_summary: string;
    asset_count: number;
    edu_count: number;
    verified: boolean;
  } | null;
  suggested_name: string;
  suggested_query: string;
  query_source: "killsweep" | "suggested" | string;
  default_src_type: string;
  default_engine: string;
  has_configured_engine: boolean;
  engines: KillsweepEngineStatus[];
  defaults: {
    concurrency: number;
    deepen_cap: number;
    max_pages: number;
    page_size: number;
    guard_ops: string[];
  };
}

export interface CreateKillsweepTaskInput {
  engine: string;
  query: string;
  name?: string;
  src_type?: string;
  concurrency?: number;
  deepen_cap?: number;
  max_pages?: number;
  page_size?: number;
  extra_src_rules?: string;
  guard_ops?: string[];
  start_immediately?: boolean;
}

export interface CreateKillsweepTaskResponse {
  ok: boolean;
  started: boolean;
  task: RiddleTask;
}

export interface ChatAgentInfo {
  key: string;
  name: string;
  description: string;
}

export interface ChatModelOption {
  model: string;
  label: string;
}

export interface ChatAgentsResponse {
  agents: ChatAgentInfo[];
  models: ChatModelOption[];
  llm_ready: boolean;
}

export interface ChatMentionItem {
  kind: "finding" | "task" | "target" | "intel";
  id: string;
  label: string;
  description: string;
}

export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  content_type?: string;
}

export interface ChatConversationItem {
  id: string;
  agent_key: string;
  agent_name: string;
  title: string;
  model_override: string;
  pinned: boolean;
  pinned_at: string | null;
  running: boolean;
  message_count: number;
  input_tokens: number;
  output_tokens: number;
  last_preview?: string;
  created_at: string;
  updated_at: string;
}

export interface ChatActivityItem {
  id: number;
  conversation_id: string;
  kind: "user" | "thinking" | "tool_use" | "tool_result" | "assistant" | "result" | "error" | "stopped" | string;
  text: string;
  detail: string;
  has_more_detail?: boolean;
  tool_name?: string;
  attachments?: ChatAttachment[];
  meta?: Record<string, unknown>;
  input_tokens?: number;
  output_tokens?: number;
  created_at: string;
}

export interface ChatMessagesResponse {
  items: ChatActivityItem[];
  cursor: number;
  running: boolean;
  has_more: boolean;
  token_usage: {
    input_tokens: number;
    output_tokens: number;
  };
}

export interface SideQuestionResponse {
  ok: boolean;
  answer: string;
  model: string;
  duration_ms: number;
  input_tokens: number;
  output_tokens: number;
}

export interface AssetScopeRule {
  kind: "domain" | "ip" | "cidr" | "icp" | "keyword" | string;
  value: string;
}

export interface AssetCompanyItem {
  id: string;
  name: string;
  nkey: string;
  scope_rules: AssetScopeRule[];
  notes: string;
  asset_count: number;
  created_at: string;
  updated_at: string;
}

export interface GlobalAssetItem {
  id: string;
  asset_type: "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | string;
  dedup_key: string;
  value: string;
  company_id: string | null;
  company_name: string;
  company_source: string;
  root_domain: string;
  host: string;
  ip: string;
  c_segment: string;
  port: number;
  protocol: string;
  status_code: number;
  title: string;
  technologies: string[];
  open_ports: number[];
  bound_domains: string[];
  method: string;
  params: string[];
  source: string;
  task_ids: string[];
  first_seen: string;
  last_seen: string;
}

export interface AssetsOverviewResponse {
  counts: Record<string, number>;
  total_assets: number;
  running_jobs: number;
  engines: Array<{ name: string; display_name: string; key_set: boolean }>;
  llm_ready?: boolean;
}

export interface AICollectPlan {
  task_name: string;
  summary: string;
  company_name: string;
  scope_rules: AssetScopeRule[];
  seeds: string[];
  recommended_engine: string;
  queries: string[];
  steps: string[];
  reasoning: string;
}

export interface AICollectTraceItem {
  ts: string;
  kind: "thinking" | "tool_use" | "tool_result" | "summary" | "error" | string;
  title: string;
  detail: string;
  tool_name?: string;
  duration_ms?: number;
}

export interface DualGraphNode {
  id: string;
  graph: "asset" | "exploration" | string;
  kind: string;
  label: string;
  ref_id: string;
  payload: Record<string, unknown>;
}

export interface DualGraphEdge {
  id: string;
  kind: string;
  src: string;
  dst: string;
}

export interface DualGraphResponse {
  task_id: string;
  nodes: DualGraphNode[];
  edges: DualGraphEdge[];
  coverage: {
    asset_nodes: number;
    exploration_nodes: number;
    edges: number;
    anchored_assets: number;
    ratio: number;
    by_kind: Record<string, number>;
  };
}

export interface AssetCollectJobItem {
  id: string;
  name: string;
  mode?: "ai" | "manual" | string;
  prompt?: string;
  seeds: string[];
  company_id: string | null;
  company_name: string;
  sources: string[];
  engine: string;
  engine_query: string;
  max_pages: number;
  status: "running" | "done" | "failed" | "stopped" | string;
  running: boolean;
  stats: Record<string, number>;
  logs: Array<{ ts: string; message: string }>;
  ai_plan?: Partial<AICollectPlan>;
  ai_trace?: AICollectTraceItem[];
  ai_summary?: string;
  error: string;
  created_at: string;
  finished_at: string | null;
}

export interface IntelStats {
  total: number;
  by_kind: Record<string, number>;
  verified: number;
  reused: number;
}

export interface IntelItem {
  id: string;
  kind: string;
  match_key: string;
  payload: Record<string, unknown>;
  summary: string;
  source_host: string;
  source_task_id: string;
  confidence: string;
  hit_count: number;
  utility_score: number;
  injected_count: number;
  converted_count: number;
  rejected_count: number;
  first_seen: string;
  last_seen: string;
}

export interface FusionConfigState {
  evidence_gate_hard: boolean;
  scope_guard_hard: boolean;
  goal_gate_enabled: boolean;
  skill_index_enabled: boolean;
  role_routing_enabled: boolean;
  intel_sync_enabled: boolean;
  traffic_enabled: boolean;
  graphs_enabled: boolean;
  report_enabled: boolean;
  intel_lookback_days: number;
  intel_sync_interval_hours: number;
  intel_fastlane_cvss: number;
  intel_timeout: number;
  nvd_api_key_set?: boolean;
  role_models?: Record<string, string>;
}

export interface FusionStatusResponse {
  config: FusionConfigState;
  goal_count: number;
  intel_feed_count: number;
  role_routing: Record<string, unknown>;
  modules: Array<{ id: string; name: string; desc: string }>;
}

export interface InterceptItem {
  id: string;
  task_id: string;
  src_type: string;
  tool: string;
  command: string;
  verdict: "deny" | "ask" | "judge" | "allow" | string;
  status: string;
  rule?: string;
  reason?: string;
  note?: string;
  created_at: string;
  decided_at?: string;
}

export interface CveFeedItem {
  cve_id: string;
  cvss: number;
  kev: boolean;
  products: string[];
  match_key: string;
  summary: string;
  last_seen: string;
}

export interface RiddleSettingsResponse {
  llm: {
    mode: string;
    base_url: string;
    model: string;
    models: string[];
    temperature: number;
    protocol: string;
    api_key: string;
    api_key_set: boolean;
    provider_count: number;
    providers: Array<Record<string, unknown>>;
    health?: Record<string, unknown>;
  };
  fofa: {
    base_url: string;
    max_pages: number;
    page_size: number;
    default_intent_mode: string;
    key: string;
    key_set: boolean;
  };
  engines: Record<
    string,
    {
      display_name: string;
      key: string;
      key_set: boolean;
      key_backup: string;
      key_backup_set: boolean;
      key_backup2: string;
      key_backup2_set: boolean;
      base_url: string;
    }
  >;
  defaults: {
    concurrency: number;
    deepen_cap: number;
    skip_score_threshold: number;
    worker_prompt_version: string;
    engine: string;
    fusion: FusionConfigState;
  };
  available_engines: Array<{ name: string; display_name: string; default_base_url?: string }>;
  auth: {
    full_token: string;
    full_token_set: boolean;
    read_token: string;
    read_token_set: boolean;
    observer_token: string;
    observer_token_set: boolean;
    env_full: boolean;
    env_read: boolean;
    env_observer: boolean;
  };
  updated_at?: string | null;
}

// ============================================================================
// API Client
// ============================================================================

export const riddleApi = {
  // Tasks
  listTasks: () => riddleFetch<RiddleTask[]>("/tasks"),
  getTask: (id: string) => riddleFetch<RiddleTask>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (body: CreateRiddleTaskInput) =>
    riddleFetch<RiddleTask>("/tasks", { method: "POST", body: JSON.stringify(body) }),
  updateTask: (id: string, body: Partial<CreateRiddleTaskInput>) =>
    riddleFetch<RiddleTask>(`/tasks/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) }),
  startTask: (id: string) => riddleFetch<RiddleTask>(`/tasks/${encodeURIComponent(id)}/start`, { method: "POST" }),
  pauseTask: (id: string) => riddleFetch<RiddleTask>(`/tasks/${encodeURIComponent(id)}/pause`, { method: "POST" }),
  stopTask: (id: string) => riddleFetch<RiddleTask>(`/tasks/${encodeURIComponent(id)}/stop`, { method: "POST" }),
  deleteTask: (id: string) => riddleFetch<void>(`/tasks/${encodeURIComponent(id)}`, { method: "DELETE" }),
  getTaskBoard: (id: string, verbose = false) =>
    riddleFetch<Record<string, unknown>>(`/tasks/${encodeURIComponent(id)}/board${verbose ? "?verbose=true" : ""}`),
  getTaskTargets: (id: string, status?: string, limit = 200) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (status && status !== "all") qs.set("status", status);
    return riddleFetch<RiddleTarget[]>(`/tasks/${encodeURIComponent(id)}/targets?${qs.toString()}`);
  },
  skipTaskTarget: (taskId: string, targetId: string) =>
    riddleFetch<{ ok: boolean }>(`/tasks/${encodeURIComponent(taskId)}/targets/${encodeURIComponent(targetId)}/skip`, {
      method: "POST",
    }),
  injectTargetDirective: (taskId: string, targetId: string, directive: string) =>
    riddleFetch<{ ok: boolean; queued?: number }>(
      `/tasks/${encodeURIComponent(taskId)}/targets/${encodeURIComponent(targetId)}/directive`,
      { method: "POST", body: JSON.stringify({ directive }) },
    ),
  getTargetTrace: (taskId: string, targetId: string, limit = 200) =>
    riddleFetch<{ target?: Record<string, unknown>; events?: Array<Record<string, unknown>> }>(
      `/tasks/${encodeURIComponent(taskId)}/targets/${encodeURIComponent(targetId)}/trace?limit=${limit}`,
    ),
  cancelEscalation: (taskId: string, findingId: string) =>
    riddleFetch<{ ok: boolean }>(
      `/tasks/${encodeURIComponent(taskId)}/escalations/${encodeURIComponent(findingId)}/cancel`,
      { method: "POST" },
    ),
  // P0: Multi-Role Credential Vault & Dual-Track Intent Frontier
  listTaskCredentials: (taskId: string) =>
    riddleFetch<TaskCredentialItem[]>(`/tasks/${encodeURIComponent(taskId)}/credentials`),
  createTaskCredential: (taskId: string, body: CreateTaskCredentialInput) =>
    riddleFetch<TaskCredentialItem>(`/tasks/${encodeURIComponent(taskId)}/credentials`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  resetTaskCredentialBreaker: (taskId: string, credId: string) =>
    riddleFetch<TaskCredentialItem>(
      `/tasks/${encodeURIComponent(taskId)}/credentials/${encodeURIComponent(credId)}/reset-breaker`,
      { method: "POST" },
    ),
  deleteTaskCredential: (taskId: string, credId: string) =>
    riddleFetch<void>(`/tasks/${encodeURIComponent(taskId)}/credentials/${encodeURIComponent(credId)}`, {
      method: "DELETE",
    }),
  listTaskIntents: (taskId: string) =>
    riddleFetch<TaskIntentsResponse>(`/tasks/${encodeURIComponent(taskId)}/intents`),
  createTaskIntent: (
    taskId: string,
    body: {
      target_url: string;
      dimension: string;
      title: string;
      hypothesis?: string;
      directive?: string;
      priority?: number;
    },
  ) =>
    riddleFetch<ExplorationIntentItem>(`/tasks/${encodeURIComponent(taskId)}/intents`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  controlTaskIntent: (taskId: string, intentId: string, action: "pause" | "resume" | "cancel" | "reopen") =>
    riddleFetch<{ ok: boolean; intent_id: string; state: string }>(
      `/tasks/${encodeURIComponent(taskId)}/intents/${encodeURIComponent(intentId)}/control`,
      { method: "POST", body: JSON.stringify({ action }) },
    ),
  triggerTaskPlanner: (taskId: string) =>
    riddleFetch<{ ok: boolean; added: number; coverage_matrix: TaskIntentsResponse["coverage_matrix"] }>(
      `/tasks/${encodeURIComponent(taskId)}/planner/trigger`,
      { method: "POST" },
    ),
  // P1: Background Jobs, OOB Callback Verifier, OpenAPI/SourceMap & MiniProgram Auditors
  listBackgroundJobs: (taskId = "") =>
    riddleFetch<{ items: BackgroundJobItem[]; count: number }>(
      `/p1/jobs${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`,
    ),
  getBackgroundJobOutput: (jobId: string, offset = 0, maxChars = 12000) =>
    riddleFetch<BackgroundJobItem & { ok: boolean; stdout: string; next_offset: number; eof: boolean }>(
      `/p1/jobs/${encodeURIComponent(jobId)}/output?offset=${offset}&max_chars=${maxChars}`,
    ),
  stopBackgroundJob: (jobId: string) =>
    riddleFetch<{ ok: boolean; state: string }>(`/p1/jobs/${encodeURIComponent(jobId)}/stop`, {
      method: "POST",
    }),
  createOOBToken: (taskId: string, label = "") =>
    riddleFetch<{ ok: boolean; token: string; callback_url: string }>(
      "/p1/oob/tokens",
      { method: "POST", body: JSON.stringify({ task_id: taskId, label }) },
    ),
  listOOBInteractions: (params: { taskId?: string; token?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.taskId) qs.set("task_id", params.taskId);
    if (params.token) qs.set("token", params.token);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{
      ok: boolean;
      hit: boolean;
      interaction_count: number;
      interactions: OOBInteractionItem[];
      tokens: OOBTokenItem[];
    }>(`/p1/oob/interactions?${qs.toString()}`);
  },
  auditContracts: (body: { url?: string; spec_text?: string; task_id?: string }) =>
    riddleFetch<ContractAuditResult>("/p1/contracts/audit", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  auditMiniProgram: (formData: FormData) =>
    riddleFetch<MiniProgramAuditResult>("/p1/miniprogram/audit", {
      method: "POST",
      body: formData,
    }),
  // P2: Proxy Pool, Egress Receipts, Whitebox Hybrid Audit, MCP Client & Toolchain Doctor
  getProxies: () =>
    riddleFetch<{ settings: ProxyPoolSettings; items: ProxyNodeItem[] }>("/p2/proxies"),
  saveProxySettings: (body: Partial<ProxyPoolSettings>) =>
    riddleFetch<{ ok: boolean; settings: ProxyPoolSettings }>("/p2/proxies/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  importProxies: (body: { raw_text: string; default_scheme?: string; label_prefix?: string }) =>
    riddleFetch<{ ok: boolean; added: number; skipped: number }>("/p2/proxies/import", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  probeProxy: (proxyId: string) =>
    riddleFetch<{ ok: boolean; latency_ms: number; exit_ip?: string; error?: string }>(
      `/p2/proxies/${encodeURIComponent(proxyId)}/probe`,
      { method: "POST" },
    ),
  manageProxy: (proxyId: string, action: "enable" | "disable" | "reset_breaker" | "delete") =>
    riddleFetch<{ ok: boolean }>(`/p2/proxies/${encodeURIComponent(proxyId)}/action`, {
      method: "POST",
      body: JSON.stringify({ action }),
    }),
  getTaskEgressReceipts: (taskId: string) =>
    riddleFetch<{ task_id: string; items: EgressReceiptItem[] }>(
      `/p2/egress/${encodeURIComponent(taskId)}`,
    ),
  auditWhitebox: (formData: FormData) =>
    riddleFetch<WhiteboxAuditResult>("/p2/whitebox/audit", {
      method: "POST",
      body: formData,
    }),
  listMCPServers: () =>
    riddleFetch<{ items: MCPServerItem[] }>("/p2/mcp/servers"),
  createMCPServer: (body: {
    name: string;
    transport: string;
    endpoint: string;
    args?: string[];
    headers?: Record<string, string>;
  }) =>
    riddleFetch<{ ok: boolean; server: MCPServerItem }>("/p2/mcp/servers", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  probeMCPServer: (serverId: string) =>
    riddleFetch<{ ok: boolean; server?: MCPServerItem; error?: string }>(
      `/p2/mcp/servers/${encodeURIComponent(serverId)}/probe`,
      { method: "POST" },
    ),
  deleteMCPServer: (serverId: string) =>
    riddleFetch<void>(`/p2/mcp/servers/${encodeURIComponent(serverId)}`, {
      method: "DELETE",
    }),
  getToolchainDoctor: (refresh = false) =>
    riddleFetch<ToolchainDoctorReport>(`/p2/toolchain/doctor${refresh ? "?refresh=true" : ""}`),
  checkServiceAuth: (body: { host: string; service: string; port?: number }) =>
    riddleFetch<Record<string, unknown>>("/p2/protocols/check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  downloadTaskReportsExport: (taskId: string, format: "md" | "edusrc" = "md") =>
    downloadWithAuth(
      `/tasks/${encodeURIComponent(taskId)}/reports-export?format=${format}`,
      `riddle-reports-${taskId.slice(0, 8)}.${format === "edusrc" ? "json" : "md"}`,
    ),
  getFusionGraph: (taskId: string) =>
    riddleFetch<{
      task_id: string;
      nodes: Array<{ id: string; graph: string; kind: string; label: string; ref_id?: string; payload?: Record<string, unknown> }>;
      edges: Array<{ id: string; kind: string; src: string; dst: string }>;
      coverage: Record<string, unknown>;
    }>(`/fusion/graphs/${encodeURIComponent(taskId)}`),
  rebuildFusionGraph: (taskId: string) =>
    riddleFetch<Record<string, unknown>>(`/fusion/graphs/${encodeURIComponent(taskId)}/rebuild`, { method: "POST" }),
  listFindingVersions: (findingId: string) =>
    riddleFetch<
      Array<{
        version: number;
        source: string;
        note: string;
        created_at: string;
        snapshot: Record<string, unknown>;
      }>
    >(`/findings/${encodeURIComponent(findingId)}/versions`),
  restoreFindingVersion: (findingId: string, version: number, note = "") =>
    riddleFetch<{ ok: boolean; version: number; note: string }>(
      `/findings/${encodeURIComponent(findingId)}/versions/${version}/restore`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),
  askFindingAssistant: (findingId: string, message: string) =>
    riddleFetch<{
      answer: string;
      tool_logs: Array<Record<string, unknown>>;
      messages: Array<{ role: string; content: string }>;
    }>(`/findings/${encodeURIComponent(findingId)}/assistant`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  parseTargets: (text: string) =>
    riddleFetch<ParseTargetsResult>("/tasks/parse-targets", {
      method: "POST",
      body: JSON.stringify({ text }),
    }),
  parseQuery: (engine: string, query: string, src_type: string, intent_mode = "") =>
    riddleFetch<ParseQueryResult>("/tasks/parse-query", {
      method: "POST",
      body: JSON.stringify({ engine, query, src_type, intent_mode }),
    }),
  parseAuthBatch: (text: string) =>
    riddleFetch<ParseAuthBatchResult>("/tasks/parse-auth-batch", {
      method: "POST",
      body: JSON.stringify({ text }),
    }),
  parseForbiddenOps: (text: string) =>
    riddleFetch<ParseForbiddenOpsResult>("/tasks/parse-forbidden-ops", {
      method: "POST",
      body: JSON.stringify({ text }),
    }),

  // Hard Targets
  getHardTargetsStats: () => riddleFetch<HardTargetsStats>("/tasks/hard-targets/stats"),
  listHardTargets: (params: { status?: string; q?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.status && params.status !== "all") qs.set("status", params.status);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset) qs.set("offset", String(params.offset));
    return riddleFetch<HardTargetsResponse>(`/tasks/hard-targets?${qs.toString()}`);
  },
  reviveHardTargets: (body: {
    target_ids?: string[];
    status?: string;
    q?: string;
    limit?: number;
    inject_latest_intel?: boolean;
  }) => riddleFetch<Record<string, unknown>>("/tasks/hard-targets/revive", { method: "POST", body: JSON.stringify(body) }),

  // Vulns & Findings & Killsweep
  getVulnStats: () => riddleFetch<RiddleVulnStats>("/vulns/stats"),
  getKillsweepPreview: (findingId: string) =>
    riddleFetch<KillsweepPreviewResponse>(`/vulns/${encodeURIComponent(findingId)}/killsweep-preview`),
  createKillsweepTask: (findingId: string, body: CreateKillsweepTaskInput) =>
    riddleFetch<CreateKillsweepTaskResponse>(`/vulns/${encodeURIComponent(findingId)}/killsweep-task`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listVulns: (params: { submitted?: "all" | "yes" | "no"; severity?: string; q?: string; sort?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.submitted) qs.set("submitted", params.submitted);
    if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
    if (params.q) qs.set("q", params.q);
    if (params.sort) qs.set("sort", params.sort);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ items: Array<Record<string, unknown>>; total: number }>(`/vulns?${qs.toString()}`);
  },
  listTaskFindings: (taskId: string, params: { status?: string; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.status && params.status !== "all") qs.set("status", params.status);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ items?: RiddleFinding[] } | RiddleFinding[]>(
      `/tasks/${encodeURIComponent(taskId)}/findings?${qs.toString()}`,
    );
  },
  listTaskResults: (taskId: string, params: { q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ items?: RiddleFinding[] } | RiddleFinding[]>(
      `/tasks/${encodeURIComponent(taskId)}/results?${qs.toString()}`,
    );
  },
  getFinding: (id: string) => riddleFetch<RiddleFinding>(`/findings/${encodeURIComponent(id)}`),
  reviewFinding: (
    findingId: string,
    body: {
      user_status?: "passed" | "rejected" | "pending";
      user_severity?: string;
      user_notes?: string;
      submitted?: boolean;
      user_edits?: Record<string, unknown>;
    },
  ) =>
    riddleFetch<{ ok: boolean; killsweep_triggered?: boolean; killsweep_skipped_reason?: string }>(
      `/results/${encodeURIComponent(findingId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),
  deepenFinding: (findingId: string, directive: string) =>
    riddleFetch<{ ok: boolean; message?: string }>(`/results/${encodeURIComponent(findingId)}/deepen`, {
      method: "POST",
      body: JSON.stringify({ directive }),
    }),
  distillFindingToKb: (findingId: string) =>
    riddleFetch<Record<string, unknown>>(`/intel/knowledge/distill/${encodeURIComponent(findingId)}`, {
      method: "POST",
    }),
  listKillsweeps: (taskId: string, params: { only_hits?: boolean; include_invalid?: boolean; q?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.only_hits) qs.set("only_hits", "true");
    if (params.include_invalid) qs.set("include_invalid", "true");
    if (params.q) qs.set("q", params.q);
    return riddleFetch<KillsweepItem[]>(`/tasks/${encodeURIComponent(taskId)}/killsweeps?${qs.toString()}`);
  },
  retryKillsweep: (taskId: string, killsweepId: string) =>
    riddleFetch<{ ok: boolean; status: string }>(
      `/tasks/${encodeURIComponent(taskId)}/killsweeps/${encodeURIComponent(killsweepId)}/retry`,
      { method: "POST" },
    ),
  enqueueKillsweep: (taskId: string, killsweepId: string, count = 3) =>
    riddleFetch<{ ok: boolean; enqueued?: number }>(
      `/tasks/${encodeURIComponent(taskId)}/killsweeps/${encodeURIComponent(killsweepId)}/enqueue`,
      { method: "POST", body: JSON.stringify({ count }) },
    ),
  invalidateKillsweep: (taskId: string, killsweepId: string, reason = "人工标记无效") =>
    riddleFetch<{ ok: boolean }>(
      `/tasks/${encodeURIComponent(taskId)}/killsweeps/${encodeURIComponent(killsweepId)}/invalidate`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  // Intel & Knowledge
  getIntelStats: () => riddleFetch<IntelStats>("/intel/stats"),
  listIntel: (params: { kind?: string; confidence?: string; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.kind) qs.set("kind", params.kind);
    if (params.confidence) qs.set("confidence", params.confidence);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<IntelItem[]>(`/intel?${qs.toString()}`);
  },
  previewCurateIntel: (limit = 1000) => riddleFetch<Record<string, unknown>>(`/intel/curate?limit=${limit}`),
  applyCurateIntel: (limit = 1000) =>
    riddleFetch<Record<string, unknown>>(`/intel/curate?limit=${limit}`, { method: "POST" }),
  deleteIntel: (id: string) => riddleFetch<{ ok: boolean }>(`/intel/${encodeURIComponent(id)}`, { method: "DELETE" }),
  clearIntel: (kind = "all") =>
    riddleFetch<{ ok: boolean; deleted?: number }>(`/intel?kind=${encodeURIComponent(kind)}`, { method: "DELETE" }),

  // Fusion Governance, Goals, CVE, Retests & Reports
  getFusionStatus: () => riddleFetch<FusionStatusResponse>("/fusion/status"),
  getFusionConfig: () => riddleFetch<{ config: FusionConfigState; source: string }>("/fusion/config"),
  putFusionConfig: (config: Partial<FusionConfigState>) =>
    riddleFetch<{ ok: boolean; config: FusionConfigState }>("/fusion/config", {
      method: "PUT",
      body: JSON.stringify({ config }),
    }),
  getSkillIndex: () =>
    riddleFetch<{ count: number; entries: Array<Record<string, unknown>>; block: string }>("/fusion/skill-index"),
  getGoals: (taskId: string) =>
    riddleFetch<{ task_id: string; goals: Array<Record<string, unknown>> }>(`/fusion/goals/${encodeURIComponent(taskId)}`),
  saveGoals: (taskId: string, goals: Array<Record<string, unknown>>) =>
    riddleFetch<{ ok: boolean; saved: number }>(`/fusion/goals/${encodeURIComponent(taskId)}`, {
      method: "PUT",
      body: JSON.stringify({ goals }),
    }),
  suggestGoals: (body: {
    task_id?: string;
    name?: string;
    src_type?: string;
    vuln_types?: string[];
    targets?: unknown[];
    fofa_query?: string;
  }) =>
    riddleFetch<{ goals: Array<Record<string, unknown>>; count: number }>("/fusion/goals/suggest", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkEvidence: (finding: Record<string, unknown>) =>
    riddleFetch<Record<string, unknown>>("/fusion/evidence/check", {
      method: "POST",
      body: JSON.stringify({ finding }),
    }),
  checkScope: (target: Record<string, unknown>, scope: Record<string, unknown>) =>
    riddleFetch<Record<string, unknown>>("/fusion/scope/check", {
      method: "POST",
      body: JSON.stringify({ target, scope }),
    }),
  checkIntercept: (body: {
    command: string;
    tool?: string;
    cwd?: string;
    src_type?: string;
    task_id?: string;
    forbidden_ops?: string[];
    record?: boolean;
  }) =>
    riddleFetch<Record<string, unknown>>("/fusion/intercept/check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listIntercepts: (params: { task_id?: string; status?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.task_id) qs.set("task_id", params.task_id);
    if (params.status && params.status !== "all") qs.set("status", params.status);
    return riddleFetch<{ total: number; items: InterceptItem[] }>(`/fusion/intercept/list?${qs.toString()}`);
  },
  decideIntercept: (itemId: string, decision: "approved" | "rejected" | string, note = "") =>
    riddleFetch<{ ok: boolean; item: InterceptItem }>(`/fusion/intercept/decide/${encodeURIComponent(itemId)}`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
  getRecentCves: (limit = 50) => riddleFetch<{ items: CveFeedItem[] }>(`/fusion/intel/recent?limit=${limit}`),
  syncCves: () => riddleFetch<Record<string, unknown>>("/fusion/intel/sync", { method: "POST" }),
  matchCveTechnologies: (technologies: string[], include_unaffected = false) =>
    riddleFetch<{ count: number; hints: Array<Record<string, unknown>> }>("/fusion/intel/match", {
      method: "POST",
      body: JSON.stringify({ technologies, include_unaffected }),
    }),
  listRetests: (findingId: string) =>
    riddleFetch<{ finding_id: string; retests: Array<Record<string, unknown>>; summary: Record<string, unknown> }>(
      `/fusion/retests/${encodeURIComponent(findingId)}`,
    ),
  createRetest: (
    findingId: string,
    body: { mode?: "manual" | "http_probe"; status?: string; url?: string; method?: string; match_text?: string; notes?: string },
  ) =>
    riddleFetch<{ ok: boolean; retests: Array<Record<string, unknown>> }>(
      `/fusion/retests/${encodeURIComponent(findingId)}`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  downloadDocxReport: (findingId: string, title?: string) =>
    downloadWithAuth(
      `/fusion/report/docx/${encodeURIComponent(findingId)}`,
      `${(title || findingId).slice(0, 32)}.docx`,
    ),
  downloadFindingExport: (findingId: string, format: "md" | "json" | "html" | "docx") =>
    downloadWithAuth(`/findings/${encodeURIComponent(findingId)}/export?format=${format}`, `${findingId}.${format}`),

  // Knowledge Base
  listKnowledge: (params: { category?: string; q?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.category && params.category !== "all") qs.set("category", params.category);
    if (params.q) qs.set("q", params.q);
    return riddleFetch<Array<Record<string, unknown>>>(`/intel/knowledge?${qs.toString()}`);
  },
  getKnowledge: (id: string) => riddleFetch<Record<string, unknown>>(`/intel/knowledge/${encodeURIComponent(id)}`),
  syncKnowledge: () => riddleFetch<Record<string, unknown>>("/intel/knowledge/sync", { method: "POST" }),
  createKnowledge: (payload: { title: string; category?: string; keyword?: string; content: string; enabled?: boolean }) =>
    riddleFetch<Record<string, unknown>>("/intel/knowledge", { method: "POST", body: JSON.stringify(payload) }),
  updateKnowledge: (
    id: string,
    payload: { title?: string; category?: string; keyword?: string; content?: string; enabled?: boolean },
  ) =>
    riddleFetch<Record<string, unknown>>(`/intel/knowledge/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  // Fusion Traffic Ledger
  discoverTrafficDirs: () => riddleFetch<{ dirs: string[] }>("/fusion/traffic/discover"),
  importTraffic: (task_id: string, work_dir = "") =>
    riddleFetch<{ ok: boolean; scanned_dirs: string[]; scanned_rows: number; unique_rows: number; imported: number }>(
      "/fusion/traffic/import",
      { method: "POST", body: JSON.stringify({ task_id, work_dir }) },
    ),
  listFusionTraffic: (taskId: string, limit = 200) =>
    riddleFetch<{
      items: Array<{
        id: string;
        role: string;
        method: string;
        url: string;
        status_code: number;
        request_head: string;
        response_head: string;
        body_sha256: string;
        finding_id: string;
        created_at: string;
      }>;
      count: number;
      grouped: Record<string, unknown[]>;
    }>(`/fusion/traffic/${encodeURIComponent(taskId)}?limit=${limit}`),
  bindFusionTraffic: (finding_id: string, traffic_ids: string[], role = "proof") =>
    riddleFetch<{ ok: boolean; updated: number; role: string }>("/fusion/traffic/bind", {
      method: "POST",
      body: JSON.stringify({ finding_id, traffic_ids, role }),
    }),

  // Settings, LLM Studio, Workdir, Backup & Runtime Logs
  getSettings: () => riddleFetch<RiddleSettingsResponse>("/settings"),
  putSettings: (payload: Record<string, unknown>) =>
    riddleFetch<Record<string, unknown>>("/settings", { method: "PUT", body: JSON.stringify(payload) }),
  getLlmPresets: () => riddleFetch<{ presets: Array<Record<string, unknown>> }>("/settings/llm-presets"),
  probeLlmModels: (body: { base_url?: string; api_key?: string; protocol?: string; key_ref?: string; model?: string }) =>
    riddleFetch<{ ok?: boolean; models?: string[]; error?: string }>("/settings/models", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  recommendTemperature: (model: string, role = "hunt") =>
    riddleFetch<{ temperature?: number; reason?: string; range?: number[] }>("/settings/temperature-recommend", {
      method: "POST",
      body: JSON.stringify({ model, role }),
    }),
  testLlm: (body: {
    base_url?: string;
    api_key?: string;
    key_ref?: string;
    model?: string;
    protocol?: string;
    temperature?: number;
    providers?: Array<Record<string, unknown>>;
  }) =>
    riddleFetch<Record<string, unknown>>("/settings/test-llm", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getProviderHealth: () => riddleFetch<Record<string, unknown>>("/settings/provider-health"),
  getHealthOverview: () => riddleFetch<Record<string, unknown>>("/settings/health-overview"),
  testEngine: (engine: string, key?: string, base_url?: string) =>
    riddleFetch<{ ok: boolean; engine: string; latency_ms?: number; size?: number; error?: string }>(
      "/settings/test-engine",
      { method: "POST", body: JSON.stringify({ engine, key: key || undefined, base_url: base_url || undefined }) },
    ),
  getWorkdirStats: () => riddleFetch<Record<string, unknown>>("/settings/workdir/stats"),
  cleanupWorkdir: (retention_days?: number, dry_run = true) => {
    const qs = new URLSearchParams({ dry_run: String(dry_run) });
    if (typeof retention_days === "number") qs.set("retention_days", String(retention_days));
    return riddleFetch<Record<string, unknown>>(`/settings/workdir/cleanup?${qs.toString()}`, { method: "POST" });
  },
  getBackupStatus: () => riddleFetch<Record<string, unknown>>("/backup/status"),
  createSnapshot: () => riddleFetch<Record<string, unknown>>("/backup/snapshot", { method: "POST" }),
  exportBackup: async (includeWork = false) => {
    const qs = `?include_work=${includeWork ? "true" : "false"}`;
    const headers = buildAuthHeaders();
    const res = await fetch(`/api/backup/export${qs}`, { method: "POST", headers, credentials: "include" });
    if (res.status === 401) {
      handleUnauthorized();
      throw new RiddleApiError(401, "未授权或访问令牌已失效");
    }
    if (!res.ok) throw new RiddleApiError(res.status, await res.text());
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `riddle-backup-${includeWork ? "full" : "db"}.tar.gz`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  },
  downloadSnapshot: (name: string) => downloadWithAuth(`/backup/snapshots/${encodeURIComponent(name)}`, name),
  restoreBackup: (file: File, includeWork = false, restart = true) => {
    const form = new FormData();
    form.append("file", file);
    const qs = `?include_work=${includeWork ? "true" : "false"}&restart=${restart ? "true" : "false"}`;
    return riddleFetch<Record<string, unknown>>(`/backup/restore${qs}`, { method: "POST", body: form });
  },
  // Notify Alerts
  getNotifyConfig: () =>
    riddleFetch<{
      config: {
        enabled: boolean;
        channel: string;
        webhook_url: string;
        webhook_url_set: boolean;
        signing_secret?: string;
        signing_secret_set?: boolean;
        telegram_bot_token: string;
        telegram_bot_token_set: boolean;
        telegram_chat_id: string;
        console_base_url: string;
        min_severity: string;
        on_finding_accepted: boolean;
        on_intercept_pending: boolean;
        on_task_done: boolean;
      };
      channels: string[];
    }>("/notify/config"),
  putNotifyConfig: (payload: Record<string, unknown>) =>
    riddleFetch<{ ok: boolean; config: Record<string, unknown> }>("/notify/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testNotify: (payload?: Record<string, unknown>) =>
    riddleFetch<{ ok: boolean; status_code?: number; latency_ms?: number; error?: string }>("/notify/test", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
  getNotifyHistory: (limit = 30) =>
    riddleFetch<{ items: Array<Record<string, unknown>> }>(`/notify/history?limit=${limit}`),
  taskStreamWsUrl: (taskId: string) => {
    if (typeof window === "undefined") return "";
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const token = auth.getToken();
    const qs = token && !token.endsWith(".local") ? `?token=${encodeURIComponent(token)}` : "";
    return `${proto}//${window.location.host}/api/tasks/${encodeURIComponent(taskId)}/stream${qs}`;
  },

  getRuntimeLogStats: () => riddleFetch<{ total: number; errors: number; warns: number; by_agent: Record<string, number> }>("/runtime-logs/stats"),
  listRuntimeLogs: (params: { level?: string; agent?: string; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.level && params.level !== "all") qs.set("level", params.level);
    if (params.agent && params.agent !== "all") qs.set("agent", params.agent);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ items: Array<Record<string, unknown>>; total: number }>(`/runtime-logs?${qs.toString()}`);
  },

  // Chat Conversations & Side Questions
  listChatAgents: () => riddleFetch<ChatAgentsResponse>("/chat/agents"),
  searchChatMentions: (params: { kind?: string; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.kind) qs.set("kind", params.kind);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ items: ChatMentionItem[] }>(`/chat/mentions?${qs.toString()}`);
  },
  listChatConversations: () =>
    riddleFetch<{ conversations: ChatConversationItem[] }>("/chat/conversations"),
  createChatConversation: (body: { agent_key: string; title?: string; model_override?: string }) =>
    riddleFetch<ChatConversationItem>("/chat/conversations", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateChatConversation: (
    convId: string,
    body: { title?: string; pinned?: boolean; model_override?: string },
  ) =>
    riddleFetch<ChatConversationItem>(`/chat/conversations/${encodeURIComponent(convId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteChatConversation: (convId: string) =>
    riddleFetch<{ ok: boolean; deleted: string }>(`/chat/conversations/${encodeURIComponent(convId)}`, {
      method: "DELETE",
    }),
  batchDeleteChatConversations: (ids: string[]) =>
    riddleFetch<{ items: Array<{ id: string; ok: boolean; error?: string }> }>("/chat/conversations/batch-delete", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  listChatMessages: (convId: string, params: { since?: number; before?: number; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.since !== undefined) qs.set("since", String(params.since));
    if (params.before !== undefined) qs.set("before", String(params.before));
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    const qstr = qs.toString();
    return riddleFetch<ChatMessagesResponse>(
      `/chat/conversations/${encodeURIComponent(convId)}/messages${qstr ? `?${qstr}` : ""}`,
    );
  },
  getChatMessageDetail: (convId: string, seq: number) =>
    riddleFetch<{ detail: string }>(`/chat/conversations/${encodeURIComponent(convId)}/messages/${seq}/detail`),
  uploadChatFile: (convId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return riddleFetch<ChatAttachment>(`/chat/conversations/${encodeURIComponent(convId)}/uploads`, {
      method: "POST",
      body: form,
    });
  },
  sendChatMessage: (convId: string, body: { message: string; attachments?: ChatAttachment[] }) =>
    riddleFetch<{
      ok: boolean;
      running: boolean;
      user_activity: ChatActivityItem;
      conversation: ChatConversationItem;
    }>(`/chat/conversations/${encodeURIComponent(convId)}/messages`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  stopChatConversation: (convId: string) =>
    riddleFetch<{ ok: boolean; status: string }>(`/chat/conversations/${encodeURIComponent(convId)}/stop`, {
      method: "POST",
    }),
  askChatSideQuestion: (convId: string, question: string) =>
    riddleFetch<SideQuestionResponse>(`/chat/conversations/${encodeURIComponent(convId)}/side-question`, {
      method: "POST",
      body: JSON.stringify({ question }),
    }),

  // Global Dual-Graph Assets & Auto-Collection
  getAssetsOverview: () => riddleFetch<AssetsOverviewResponse>("/assets/overview"),
  listGlobalAssets: (params: { asset_type?: string; company_id?: string; q?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.asset_type && params.asset_type !== "all") qs.set("asset_type", params.asset_type);
    if (params.company_id && params.company_id !== "all") qs.set("company_id", params.company_id);
    if (params.q) qs.set("q", params.q);
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset) qs.set("offset", String(params.offset));
    return riddleFetch<{ items: GlobalAssetItem[]; total: number; has_more: boolean }>(`/assets?${qs.toString()}`);
  },
  manualImportAssets: (body: { seeds_text?: string; seeds?: string[]; company_id?: string | null }) =>
    riddleFetch<{ ok: boolean; inserted: Record<string, number>; total_inserted: number }>("/assets", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  batchDeleteGlobalAssets: (ids: string[]) =>
    riddleFetch<{ ok: boolean; deleted: number }>("/assets/batch-delete", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  syncAssetsFromTasks: (taskId?: string) =>
    riddleFetch<{ ok: boolean; synced: Record<string, number> }>("/assets/sync-from-tasks", {
      method: "POST",
      body: JSON.stringify({ task_id: taskId || null }),
    }),
  createTaskFromAssets: (body: {
    name?: string;
    asset_ids?: string[];
    company_id?: string | null;
    src_type?: string;
    concurrency?: number;
    start_immediately?: boolean;
  }) =>
    riddleFetch<{ ok: boolean; started: boolean; target_count: number; task: RiddleTask }>("/assets/to-task", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAssetCompanies: () => riddleFetch<{ companies: AssetCompanyItem[] }>("/assets/companies"),
  createAssetCompany: (body: { name: string; scope_rules: AssetScopeRule[]; notes?: string }) =>
    riddleFetch<{ ok: boolean; company: AssetCompanyItem; claimed_assets: number }>("/assets/companies", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateAssetCompany: (
    companyId: string,
    body: { name?: string; scope_rules?: AssetScopeRule[]; notes?: string },
  ) =>
    riddleFetch<{ ok: boolean; company: AssetCompanyItem; claimed_assets: number }>(
      `/assets/companies/${encodeURIComponent(companyId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),
  deleteAssetCompany: (companyId: string, deleteAssets = false) =>
    riddleFetch<{ ok: boolean; deleted: string }>(
      `/assets/companies/${encodeURIComponent(companyId)}?delete_assets=${deleteAssets ? "true" : "false"}`,
      { method: "DELETE" },
    ),
  getDualGraph: (params: { task_id?: string; company_id?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.task_id && params.task_id !== "global") qs.set("task_id", params.task_id);
    if (params.company_id && params.company_id !== "all") qs.set("company_id", params.company_id);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<DualGraphResponse>(`/assets/dual-graph?${qs.toString()}`);
  },
  getDualGraphLineage: (params: { node_id: string; task_id?: string; company_id?: string; direction?: "both" | "backward" | "forward" }) => {
    const qs = new URLSearchParams({ node_id: params.node_id, direction: params.direction ?? "both" });
    if (params.task_id && params.task_id !== "global") qs.set("task_id", params.task_id);
    if (params.company_id && params.company_id !== "all") qs.set("company_id", params.company_id);
    return riddleFetch<{ node_id: string; lineage: DualGraphNode[] }>(`/assets/dual-graph/lineage?${qs.toString()}`);
  },
  startAssetCollectJob: (body: {
    name?: string;
    seeds_text?: string;
    seeds?: string[];
    company_id?: string | null;
    sources: string[];
    engine?: string;
    engine_query?: string;
    max_pages?: number;
  }) =>
    riddleFetch<{ ok: boolean; job: AssetCollectJobItem }>("/assets/collect/jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  previewAICollectPlan: (body: { prompt: string; preferred_engine?: string }) =>
    riddleFetch<{ ok: boolean; plan: AICollectPlan }>("/assets/collect/ai-plan", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  startAICollectJob: (body: {
    prompt: string;
    name?: string;
    company_id?: string | null;
    preferred_engine?: string;
    max_rounds?: number;
  }) =>
    riddleFetch<{ ok: boolean; job: AssetCollectJobItem }>("/assets/collect/ai-jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAssetCollectJobs: (limit = 30) =>
    riddleFetch<{ jobs: AssetCollectJobItem[] }>(`/assets/collect/jobs?limit=${limit}`),
  getAssetCollectJob: (jobId: string) =>
    riddleFetch<AssetCollectJobItem>(`/assets/collect/jobs/${encodeURIComponent(jobId)}`),
  stopAssetCollectJob: (jobId: string) =>
    riddleFetch<{ ok: boolean; status: string }>(`/assets/collect/jobs/${encodeURIComponent(jobId)}/stop`, {
      method: "POST",
    }),

  // Phase P3: Context Budget, Cold-Graph Digests, Cost Gateway, Regression Suite & Benchmark Harness
  getTaskContextPreview: (taskId: string) =>
    riddleFetch<TaskContextPreviewResponse>(`/p3/tasks/${encodeURIComponent(taskId)}/context-preview`),
  compactTaskGraph: (taskId: string, body: { hot_keep?: number; min_batch?: number; force?: boolean } = {}) =>
    riddleFetch<{ ok: boolean; created_count: number; archived_intents: number; digests: ContextDigestItem[] }>(
      `/p3/tasks/${encodeURIComponent(taskId)}/compact-graph`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  expandContextDigest: (digestId: string, taskId = "") =>
    riddleFetch<{ ok: boolean; digest_id: string; title: string; summary: string; raw: Record<string, unknown> }>(
      `/p3/digests/${encodeURIComponent(digestId)}/expand${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`,
    ),
  searchSiblingTraces: (taskId: string, params: { keyword?: string; host?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.keyword) qs.set("keyword", params.keyword);
    if (params.host) qs.set("host", params.host);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{
      ok: boolean;
      total_hits: number;
      events: Array<Record<string, unknown>>;
      intents: Array<Record<string, unknown>>;
    }>(`/p3/tasks/${encodeURIComponent(taskId)}/sibling-traces?${qs.toString()}`);
  },
  getTaskBudgetGate: (taskId: string) =>
    riddleFetch<TaskBudgetGateResponse>(`/p3/tasks/${encodeURIComponent(taskId)}/budget`),
  updateTaskBudgetPolicy: (taskId: string, body: BudgetPolicyConfig) =>
    riddleFetch<{ ok: boolean; policy: BudgetPolicyConfig; gate: TaskBudgetGateResponse }>(
      `/p3/tasks/${encodeURIComponent(taskId)}/budget`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  listReflections: (params: { task_id?: string; host?: string; dimension?: string; terminal_state?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.task_id) qs.set("task_id", params.task_id);
    if (params.host) qs.set("host", params.host);
    if (params.dimension) qs.set("dimension", params.dimension);
    if (params.terminal_state) qs.set("terminal_state", params.terminal_state);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ ok: boolean; items: ReflectionEntryItem[]; count: number }>(`/p3/reflections?${qs.toString()}`);
  },
  listFindingRegressions: (params: { task_id?: string; status?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.task_id) qs.set("task_id", params.task_id);
    if (params.status) qs.set("status", params.status);
    if (params.limit) qs.set("limit", String(params.limit));
    return riddleFetch<{ ok: boolean; items: FindingRegressionItem[]; count: number }>(`/p3/regressions?${qs.toString()}`);
  },
  syncFindingRegressions: (body: { task_id?: string; finding_id?: string; limit?: number } = {}) =>
    riddleFetch<{ ok: boolean; synced_count: number; items: FindingRegressionItem[] }>("/p3/regressions/sync", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  replaySingleRegression: (regressionId: string) =>
    riddleFetch<{ ok: boolean; replay: Record<string, unknown>; regression: FindingRegressionItem }>(
      `/p3/regressions/${encodeURIComponent(regressionId)}/replay`,
      { method: "POST" },
    ),
  replayBatchRegressions: (body: { task_id?: string; status_filter?: string; limit?: number } = {}) =>
    riddleFetch<{ ok: boolean; replayed_count: number; counts: Record<string, number> }>("/p3/regressions/replay-batch", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listBenchmarkScenarios: () =>
    riddleFetch<{ ok: boolean; items: BenchmarkScenarioItem[]; count: number }>("/p3/benchmark/scenarios"),
  listBenchmarkRuns: (limit = 30) =>
    riddleFetch<{ ok: boolean; items: BenchmarkRunItem[]; count: number }>(`/p3/benchmark/runs?limit=${limit}`),
  runBenchmarkSuite: (body: { name?: string; mode?: "deterministic_pipeline" | "live_agent"; scenario_ids?: string[]; max_tokens_budget?: number }) =>
    riddleFetch<{ ok: boolean; run: BenchmarkRunItem }>("/p3/benchmark/run", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  compareBenchmarkRuns: (runA: string, runB: string) =>
    riddleFetch<BenchmarkCompareResponse>(
      `/p3/benchmark/compare?run_a=${encodeURIComponent(runA)}&run_b=${encodeURIComponent(runB)}`,
    ),

  // Phase P4: Deterministic Validators, Android APK Auditor, Custom Tools, Vision & Task Archives
  getFindingVerificationBundle: (findingId: string) =>
    riddleFetch<FindingVerificationBundleResponse>(`/p4/findings/${encodeURIComponent(findingId)}/verification-bundle`),
  uploadAndAuditApk: (file: File, taskId = "", writebackAssets = true) => {
    const form = new FormData();
    form.append("file", file);
    form.append("task_id", taskId);
    form.append("writeback_assets", writebackAssets ? "true" : "false");
    return riddleFetch<ApkAuditResponse>("/p4/apk/upload", { method: "POST", body: form });
  },
  auditApkByPath: (body: { apk_path: string; task_id?: string; writeback_assets?: boolean }) =>
    riddleFetch<ApkAuditResponse>("/p4/apk/audit-path", { method: "POST", body: JSON.stringify(body) }),
  listCustomTools: (enabledOnly = false) =>
    riddleFetch<{ ok: boolean; items: CustomToolItem[]; count: number }>(
      `/p4/custom-tools?enabled_only=${enabledOnly ? "true" : "false"}`,
    ),
  upsertCustomTool: (body: {
    id?: string;
    name: string;
    description: string;
    exec_kind: "http_template" | "command_template";
    parameters_schema?: Record<string, unknown>;
    template_spec: Record<string, unknown>;
    enabled?: boolean;
  }) =>
    riddleFetch<{ ok: boolean; tool: CustomToolItem }>("/p4/custom-tools", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  toggleCustomTool: (toolId: string) =>
    riddleFetch<{ ok: boolean; tool: CustomToolItem }>(`/p4/custom-tools/${encodeURIComponent(toolId)}/toggle`, {
      method: "POST",
    }),
  deleteCustomTool: (toolId: string) =>
    riddleFetch<{ ok: boolean; deleted: string }>(`/p4/custom-tools/${encodeURIComponent(toolId)}`, {
      method: "DELETE",
    }),
  executeCustomTool: (toolId: string, argumentsObj: Record<string, unknown>, taskId = "") =>
    riddleFetch<Record<string, unknown>>(`/p4/custom-tools/${encodeURIComponent(toolId)}/execute`, {
      method: "POST",
      body: JSON.stringify({ arguments: argumentsObj, task_id: taskId }),
    }),
  inspectUploadedVisionImage: (file: File, question: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("question", question);
    return riddleFetch<{
      ok: boolean;
      filename?: string;
      metadata?: { mime: string; width: number; height: number; size_bytes: number };
      analysis?: string;
      error?: string;
    }>("/p4/vision/inspect-upload", { method: "POST", body: form });
  },
  getTaskAutopilotStatus: (taskId: string) =>
    riddleFetch<{
      ok: boolean;
      task_id: string;
      action: string;
      stagnant_streak: number;
      snapshot: Record<string, unknown>;
    }>(`/p4/tasks/${encodeURIComponent(taskId)}/autopilot`),
  exportTaskArchiveZip: (taskId: string) =>
    downloadWithAuth(`/p4/tasks/${encodeURIComponent(taskId)}/archive/export`, `riddle_task_${taskId.slice(0, 10)}_archive.zip`),
  importTaskArchiveZip: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return riddleFetch<{
      ok: boolean;
      restored_task_id: string;
      task_name: string;
      restored_counts: Record<string, number>;
    }>("/p4/tasks/archive/import", { method: "POST", body: form });
  },
};

export interface FindingVerificationBundleResponse {
  ok: boolean;
  finding_id: string;
  deterministic_audit: {
    strategy: string;
    verified: boolean;
    blocking_false_positive: boolean;
    reason: string;
  };
  bundle: {
    ok: boolean;
    finding_id: string;
    filename: string;
    assertion_strategy: string;
    curl_command: string;
    python_script: string;
  };
}

export interface ApkAuditResponse {
  ok: boolean;
  filename: string;
  size_bytes: number;
  package_name: string;
  dex_files_count: number;
  permissions: string[];
  components: string[];
  deeplink_schemes: string[];
  manifest_risks: Array<{ kind: string; severity: string; detail: string }>;
  ssl_pinning_indicators: string[];
  request_signing_indicators: string[];
  backend_origins: string[];
  discovered_urls: string[];
  discovered_api_routes: string[];
  passive_secrets: Array<Record<string, unknown>>;
  asset_writeback: { total_new: number };
}

export interface CustomToolItem {
  id: string;
  name: string;
  llm_tool_name: string;
  description: string;
  exec_kind: "http_template" | "command_template";
  parameters_schema: Record<string, unknown>;
  template_spec: Record<string, unknown>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ContextDigestItem {
  id: string;
  task_id: string;
  host: string;
  dimension: string;
  title: string;
  summary: string;
  intents_count: number;
  facts_count: number;
  findings_count: number;
  created_at: string;
}

export interface TaskContextPreviewResponse {
  ok: boolean;
  task_id: string;
  total_bytes: number;
  layers: {
    index: { bytes: number; max_bytes: number; utilization: number; truncated: boolean; text: string };
    summary: { bytes: number; max_bytes: number; utilization: number; truncated: boolean; text: string };
    discipline: { bytes: number; never_folded: boolean; blocks_count: number; text: string };
    raw: { mode: string; digests_available: number; tools: string[] };
  };
  digests: ContextDigestItem[];
}

export interface BudgetPolicyConfig {
  max_task_tokens: number;
  max_task_usd: number;
  max_intent_tokens: number;
  max_intent_usd: number;
  warn_ratio: number;
  economy_model: string;
  input_usd_per_1m?: number;
  output_usd_per_1m?: number;
}

export interface BudgetUsageRow {
  intent_id?: string;
  prompt_tokens: number;
  completion_tokens: number;
  cache_hit_tokens: number;
  total_tokens: number;
  cost_usd: number;
  requests: number;
  last_model: string;
  updated_at: string;
}

export interface TaskBudgetGateResponse {
  ok?: boolean;
  tier: "normal" | "economy_converge" | "exhausted";
  allow_continue: boolean;
  usage_ratio: number;
  limiting_dimension: string;
  economy_model: string;
  stop_reason: string;
  status: {
    task_id: string;
    policy: BudgetPolicyConfig;
    task_usage: BudgetUsageRow;
    intent_usage: BudgetUsageRow;
    intents_breakdown: BudgetUsageRow[];
  };
}

export interface ReflectionEntryItem {
  id: string;
  task_id: string;
  intent_id: string;
  host: string;
  root_domain: string;
  dimension: string;
  terminal_state: string;
  failure_kind: string;
  block_count: number;
  findings_count: number;
  dead_ends: string[];
  confirmed_facts: string[];
  summary: string;
  created_at: string;
}

export interface FindingRegressionItem {
  id: string;
  finding_id: string;
  task_id: string;
  vuln_type: string;
  title: string;
  severity: string;
  target_url: string;
  baseline_request: Record<string, unknown>;
  proof_request: Record<string, unknown>;
  assertion_strategy: "token" | "diff" | "status";
  assertion_spec: Record<string, unknown>;
  last_status: string;
  last_status_label: string;
  last_replayed_at: string;
  replay_count: number;
  history: Array<Record<string, unknown>>;
  updated_at: string;
}

export interface BenchmarkScenarioItem {
  id: string;
  title: string;
  dimension: string;
  severity: string;
  vulnerable: boolean;
  entry_path: string;
  description: string;
}

export interface BenchmarkScenarioResult {
  scenario_id: string;
  title: string;
  dimension: string;
  expected_vulnerable: boolean;
  detected: boolean;
  outcome: "TP" | "FP" | "FN" | "TN";
  ledger_verified: boolean;
  regression_replayed: boolean;
  elapsed_ms: number;
  detail: string;
}

export interface BenchmarkRunItem {
  id: string;
  name: string;
  mode: string;
  model_name: string;
  scenarios_total: number;
  vulnerable_total: number;
  benign_total: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  recall: number;
  precision: number;
  f1_score: number;
  regression_replay_pass_rate: number;
  hallucination_blocked: number;
  total_tokens: number;
  cost_usd: number;
  duration_ms: number;
  scenario_results: BenchmarkScenarioResult[];
  created_at: string;
}

export interface BenchmarkCompareResponse {
  ok: boolean;
  run_a: Omit<BenchmarkRunItem, "scenario_results">;
  run_b: Omit<BenchmarkRunItem, "scenario_results">;
  deltas: {
    recall_delta: number;
    precision_delta: number;
    f1_delta: number;
    tokens_delta: number;
    cost_usd_delta: number;
    duration_ms_delta: number;
    improved_scenarios: number;
    regressed_scenarios: number;
  };
  scenario_diffs: Array<{
    scenario_id: string;
    title: string;
    outcome_a: string;
    outcome_b: string;
    change: "improved" | "regressed" | "unchanged";
    elapsed_ms_delta: number;
  }>;
}
