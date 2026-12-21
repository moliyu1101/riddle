"use client";

import { HubTabs } from "@/components/hub-tabs";

import * as React from "react";
import Link from "next/link";
import {
  Background,
  Controls,
  type Edge,
  MiniMap,
  type Node,
  ReactFlow,
  ReactFlowProvider,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  Bot,
  Bug,
  CheckCircle2,
  Cpu,
  ExternalLink,
  GitBranch,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  v3Api,
  type AutonomyFinding,
  type AutonomyIntent,
  type AutonomyOverviewResponse,
  type V3AuditEvent,
  type V3Principal,
} from "@/lib/v3-api";

type SelectedGraphItem =
  | { kind: "intent"; data: AutonomyIntent }
  | { kind: "finding"; data: AutonomyFinding }
  | { kind: "host"; host: string; url: string; status: string };

const INTENT_STYLE: Record<string, { bg: string; border: string; label: string }> = {
  open: { bg: "rgba(56, 189, 248, 0.12)", border: "#38bdf8", label: "待派发" },
  running: { bg: "rgba(251, 191, 36, 0.14)", border: "#fbbf24", label: "执行中" },
  done: { bg: "rgba(52, 211, 153, 0.14)", border: "#34d399", label: "已完成" },
  exhausted: { bg: "rgba(148, 163, 184, 0.12)", border: "#94a3b8", label: "已穷尽" },
  blocked: { bg: "rgba(248, 113, 113, 0.14)", border: "#f87171", label: "受阻" },
  paused: { bg: "rgba(148, 163, 184, 0.10)", border: "#64748b", label: "已暂停" },
  stopped: { bg: "rgba(100, 116, 139, 0.10)", border: "#475569", label: "已停止" },
};

function buildRealExecutionGraph(overview: AutonomyOverviewResponse | null): {
  nodes: Node[];
  edges: Edge[];
  lookup: Map<string, SelectedGraphItem>;
} {
  const nodes: Node[] = [];
  const edges: Edge[] = [];
  const lookup = new Map<string, SelectedGraphItem>();
  if (!overview || !overview.selected_task) {
    return { nodes, edges, lookup };
  }

  const task = overview.selected_task;
  const taskNodeId = `task:${task.id}`;
  nodes.push({
    id: taskNodeId,
    position: { x: 40, y: 20 },
    data: { label: `${task.name} · ${task.track_mode}` },
    style: {
      background: "rgba(56, 189, 248, 0.18)",
      border: "1.5px solid #38bdf8",
      borderRadius: 12,
      padding: 10,
      fontSize: 12,
      fontWeight: 600,
      width: 260,
      color: "var(--foreground)",
    },
  });

  const targets = overview.targets.slice(0, 12);
  const hostNodeIds = new Map<string, string>();
  targets.forEach((t, idx) => {
    const nid = `host:${t.id}`;
    hostNodeIds.set(t.host || t.url, nid);
    lookup.set(nid, { kind: "host", host: t.host || t.url, url: t.url, status: t.status });
    nodes.push({
      id: nid,
      position: { x: 40 + idx * 260, y: 125 },
      data: { label: `${t.host || t.url}\n[${t.status}]` },
      style: {
        background: "rgba(148, 163, 184, 0.12)",
        border: "1px solid rgba(148, 163, 184, 0.55)",
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 220,
        color: "var(--foreground)",
        whiteSpace: "pre-line",
      },
    });
    edges.push({
      id: `e-task-${nid}`,
      source: taskNodeId,
      target: nid,
      style: { stroke: "rgba(148, 163, 184, 0.5)" },
    });
  });

  overview.intents.slice(0, 24).forEach((it, idx) => {
    const nid = `intent:${it.id}`;
    const st = INTENT_STYLE[it.state] ?? INTENT_STYLE.open;
    lookup.set(nid, { kind: "intent", data: it });
    nodes.push({
      id: nid,
      position: { x: 20 + (idx % 6) * 245, y: 255 + Math.floor(idx / 6) * 115 },
      data: { label: `[${it.dimension_label}] ${it.title.slice(0, 26)}` },
      style: {
        background: st.bg,
        border: `1px solid ${st.border}`,
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 225,
        color: "var(--foreground)",
      },
    });
    const parentId = it.parent_intent_id
      ? `intent:${it.parent_intent_id}`
      : hostNodeIds.get(it.host) ?? taskNodeId;
    edges.push({
      id: `e-${parentId}-${nid}`,
      source: parentId,
      target: nid,
      animated: it.state === "running",
      style: { stroke: st.border, strokeWidth: 1.5 },
    });
  });

  overview.findings.slice(0, 16).forEach((f, idx) => {
    const nid = `finding:${f.id}`;
    lookup.set(nid, { kind: "finding", data: f });
    nodes.push({
      id: nid,
      position: { x: 40 + (idx % 5) * 260, y: 520 + Math.floor(idx / 5) * 100 },
      data: { label: `【${f.severity || "发现"}】${f.title.slice(0, 24)}` },
      style: {
        background: "rgba(248, 113, 113, 0.16)",
        border: "1.5px solid #f87171",
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 235,
        color: "var(--foreground)",
      },
    });
    const srcTarget = overview.targets.find((t) => t.id === f.target_id);
    const parentId = srcTarget ? `host:${srcTarget.id}` : taskNodeId;
    edges.push({
      id: `e-${parentId}-${nid}`,
      source: parentId,
      target: nid,
      animated: true,
      style: { stroke: "#f87171", strokeWidth: 1.8 },
    });
  });

  return { nodes, edges, lookup };
}

export default function WorkflowsPage() {
  const [selectedTaskId, setSelectedTaskId] = React.useState<string>("");
  const [overview, setOverview] = React.useState<AutonomyOverviewResponse | null>(null);
  const [selectedItem, setSelectedItem] = React.useState<SelectedGraphItem | null>(null);
  const [auditEvents, setAuditEvents] = React.useState<V3AuditEvent[]>([]);
  const [principals, setPrincipals] = React.useState<V3Principal[]>([]);
  const [newPrincipalName, setNewPrincipalName] = React.useState("");
  const [newPrincipalRole, setNewPrincipalRole] = React.useState("reviewer");
  const [loading, setLoading] = React.useState(false);

  const loadAll = React.useCallback(async (tid?: string) => {
    setLoading(true);
    try {
      const targetTid = tid !== undefined ? tid : selectedTaskId;
      const [ovRes, evRes, pRes] = await Promise.allSettled([
        v3Api.getAutonomyOverview(targetTid || undefined),
        v3Api.listAuditEvents(40),
        v3Api.listPrincipals(),
      ]);
      if (ovRes.status === "fulfilled") {
        setOverview(ovRes.value);
        if (!selectedTaskId && ovRes.value.selected_task?.id) {
          setSelectedTaskId(ovRes.value.selected_task.id);
        }
      }
      if (evRes.status === "fulfilled") setAuditEvents(evRes.value.items);
      if (pRes.status === "fulfilled") setPrincipals(pRes.value.items);
    } finally {
      setLoading(false);
    }
  }, [selectedTaskId]);

  React.useEffect(() => {
    void loadAll();
    const timer = setInterval(() => void loadAll(), 6000);
    return () => clearInterval(timer);
  }, [loadAll]);

  const { nodes, edges, lookup } = React.useMemo(() => buildRealExecutionGraph(overview), [overview]);

  const handleDecision = async (
    source: "intercept" | "internal_recon",
    itemId: string,
    decision: "approve" | "deny",
  ) => {
    try {
      await v3Api.decideApproval({
        source,
        item_id: itemId,
        decision,
        note: decision === "approve" ? "管理员在自主编排台批准" : "管理员在自主编排台拒绝",
      });
      toast.success(decision === "approve" ? "已批准，智能体将自动继续执行" : "已拒绝该高危动作");
      await loadAll();
    } catch (e) {
      toast.error(`审批失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleAddPrincipal = async () => {
    if (!newPrincipalName.trim()) return;
    try {
      const prn = await v3Api.createPrincipal(newPrincipalName.trim(), newPrincipalRole);
      toast.success(`已签发主体 ${prn.name}（令牌仅展示一次）：${prn.token.slice(0, 14)}…`);
      setNewPrincipalName("");
      await loadAll();
    } catch (e) {
      toast.error(`签发失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const task = overview?.selected_task ?? null;
  const covPct = Math.round((overview?.coverage_matrix?.coverage_ratio ?? 0) * 100);
  const pendingTotal = overview?.pending_approvals?.total ?? 0;

  return (
    <div className="flex flex-1 flex-col gap-5">
      <HubTabs group="tasks" />
      {/* Real Autonomous Operations Hero */}
      <section className="ops-hero rounded-2xl p-5 md:p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <Badge variant="outline" className="border-primary/40 bg-primary/10 font-mono text-[10px] text-primary">
                REAL-TIME AUTONOMY
              </Badge>
              <span className="flex items-center gap-1.5 text-emerald-500 text-xs">
                <span className="ops-pulse-dot" aria-hidden />
                {task?.status === "running" ? "智能体自主决策执行中（每 6s 自动同步）" : "仅人工配置任务边界，其余全由智能体决策执行"}
              </span>
            </div>
            <h1 className="font-semibold text-2xl tracking-tight">自主编排态势</h1>
            <p className="max-w-2xl text-muted-foreground text-sm">
              直连真实 Orchestrator / Planner / Worker / Autopilot 运行数据。无任何模拟按钮——人工仅负责配置任务与审批高危边界。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedTaskId}
              onChange={(e) => {
                setSelectedTaskId(e.target.value);
                setSelectedItem(null);
                void loadAll(e.target.value);
              }}
              className="h-9 min-w-52 rounded-md border border-input bg-background/90 px-3 text-xs"
            >
              {(overview?.tasks ?? []).length === 0 ? (
                <option value="">暂无真实任务（请先在任务页创建）</option>
              ) : (
                (overview?.tasks ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    [{t.status}] {t.name}
                  </option>
                ))
              )}
            </select>
            <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
              <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
              同步
            </Button>
            <Button size="sm" asChild>
              <Link href="/function/tasks">
                <Target className="mr-1.5 size-3.5" />
                任务配置
              </Link>
            </Button>
          </div>
        </div>

        {/* Live Telemetry Strip */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>在跑 Worker</span>
              <Bot className="size-3.5 text-primary" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">
              {overview?.live_workers.length ?? 0} 并发
            </div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>真实探索意图 / 覆盖度</span>
              <GitBranch className="size-3.5 text-sky-400" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">
              {overview?.intents.length ?? 0} 条 · {covPct}%
            </div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>实证发现</span>
              <Bug className="size-3.5 text-rose-400" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">
              {overview?.findings.length ?? 0} 项
            </div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>待人工高危审批</span>
              <ShieldAlert className={`size-3.5 ${pendingTotal > 0 ? "text-amber-400" : "text-emerald-500"}`} />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">
              {pendingTotal} 项
            </div>
          </div>
        </div>
      </section>

      <Tabs defaultValue="graph" className="w-full">
        <TabsList className="grid w-full grid-cols-3 md:w-auto">
          <TabsTrigger value="graph">
            <GitBranch className="mr-1.5 size-3.5" />
            实时决策与探索图谱
          </TabsTrigger>
          <TabsTrigger value="approvals">
            <Activity className="mr-1.5 size-3.5" />
            自治执行与审批 ({pendingTotal})
          </TabsTrigger>
          <TabsTrigger value="governance">
            <Lock className="mr-1.5 size-3.5" />
            底座与安全治理
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Real Execution Graph */}
        <TabsContent value="graph" className="mt-4 space-y-4">
          {overview && overview.coverage_matrix.dimensions.length > 0 && (
            <Card className="ops-surface">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm">9 维安全覆盖矩阵（智能体自动推进）</CardTitle>
                  <span className="font-mono text-muted-foreground text-xs">
                    {overview.coverage_matrix.covered_count} / {overview.coverage_matrix.total_dimensions} ({covPct}%)
                  </span>
                </div>
              </CardHeader>
              <CardContent className="space-y-3">
                <Progress value={covPct} className="h-1.5" />
                <div className="grid grid-cols-3 gap-2 md:grid-cols-9">
                  {overview.coverage_matrix.dimensions.map((d) => (
                    <div key={d.dimension} className="rounded-lg border border-border/70 bg-muted/30 p-2 text-[11px]">
                      <div className="truncate font-medium">{d.label}</div>
                      <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                        {d.state} · {d.findings_count} 洞
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <Card className="ops-surface overflow-hidden">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">真实资产 → 探索意图 → 攻击链与发现图谱</CardTitle>
                <CardDescription>全部节点直接来自数据库真实任务记录，随 Planner 与 Worker 自动实时生长。</CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <div className="ops-grid-bg h-[480px] w-full border-t border-border">
                  {!task ? (
                    <div className="flex h-full flex-col items-center justify-center gap-3 text-muted-foreground text-sm">
                      <Target className="size-8 text-primary/60" />
                      <span>尚未创建任何真实任务。请在「任务配置」中填入目标并启动，智能体将自动规划执行。</span>
                      <Button size="sm" asChild>
                        <Link href="/function/tasks">前往配置任务</Link>
                      </Button>
                    </div>
                  ) : (
                    <ReactFlowProvider>
                      <ReactFlow
                        nodes={nodes}
                        edges={edges}
                        fitView
                        onNodeClick={(_, n) => {
                          setSelectedItem(lookup.get(n.id) ?? null);
                        }}
                      >
                        <Background gap={22} size={1} />
                        <Controls />
                        <MiniMap pannable zoomable />
                      </ReactFlow>
                    </ReactFlowProvider>
                  )}
                </div>
              </CardContent>
            </Card>

            <Card className="ops-surface">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">节点实时详情</CardTitle>
                <CardDescription>点击图谱节点查看真实推理与事实</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                {!selectedItem ? (
                  <p className="text-muted-foreground">选择左侧任意目标、探索意图或漏洞节点以检视详情。</p>
                ) : selectedItem.kind === "intent" ? (
                  <>
                    <div className="flex items-center justify-between">
                      <Badge variant="outline" className="font-mono text-[10px]">{selectedItem.data.dimension_label}</Badge>
                      <Badge>{INTENT_STYLE[selectedItem.data.state]?.label ?? selectedItem.data.state}</Badge>
                    </div>
                    <p className="font-medium text-sm leading-snug">{selectedItem.data.title}</p>
                    <div>
                      <div className="font-medium text-foreground">智能体假设</div>
                      <p className="text-muted-foreground">{selectedItem.data.hypothesis || "—"}</p>
                    </div>
                    <div>
                      <div className="font-medium text-foreground">执行指令</div>
                      <p className="text-muted-foreground">{selectedItem.data.directive || "—"}</p>
                    </div>
                    {selectedItem.data.facts.length > 0 && (
                      <div>
                        <div className="font-medium text-emerald-500">已沉淀事实</div>
                        <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                          {selectedItem.data.facts.map((fx, i) => (
                            <li key={i}>{fx}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {selectedItem.data.reflection && (
                      <div>
                        <div className="font-medium text-amber-500">终态反思</div>
                        <p className="text-muted-foreground">{selectedItem.data.reflection}</p>
                      </div>
                    )}
                  </>
                ) : selectedItem.kind === "finding" ? (
                  <>
                    <div className="flex items-center justify-between">
                      <Badge variant="destructive">{selectedItem.data.severity || "发现"}</Badge>
                      <Badge variant="outline">{selectedItem.data.status}</Badge>
                    </div>
                    <p className="font-medium text-sm">{selectedItem.data.title}</p>
                    <p className="break-all font-mono text-muted-foreground">{selectedItem.data.target_url}</p>
                    <Button size="sm" variant="outline" className="w-full" asChild>
                      <Link href={`/function/findings`}>
                        前往复审与报告 <ExternalLink className="ml-1 size-3" />
                      </Link>
                    </Button>
                  </>
                ) : (
                  <>
                    <Badge variant="outline">{selectedItem.status}</Badge>
                    <p className="break-all font-medium font-mono text-sm">{selectedItem.host}</p>
                    <p className="break-all text-muted-foreground">{selectedItem.url}</p>
                  </>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 2: Live Workers & Real High-Risk Approvals */}
        <TabsContent value="approvals" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">在跑智能体实时动态</CardTitle>
              <CardDescription>无需人工介入，自动完成工具选择、发包、复盘与攻击链跟进。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {(overview?.live_workers ?? []).length === 0 ? (
                <p className="text-muted-foreground text-xs">当前任务暂无活跃 Worker（任务运行中会实时推送动作）。</p>
              ) : (
                (overview?.live_workers ?? []).map((w, i) => (
                  <div key={i} className="rounded-lg border border-border/70 bg-muted/30 p-3 text-xs">
                    <div className="flex items-center justify-between font-mono">
                      <span className="font-semibold text-primary">{String(w.host ?? w.target_id ?? "worker")}</span>
                      <span className="text-muted-foreground">R{String(w.round ?? 0)}</span>
                    </div>
                    <div className="mt-1 truncate text-muted-foreground">{String(w.action ?? "执行中…")}</div>
                  </div>
                ))
              )}
              <div className="mt-3 rounded-lg border border-border/60 bg-muted/20 p-3 font-mono text-[11px] text-muted-foreground">
                Autopilot 阶段：{String((overview?.autopilot?.controller as Record<string, unknown> | undefined)?.phase ?? "idle")} ·
                停滞看门狗：{String((overview?.autopilot?.watchdog as Record<string, unknown> | undefined)?.action ?? "healthy")}
              </div>
            </CardContent>
          </Card>

          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-1.5 text-base">
                <ShieldAlert className="size-4 text-amber-400" />
                真实高危审批队列（唯一需要人工拍板的节点）
              </CardTitle>
              <CardDescription>来自护栏 `ask` 层与内网侦察审批；批准后智能体自动续跑。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {(overview?.pending_approvals?.intercept ?? []).map((item) => (
                <div key={item.id} className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                  <div className="font-mono font-semibold">{item.command || item.rule || item.id}</div>
                  <div className="text-muted-foreground">{item.reason}</div>
                  <div className="flex gap-2">
                    <Button size="sm" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("intercept", item.id, "approve")}>
                      <CheckCircle2 className="mr-1 size-3" />批准执行
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("intercept", item.id, "deny")}>
                      <XCircle className="mr-1 size-3" />拒绝拦截
                    </Button>
                  </div>
                </div>
              ))}
              {(overview?.pending_approvals?.internal_recon ?? []).map((item) => (
                <div key={item.id} className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                  <div className="font-mono font-semibold">内网侦察审批 · {item.host || item.id}</div>
                  <div className="flex gap-2">
                    <Button size="sm" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("internal_recon", item.id, "approve")}>
                      <CheckCircle2 className="mr-1 size-3" />批准
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("internal_recon", item.id, "deny")}>
                      <XCircle className="mr-1 size-3" />拒绝
                    </Button>
                  </div>
                </div>
              ))}
              {pendingTotal === 0 && (
                <p className="text-muted-foreground text-xs">当前无待人工审批项，智能体全自主运行不受阻塞。</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 3: Runtime Plane & Essential Governance */}
        <TabsContent value="governance" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Zero-Trust 运行底座与自主工具面</CardTitle>
              <CardDescription>以下 v3 能力已自动暴露给所有真实 Worker，由 LLM 自主选择调用。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-border/70 bg-muted/30 p-2.5">
                  <div className="flex items-center gap-1.5 text-muted-foreground"><Cpu className="size-3.5 text-primary" /> 沙盒模式</div>
                  <div className="mt-1 font-mono font-semibold">
                    {overview?.runtime.sandbox.active_backend === "container" ? "OCI Container" : "Hardened Local"}
                  </div>
                </div>
                <div className="rounded-lg border border-border/70 bg-muted/30 p-2.5">
                  <div className="flex items-center gap-1.5 text-muted-foreground"><KeyRound className="size-3.5 text-emerald-500" /> 凭据代注</div>
                  <div className="mt-1 font-mono font-semibold">
                    {overview?.runtime.identity_broker.zero_secret_mode ? "Identity Broker 在线" : "未启用"}
                  </div>
                </div>
              </div>
              <div>
                <div className="mb-1.5 flex items-center gap-1.5 font-medium text-foreground">
                  <ShieldCheck className="size-3.5 text-emerald-500" /> 已自动挂载给 Worker 的 v3 工具
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(overview?.runtime.autonomous_tools ?? []).map((tool) => (
                    <Badge key={tool} variant="outline" className="font-mono text-[10px]">
                      {tool}
                    </Badge>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">多主体 RBAC 令牌配置（必要治理）</CardTitle>
              <CardDescription>仅签发最小权限访问身份，明文令牌仅显示一次。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex gap-2">
                <Input placeholder="主体名称（如 sec-reviewer）" value={newPrincipalName} onChange={(e) => setNewPrincipalName(e.target.value)} className="h-9 text-xs" />
                <select
                  value={newPrincipalRole}
                  onChange={(e) => setNewPrincipalRole(e.target.value)}
                  className="h-9 rounded-md border border-input bg-background px-2 text-xs"
                >
                  <option value="admin">admin</option>
                  <option value="operator">operator</option>
                  <option value="reviewer">reviewer</option>
                  <option value="auditor">auditor</option>
                </select>
                <Button size="sm" onClick={() => void handleAddPrincipal()}>签发</Button>
              </div>
              <div className="space-y-1.5">
                {principals.map((p) => (
                  <div key={p.id} className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2 text-xs">
                    <div>
                      <span className="font-medium">{p.name}</span>{" "}
                      <Badge variant="outline" className="ml-1 font-mono text-[10px]">{p.role}</Badge>
                    </div>
                    <Badge variant={p.enabled ? "default" : "secondary"}>{p.enabled ? "启用" : "已吊销"}</Badge>
                  </div>
                ))}
                {principals.length === 0 && <p className="text-muted-foreground text-xs">暂无独立 RBAC 主体。</p>}
              </div>
            </CardContent>
          </Card>

          <Card className="ops-surface lg:col-span-2">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">不可篡改操作审计日志</CardTitle>
              <CardDescription>记录真实审批决策、RBAC 变更与系统关键操作。</CardDescription>
            </CardHeader>
            <CardContent className="max-h-60 space-y-1.5 overflow-auto">
              {auditEvents.map((ev) => (
                <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-muted/30 px-3 py-2 font-mono text-[11px]">
                  <span>
                    <span className="font-semibold text-primary">{ev.action}</span>
                    <span className="ml-2 text-muted-foreground">{ev.resource_type}#{ev.resource_id}</span>
                  </span>
                  <span className="text-muted-foreground">
                    {ev.actor} · {ev.created_at.slice(0, 19).replace("T", " ")}
                  </span>
                </div>
              ))}
              {auditEvents.length === 0 && <p className="text-muted-foreground text-xs">暂无审计事件。</p>}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
