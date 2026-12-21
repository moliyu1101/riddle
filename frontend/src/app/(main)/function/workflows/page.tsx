"use client";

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
  CheckCircle2,
  Cpu,
  ExternalLink,
  GitBranch,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  v3Api,
  type AutonomyFinding,
  type AutonomyIntent,
  type AutonomyOverviewResponse,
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

function buildGraph(overview: AutonomyOverviewResponse | null): {
  nodes: Node[];
  edges: Edge[];
  lookup: Map<string, SelectedGraphItem>;
} {
  const nodes: Node[] = [];
  const edges: Edge[] = [];
  const lookup = new Map<string, SelectedGraphItem>();
  if (!overview?.selected_task) return { nodes, edges, lookup };

  const task = overview.selected_task;
  const taskNodeId = `task:${task.id}`;
  nodes.push({
    id: taskNodeId,
    position: { x: 40, y: 20 },
    data: { label: task.name },
    style: {
      background: "rgba(56, 189, 248, 0.16)",
      border: "1.5px solid #38bdf8",
      borderRadius: 12,
      padding: 10,
      fontSize: 12,
      fontWeight: 600,
      width: 240,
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
      position: { x: 40 + idx * 250, y: 120 },
      data: { label: `${t.host || t.url}\n[${t.status}]` },
      style: {
        background: "rgba(148, 163, 184, 0.10)",
        border: "1px solid rgba(148, 163, 184, 0.5)",
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 215,
        color: "var(--foreground)",
        whiteSpace: "pre-line",
      },
    });
    edges.push({
      id: `e-task-${nid}`,
      source: taskNodeId,
      target: nid,
      style: { stroke: "rgba(148, 163, 184, 0.45)" },
    });
  });

  overview.intents.slice(0, 24).forEach((it, idx) => {
    const nid = `intent:${it.id}`;
    const st = INTENT_STYLE[it.state] ?? INTENT_STYLE.open;
    lookup.set(nid, { kind: "intent", data: it });
    nodes.push({
      id: nid,
      position: { x: 20 + (idx % 6) * 240, y: 245 + Math.floor(idx / 6) * 105 },
      data: { label: `[${it.dimension_label}] ${it.title.slice(0, 26)}` },
      style: {
        background: st.bg,
        border: `1px solid ${st.border}`,
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 220,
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
      position: { x: 40 + (idx % 5) * 255, y: 500 + Math.floor(idx / 5) * 95 },
      data: { label: `【${f.severity || "发现"}】${f.title.slice(0, 24)}` },
      style: {
        background: "rgba(248, 113, 113, 0.16)",
        border: "1.5px solid #f87171",
        borderRadius: 10,
        padding: 8,
        fontSize: 11,
        width: 230,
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
  const [selectedTaskId, setSelectedTaskId] = React.useState("");
  const [overview, setOverview] = React.useState<AutonomyOverviewResponse | null>(null);
  const [selectedItem, setSelectedItem] = React.useState<SelectedGraphItem | null>(null);
  const [inspectorTab, setInspectorTab] = React.useState("node");
  const [loading, setLoading] = React.useState(false);

  const loadAll = React.useCallback(async (tid?: string) => {
    setLoading(true);
    try {
      const targetTid = tid !== undefined ? tid : selectedTaskId;
      const ov = await v3Api.getAutonomyOverview(targetTid || undefined);
      setOverview(ov);
      if (!selectedTaskId && ov.selected_task?.id) {
        setSelectedTaskId(ov.selected_task.id);
      }
    } catch {
      // ignore transient poll failure
    } finally {
      setLoading(false);
    }
  }, [selectedTaskId]);

  React.useEffect(() => {
    void loadAll();
    const timer = setInterval(() => void loadAll(), 6000);
    return () => clearInterval(timer);
  }, [loadAll]);

  const { nodes, edges, lookup } = React.useMemo(() => buildGraph(overview), [overview]);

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
        note: decision === "approve" ? "管理员在蜂群图谱批准" : "管理员在蜂群图谱拒绝",
      });
      toast.success(decision === "approve" ? "已批准执行" : "已拒绝拦截");
      await loadAll();
    } catch (e) {
      toast.error(`审批失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const task = overview?.selected_task ?? null;
  const covPct = Math.round((overview?.coverage_matrix?.coverage_ratio ?? 0) * 100);
  const pendingTotal = overview?.pending_approvals?.total ?? 0;

  return (
    <WorkspacePage
      fullBleed
      title="蜂群图谱"
      status={
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <Badge variant="outline" className="gap-1 font-mono text-[10px]">
            <Bot className="size-3 text-primary" />
            {overview?.live_workers.length ?? 0} 并发
          </Badge>
          <Badge variant="outline" className="gap-1 font-mono text-[10px]">
            <GitBranch className="size-3 text-sky-500" />
            意图 {overview?.intents.length ?? 0} · {covPct}%
          </Badge>
          {pendingTotal > 0 ? (
            <Badge className="gap-1 bg-amber-500/15 text-amber-700 hover:bg-amber-500/20 dark:text-amber-300 text-[10px]">
              <ShieldAlert className="size-3" /> 待审批 {pendingTotal}
            </Badge>
          ) : null}
        </div>
      }
      actions={
        <>
          <Select
            value={selectedTaskId || "__empty__"}
            onValueChange={(v) => {
              if (v === "__empty__") return;
              setSelectedTaskId(v);
              setSelectedItem(null);
              void loadAll(v);
            }}
          >
            <SelectTrigger className="h-8 w-[220px] bg-background text-xs">
              <SelectValue placeholder="选择任务…" />
            </SelectTrigger>
            <SelectContent>
              {(overview?.tasks ?? []).length === 0 ? (
                <SelectItem value="__empty__">暂无运行任务</SelectItem>
              ) : (
                (overview?.tasks ?? []).map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    [{t.status}] {t.name}
                  </SelectItem>
                ))
              )}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" className="h-8" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
            同步
          </Button>
          {task ? (
            <Button size="sm" variant="secondary" className="h-8" asChild>
              <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
                任务控制室 <ExternalLink className="ml-1 size-3" />
              </Link>
            </Button>
          ) : null}
        </>
      }
    >
      <SplitPane
        className="rounded-none border-0 lg:grid-cols-[minmax(0,1fr)_360px]"
        leftClassName="border-b lg:border-r lg:border-b-0 border-border/70 bg-muted/10"
        rightClassName="bg-card"
        left={
          !task ? (
            <div className="flex flex-1 items-center justify-center p-8">
              <EmptyCanvas
                icon={Target}
                title="暂无可展示的蜂群拓扑"
                description="在「任务」中创建并启动评估任务后，节点、探索意图与实证漏洞将在此实时生长。"
                action={
                  <Button size="sm" asChild>
                    <Link href="/function/tasks">前往任务工作台</Link>
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="relative h-full min-h-[460px] flex-1">
              <ReactFlowProvider>
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  fitView
                  onNodeClick={(_, n) => {
                    setSelectedItem(lookup.get(n.id) ?? null);
                    setInspectorTab("node");
                  }}
                >
                  <Background gap={22} size={1} />
                  <Controls />
                  <MiniMap pannable zoomable />
                </ReactFlow>
              </ReactFlowProvider>
            </div>
          )
        }
        right={
          <Tabs value={inspectorTab} onValueChange={setInspectorTab} className="flex h-full min-h-0 flex-col">
            <TabsList className="h-10 w-full shrink-0 justify-start gap-1 rounded-none border-b border-border/70 bg-muted/20 px-3">
              <TabsTrigger value="node" className="h-7 px-2.5 text-xs">
                节点详情
              </TabsTrigger>
              <TabsTrigger value="coverage" className="h-7 px-2.5 text-xs">
                覆盖矩阵
              </TabsTrigger>
              <TabsTrigger value="approvals" className="h-7 gap-1 px-2.5 text-xs">
                边界审批
                {pendingTotal > 0 ? (
                  <span className="rounded-full bg-amber-500 px-1.5 py-0 text-[10px] text-white">{pendingTotal}</span>
                ) : null}
              </TabsTrigger>
              <TabsTrigger value="runtime" className="h-7 px-2.5 text-xs">
                底座
              </TabsTrigger>
            </TabsList>

            <div className="min-h-0 flex-1 overflow-y-auto p-4 text-xs">
              <TabsContent value="node" className="mt-0 space-y-3">
                {!selectedItem ? (
                  <div className="py-10 text-center text-muted-foreground">
                    点击左侧图谱中的目标、探索意图或漏洞节点查看实时证据与推理。
                  </div>
                ) : selectedItem.kind === "intent" ? (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {selectedItem.data.dimension_label}
                      </Badge>
                      <Badge>{INTENT_STYLE[selectedItem.data.state]?.label ?? selectedItem.data.state}</Badge>
                    </div>
                    <h3 className="font-semibold text-sm leading-snug">{selectedItem.data.title}</h3>
                    <div className="space-y-1 rounded-lg border bg-muted/20 p-3">
                      <div className="font-medium text-foreground">探索假设</div>
                      <p className="text-muted-foreground leading-relaxed">{selectedItem.data.hypothesis || "—"}</p>
                    </div>
                    <div className="space-y-1 rounded-lg border bg-muted/20 p-3">
                      <div className="font-medium text-foreground">执行指令</div>
                      <p className="text-muted-foreground leading-relaxed">{selectedItem.data.directive || "—"}</p>
                    </div>
                    {selectedItem.data.facts.length > 0 ? (
                      <div className="space-y-1 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                        <div className="font-medium text-emerald-600 dark:text-emerald-400">已沉淀事实</div>
                        <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                          {selectedItem.data.facts.map((fx, i) => (
                            <li key={i}>{fx}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {selectedItem.data.reflection ? (
                      <div className="space-y-1 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
                        <div className="font-medium text-amber-600 dark:text-amber-400">终态反思</div>
                        <p className="text-muted-foreground">{selectedItem.data.reflection}</p>
                      </div>
                    ) : null}
                  </div>
                ) : selectedItem.kind === "finding" ? (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="destructive">{selectedItem.data.severity || "发现"}</Badge>
                      <Badge variant="outline">{selectedItem.data.status}</Badge>
                    </div>
                    <h3 className="font-semibold text-sm">{selectedItem.data.title}</h3>
                    <div className="break-all rounded-lg border bg-muted/20 p-2.5 font-mono text-[11px] text-muted-foreground">
                      {selectedItem.data.target_url}
                    </div>
                    <Button size="sm" variant="outline" className="w-full" asChild>
                      <Link href={`/function/findings/detail?id=${encodeURIComponent(selectedItem.data.id)}`}>
                        查看取证详情 <ExternalLink className="ml-1 size-3" />
                      </Link>
                    </Button>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    <Badge variant="outline">{selectedItem.status}</Badge>
                    <div className="break-all font-mono font-semibold text-sm">{selectedItem.host}</div>
                    <div className="break-all text-muted-foreground">{selectedItem.url}</div>
                  </div>
                )}
              </TabsContent>

              <TabsContent value="coverage" className="mt-0 space-y-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-medium">9 维覆盖率</span>
                    <span className="font-mono text-muted-foreground">
                      {overview?.coverage_matrix?.covered_count ?? 0} / {overview?.coverage_matrix?.total_dimensions ?? 9} ({covPct}%)
                    </span>
                  </div>
                  <Progress value={covPct} className="h-1.5" />
                </div>
                <div className="grid grid-cols-1 gap-1.5">
                  {(overview?.coverage_matrix?.dimensions ?? []).map((d) => (
                    <div
                      key={d.dimension}
                      className="flex items-center justify-between rounded-lg border border-border/75 bg-muted/15 px-3 py-2"
                    >
                      <span className="font-medium">{d.label}</span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {d.state} · {d.findings_count} 洞
                      </span>
                    </div>
                  ))}
                </div>
              </TabsContent>

              <TabsContent value="approvals" className="mt-0 space-y-2.5">
                {(overview?.pending_approvals?.intercept ?? []).map((item) => (
                  <div key={item.id} className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3">
                    <div className="break-all font-mono font-semibold">{item.command || item.rule || item.id}</div>
                    <div className="text-muted-foreground">{item.reason}</div>
                    <div className="flex gap-2">
                      <Button size="sm" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("intercept", item.id, "approve")}>
                        <CheckCircle2 className="mr-1 size-3" /> 批准
                      </Button>
                      <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("intercept", item.id, "deny")}>
                        <XCircle className="mr-1 size-3" /> 拒绝
                      </Button>
                    </div>
                  </div>
                ))}
                {(overview?.pending_approvals?.internal_recon ?? []).map((item) => (
                  <div key={item.id} className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3">
                    <div className="font-mono font-semibold">内网侦察 · {item.host || item.id}</div>
                    <div className="flex gap-2">
                      <Button size="sm" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("internal_recon", item.id, "approve")}>
                        <CheckCircle2 className="mr-1 size-3" /> 批准
                      </Button>
                      <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => void handleDecision("internal_recon", item.id, "deny")}>
                        <XCircle className="mr-1 size-3" /> 拒绝
                      </Button>
                    </div>
                  </div>
                ))}
                {pendingTotal === 0 ? (
                  <div className="py-10 text-center text-muted-foreground">当前无待人工拍板项，蜂群自主运行中。</div>
                ) : null}
              </TabsContent>

              <TabsContent value="runtime" className="mt-0 space-y-3">
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded-lg border bg-muted/20 p-3">
                    <div className="flex items-center gap-1.5 text-muted-foreground">
                      <Cpu className="size-3.5 text-primary" /> 沙盒
                    </div>
                    <div className="mt-1 font-mono font-semibold">
                      {overview?.runtime.sandbox.active_backend === "container" ? "OCI Container" : "Hardened Local"}
                    </div>
                  </div>
                  <div className="rounded-lg border bg-muted/20 p-3">
                    <div className="flex items-center gap-1.5 text-muted-foreground">
                      <KeyRound className="size-3.5 text-emerald-500" /> 代注
                    </div>
                    <div className="mt-1 font-mono font-semibold">
                      {overview?.runtime.identity_broker.zero_secret_mode ? "在线" : "未启用"}
                    </div>
                  </div>
                </div>

                <div className="rounded-lg border bg-muted/15 p-3 font-mono text-[11px] text-muted-foreground">
                  <div className="mb-1 flex items-center gap-1.5 font-sans font-medium text-foreground">
                    <Activity className="size-3.5 text-primary" /> Autopilot 状态
                  </div>
                  <div>Phase: {String((overview?.autopilot?.controller as Record<string, unknown> | undefined)?.phase ?? "idle")}</div>
                  <div>Watchdog: {String((overview?.autopilot?.watchdog as Record<string, unknown> | undefined)?.action ?? "healthy")}</div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center gap-1.5 font-medium">
                    <ShieldCheck className="size-3.5 text-emerald-500" /> 活跃工具能力
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(overview?.runtime.autonomous_tools ?? []).map((tool) => (
                      <Badge key={tool} variant="outline" className="font-mono text-[10px]">
                        {tool}
                      </Badge>
                    ))}
                  </div>
                </div>
              </TabsContent>
            </div>
          </Tabs>
        }
      />
    </WorkspacePage>
  );
}
