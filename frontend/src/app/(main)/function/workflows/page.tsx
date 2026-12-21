"use client";

import * as React from "react";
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
  CheckCircle2,
  Cpu,
  FlaskConical,
  GitBranch,
  KeyRound,
  Lock,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  v3Api,
  type V3AuditEvent,
  type V3BenchmarkReport,
  type V3HypothesisNode,
  type V3Principal,
  type V3SandboxStatus,
  type V3WorkflowRun,
} from "@/lib/v3-api";

const STATUS_STYLE: Record<string, { bg: string; border: string; label: string }> = {
  open: { bg: "rgba(56, 189, 248, 0.12)", border: "#38bdf8", label: "待验证" },
  running: { bg: "rgba(251, 191, 36, 0.14)", border: "#fbbf24", label: "验证中" },
  verified: { bg: "rgba(248, 113, 113, 0.15)", border: "#f87171", label: "已实证" },
  refuted: { bg: "rgba(148, 163, 184, 0.12)", border: "#94a3b8", label: "已排除" },
  pruned: { bg: "rgba(100, 116, 139, 0.08)", border: "#64748b", label: "已剪枝" },
};

function buildGraph(items: V3HypothesisNode[]): { nodes: Node[]; edges: Edge[] } {
  const byParent = new Map<string, V3HypothesisNode[]>();
  for (const n of items) {
    const key = n.parent_id || "__root__";
    const arr = byParent.get(key) ?? [];
    arr.push(n);
    byParent.set(key, arr);
  }
  const nodes: Node[] = [];
  const edges: Edge[] = [];
  const roots = byParent.get("__root__") ?? [];
  roots.forEach((root, ri) => {
    const st = STATUS_STYLE[root.status] ?? STATUS_STYLE.open;
    nodes.push({
      id: root.id,
      position: { x: ri * 340, y: 20 },
      data: { label: `${root.title} · P${Math.round(root.priority)}` },
      style: {
        background: st.bg,
        border: `1px solid ${st.border}`,
        borderRadius: 12,
        padding: 10,
        fontSize: 12,
        width: 260,
        color: "var(--foreground)",
      },
    });
    const children = byParent.get(root.id) ?? [];
    children.forEach((ch, ci) => {
      const cst = STATUS_STYLE[ch.status] ?? STATUS_STYLE.open;
      nodes.push({
        id: ch.id,
        position: { x: ri * 340 + (ci - (children.length - 1) / 2) * 280, y: 165 },
        data: { label: `${ch.title} · ${(ch.confidence * 100).toFixed(0)}%` },
        style: {
          background: cst.bg,
          border: `1px solid ${cst.border}`,
          borderRadius: 12,
          padding: 10,
          fontSize: 11,
          width: 240,
          color: "var(--foreground)",
        },
      });
      edges.push({
        id: `e-${root.id}-${ch.id}`,
        source: root.id,
        target: ch.id,
        animated: ch.status === "running" || ch.status === "verified",
        style: { stroke: cst.border, strokeWidth: 1.5 },
      });
    });
  });
  return { nodes, edges };
}

export default function WorkflowsPage() {
  const [taskId, setTaskId] = React.useState("v3-demo");
  const [targetUrl, setTargetUrl] = React.useState("https://target.example.com");
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);
  const [workflows, setWorkflows] = React.useState<V3WorkflowRun[]>([]);
  const [hypotheses, setHypotheses] = React.useState<V3HypothesisNode[]>([]);
  const [selectedNode, setSelectedNode] = React.useState<V3HypothesisNode | null>(null);
  const [auditEvents, setAuditEvents] = React.useState<V3AuditEvent[]>([]);
  const [principals, setPrincipals] = React.useState<V3Principal[]>([]);
  const [newPrincipalName, setNewPrincipalName] = React.useState("");
  const [newPrincipalRole, setNewPrincipalRole] = React.useState("reviewer");
  const [benchResult, setBenchResult] = React.useState<V3BenchmarkReport | null>(null);
  const [verifyUrl, setVerifyUrl] = React.useState("https://example.com");
  const [verifyOut, setVerifyOut] = React.useState<Record<string, unknown> | null>(null);
  const [staticCode, setStaticCode] = React.useState('@app.post("/api/export")\ndef export(req):\n    return os.system(req.args["cmd"])');
  const [staticOut, setStaticOut] = React.useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = React.useState(false);

  const refreshAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, wRes, hRes, aRes, pRes] = await Promise.allSettled([
        v3Api.getSandboxStatus(),
        v3Api.listWorkflows(),
        v3Api.listHypotheses(taskId),
        v3Api.listAuditEvents(30),
        v3Api.listPrincipals(),
      ]);
      if (sRes.status === "fulfilled") setSandbox(sRes.value);
      if (wRes.status === "fulfilled") setWorkflows(wRes.value.items);
      if (hRes.status === "fulfilled") setHypotheses(hRes.value.items);
      if (aRes.status === "fulfilled") setAuditEvents(aRes.value.items);
      if (pRes.status === "fulfilled") setPrincipals(pRes.value.items);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const { nodes, edges } = React.useMemo(() => buildGraph(hypotheses), [hypotheses]);

  const handleSeed = async () => {
    try {
      const res = await v3Api.seedHypotheses({
        task_id: taskId,
        target_url: targetUrl,
        endpoints: ["/api/orders/1001", "/api/admin/audit-logs"],
        has_credentials: true,
        signals: ["graphql endpoint", "websocket stream"],
      });
      toast.success(`已生成 ${res.count} 条可证伪验证假设`);
      await refreshAll();
    } catch (e) {
      toast.error(`生成失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleCreateDemoWorkflow = async () => {
    try {
      await v3Api.createWorkflow({
        name: `自主评估工作流 · ${taskId}`,
        task_id: taskId,
        steps: [
          { step_key: "recon", title: "攻击面基线盘点", step_type: "action" },
          { step_key: "auth_gate", title: "人工审批高阶验证步骤", step_type: "approval" },
          { step_key: "poc_verify", title: "无状态沙盒 PoC 复验", step_type: "verify" },
        ],
      });
      toast.success("已创建 Durable Workflow 实例");
      await refreshAll();
    } catch (e) {
      toast.error(`创建失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleApprove = async (runId: string, stepId: string, decision: "approve" | "reject") => {
    try {
      await v3Api.approveWorkflowStep(runId, stepId, decision, decision === "approve" ? "已确认授权边界" : "拒绝高风险动作");
      toast.success(decision === "approve" ? "已批准并推进工作流" : "已拒绝并终止步骤");
      await refreshAll();
    } catch (e) {
      toast.error(`审批失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleRunBenchmark = async () => {
    try {
      const rep = await v3Api.runV3Benchmark();
      setBenchResult(rep);
      toast.success(`v3 靶场基准完成：F1 ${(rep.f1_score * 100).toFixed(0)}% · 误报 ${rep.false_positives}`);
    } catch (e) {
      toast.error(`Benchmark 执行失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleVerifySpec = async () => {
    try {
      const out = await v3Api.runVerifySpec({ title: "Manual HTTP Check", url: verifyUrl, expected_status: 200 });
      setVerifyOut(out as unknown as Record<string, unknown>);
      toast.success(`沙盒验证完成：${out.verdict}`);
    } catch (e) {
      toast.error(`验证失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleStaticBridge = async () => {
    try {
      const out = await v3Api.runStaticToDynamic({ source_text: staticCode, base_url: targetUrl, filename: "snippet.py" });
      setStaticOut(out as unknown as Record<string, unknown>);
      toast.success(`已提取 ${out.routes.length} 条路由 · ${out.sinks.length} 个危险汇点`);
    } catch (e) {
      toast.error(`分析失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleAddPrincipal = async () => {
    if (!newPrincipalName.trim()) return;
    try {
      const prn = await v3Api.createPrincipal(newPrincipalName.trim(), newPrincipalRole);
      toast.success(`已签发主体 ${prn.name}（令牌仅展示一次）：${prn.token.slice(0, 14)}…`);
      setNewPrincipalName("");
      await refreshAll();
    } catch (e) {
      toast.error(`创建失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-5">
      {/* Tactical Hero */}
      <section className="ops-hero rounded-2xl p-5 md:p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <Badge variant="outline" className="border-primary/40 bg-primary/10 font-mono text-[10px] text-primary">
                RIDDLE v3.0
              </Badge>
              <span className="flex items-center gap-1.5 text-emerald-500 text-xs">
                <span className="ops-pulse-dot" aria-hidden />
                Zero-Trust 控制面在线
              </span>
            </div>
            <h1 className="font-semibold text-2xl tracking-tight">假设树与自主验证作战台</h1>
            <p className="max-w-2xl text-muted-foreground text-sm">
              统一掌控 Hypothesis Tree 攻击链图谱、Durable Workflow 审批挂起恢复、无状态沙盒验证器与六大高阶能力引擎。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={taskId}
              onChange={(e) => setTaskId(e.target.value)}
              placeholder="任务 ID"
              className="h-9 w-36 bg-background/80 font-mono text-xs"
            />
            <Button variant="outline" size="sm" onClick={() => void refreshAll()} disabled={loading}>
              <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
              刷新
            </Button>
            <Button size="sm" onClick={() => void handleSeed()}>
              <Sparkles className="mr-1.5 size-3.5" />
              生成假设树
            </Button>
          </div>
        </div>

        {/* Live Telemetry Strip */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>沙盒执行面</span>
              <Cpu className="size-3.5 text-primary" />
            </div>
            <div className="ops-kpi-value mt-1.5 flex items-center gap-2 font-semibold text-lg">
              <span>{sandbox?.sandbox.active_backend === "container" ? "OCI Container" : "Hardened Local"}</span>
              <Badge variant={sandbox?.sandbox.zero_trust_isolation ? "default" : "secondary"} className="text-[10px]">
                {sandbox?.sandbox.zero_trust_isolation ? "强隔离" : "降级"}
              </Badge>
            </div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>Identity Broker</span>
              <KeyRound className="size-3.5 text-emerald-500" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">
              {sandbox?.identity_broker.zero_secret_mode ? "零明文代注" : "未启用"}
            </div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>Durable 工作流</span>
              <GitBranch className="size-3.5 text-sky-400" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">{workflows.length}</div>
          </div>
          <div className="ops-surface rounded-xl p-3.5">
            <div className="flex items-center justify-between text-muted-foreground text-xs">
              <span>已注册 v3 工具</span>
              <ShieldCheck className="size-3.5 text-amber-400" />
            </div>
            <div className="ops-kpi-value mt-1.5 font-semibold text-lg">{sandbox?.registered_v3_tools.length ?? 0}</div>
          </div>
        </div>
      </section>

      <Tabs defaultValue="graph" className="w-full">
        <TabsList className="grid w-full grid-cols-2 md:w-auto md:grid-cols-4">
          <TabsTrigger value="graph">
            <GitBranch className="mr-1.5 size-3.5" />
            假设树图谱
          </TabsTrigger>
          <TabsTrigger value="workflows">
            <Activity className="mr-1.5 size-3.5" />
            工作流与审批
          </TabsTrigger>
          <TabsTrigger value="capabilities">
            <FlaskConical className="mr-1.5 size-3.5" />
            验证器与能力台
          </TabsTrigger>
          <TabsTrigger value="governance">
            <Lock className="mr-1.5 size-3.5" />
            沙盒与 RBAC 审计
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Interactive Hypothesis Tree Graph */}
        <TabsContent value="graph" className="mt-4">
          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <Card className="ops-surface overflow-hidden">
              <CardHeader className="flex flex-row items-center justify-between pb-3">
                <div>
                  <CardTitle className="text-base">可证伪假设树（Hypothesis Tree）</CardTitle>
                  <CardDescription>点击节点查看判定标准；支持缩放、拖拽与迷你导航图。</CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Input
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="目标 URL"
                    className="h-8 w-52 font-mono text-xs"
                  />
                </div>
              </CardHeader>
              <CardContent className="p-0">
                <div className="ops-grid-bg h-[440px] w-full border-t border-border">
                  {nodes.length === 0 ? (
                    <div className="flex h-full flex-col items-center justify-center gap-3 text-muted-foreground text-sm">
                      <Sparkles className="size-8 text-primary/60" />
                      <span>当前任务暂无假设节点，点击右上角「生成假设树」初始化攻击面推理。</span>
                    </div>
                  ) : (
                    <ReactFlowProvider>
                      <ReactFlow
                        nodes={nodes}
                        edges={edges}
                        fitView
                        onNodeClick={(_, n) => {
                          const found = hypotheses.find((h) => h.id === n.id) ?? null;
                          setSelectedNode(found);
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
                <CardTitle className="text-base">节点详情检查器</CardTitle>
                <CardDescription>证伪条件与优先级</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                {selectedNode ? (
                  <>
                    <div className="flex items-center justify-between">
                      <Badge variant="outline" className="font-mono text-[10px]">{selectedNode.dimension}</Badge>
                      <Badge>{STATUS_STYLE[selectedNode.status]?.label ?? selectedNode.status}</Badge>
                    </div>
                    <p className="font-medium leading-snug">{selectedNode.title}</p>
                    <div className="space-y-1 text-muted-foreground text-xs">
                      <div className="font-medium text-foreground">推理依据</div>
                      <p>{selectedNode.rationale || "—"}</p>
                    </div>
                    <div className="space-y-1 text-muted-foreground text-xs">
                      <div className="font-medium text-emerald-500">成立标准</div>
                      <p>{selectedNode.success_criteria || "—"}</p>
                    </div>
                    <div className="space-y-1 text-muted-foreground text-xs">
                      <div className="font-medium text-amber-500">排除标准</div>
                      <p>{selectedNode.failure_criteria || "—"}</p>
                    </div>
                    <div className="grid grid-cols-2 gap-2 pt-2 font-mono text-xs">
                      <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                        <div className="text-muted-foreground">优先级</div>
                        <div className="font-semibold text-sm">{Math.round(selectedNode.priority)}</div>
                      </div>
                      <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                        <div className="text-muted-foreground">置信度</div>
                        <div className="font-semibold text-sm">{(selectedNode.confidence * 100).toFixed(0)}%</div>
                      </div>
                    </div>
                  </>
                ) : (
                  <p className="text-muted-foreground text-xs">在左侧图谱中点击任意假设节点查看详情。</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 2: Durable Workflows & Human Approval */}
        <TabsContent value="workflows" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-muted-foreground text-sm">持久化检查点与零阻塞人工审批挂起/恢复。</p>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => void v3Api.recoverWorkflows().then((r) => { toast.success(`已恢复 ${r.recovered} 条中断工作流`); void refreshAll(); })}>
                <RotateCcw className="mr-1.5 size-3.5" />
                崩溃恢复
              </Button>
              <Button size="sm" onClick={() => void handleCreateDemoWorkflow()}>
                <Plus className="mr-1.5 size-3.5" />
                新建审批工作流
              </Button>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {workflows.length === 0 ? (
              <Card className="ops-surface md:col-span-2">
                <CardContent className="flex items-center justify-center py-12 text-muted-foreground text-sm">
                  暂无持久化工作流，点击「新建审批工作流」体验挂起与一键审批。
                </CardContent>
              </Card>
            ) : (
              workflows.map((wf) => (
                <Card key={wf.id} className="ops-surface">
                  <CardHeader className="pb-2">
                    <div className="flex items-center justify-between gap-2">
                      <CardTitle className="text-sm">{wf.name}</CardTitle>
                      <Badge variant={wf.state === "completed" ? "default" : wf.state === "awaiting_approval" ? "destructive" : "secondary"}>
                        {wf.state}
                      </Badge>
                    </div>
                    <CardDescription className="font-mono text-[11px]">{wf.id} · task={wf.task_id || "global"}</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    {wf.steps.map((s) => (
                      <div key={s.id} className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2 text-xs">
                        <div className="space-y-0.5">
                          <div className="font-medium">{s.step_index + 1}. {s.title}</div>
                          <div className="font-mono text-[10px] text-muted-foreground">{s.step_type} · {s.state}</div>
                        </div>
                        {s.step_type === "approval" && s.state !== "completed" && s.state !== "cancelled" && (
                          <div className="flex gap-1.5">
                            <Button size="sm" variant="default" className="h-7 px-2 text-xs" onClick={() => void handleApprove(wf.id, s.id, "approve")}>
                              <CheckCircle2 className="mr-1 size-3" />批准
                            </Button>
                            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => void handleApprove(wf.id, s.id, "reject")}>
                              <XCircle className="mr-1 size-3" />拒绝
                            </Button>
                          </div>
                        )}
                      </div>
                    ))}
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        {/* Tab 3: Verification Spec & Capabilities Workbench */}
        <TabsContent value="capabilities" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Live v3 能力靶场 Benchmark</CardTitle>
              <CardDescription>动态拉起本地多场景靶场，实测越权矩阵、并发竞态、GraphQL 与多跳攻击链。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Button onClick={() => void handleRunBenchmark()} size="sm">
                <Play className="mr-1.5 size-3.5" />
                运行 v3 Benchmark
              </Button>
              {benchResult && (
                <div className="space-y-3">
                  <div className="grid grid-cols-4 gap-2 font-mono text-xs">
                    <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                      <div className="text-muted-foreground">Recall</div>
                      <div className="font-semibold text-emerald-500 text-sm">{(benchResult.recall * 100).toFixed(0)}%</div>
                    </div>
                    <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                      <div className="text-muted-foreground">Precision</div>
                      <div className="font-semibold text-emerald-500 text-sm">{(benchResult.precision * 100).toFixed(0)}%</div>
                    </div>
                    <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                      <div className="text-muted-foreground">F1</div>
                      <div className="font-semibold text-primary text-sm">{(benchResult.f1_score * 100).toFixed(0)}%</div>
                    </div>
                    <div className="rounded-lg border border-border/70 bg-muted/40 p-2">
                      <div className="text-muted-foreground">误报</div>
                      <div className="font-semibold text-sm">{benchResult.false_positives}</div>
                    </div>
                  </div>
                  <div className="space-y-1 text-xs">
                    {Object.entries(benchResult.results).map(([k, ok]) => (
                      <div key={k} className="flex items-center justify-between rounded border border-border/60 px-2.5 py-1.5 font-mono">
                        <span>{k}</span>
                        <Badge variant={ok ? "default" : "destructive"} className="text-[10px]">{ok ? "PASS" : "FAIL"}</Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">无状态沙盒 Verification Spec</CardTitle>
              <CardDescription>将候选发现编译为可复现断言，在隔离沙盒中跑通即实证。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex gap-2">
                <Input value={verifyUrl} onChange={(e) => setVerifyUrl(e.target.value)} className="font-mono text-xs" />
                <Button size="sm" onClick={() => void handleVerifySpec()}>运行断言</Button>
              </div>
              {verifyOut && (
                <pre className="max-h-48 overflow-auto rounded-lg border border-border/70 bg-muted/40 p-3 font-mono text-[11px]">
                  {JSON.stringify(verifyOut, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>

          <Card className="ops-surface lg:col-span-2">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">灰白盒动静桥接（Static-to-Dynamic Bridge）</CardTitle>
              <CardDescription>粘贴后端或前端片段，自动识别路由、鉴权守卫缺失与危险汇点。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Textarea value={staticCode} onChange={(e) => setStaticCode(e.target.value)} className="min-h-24 font-mono text-xs" />
              <Button size="sm" variant="secondary" onClick={() => void handleStaticBridge()}>
                提取动态验证假设
              </Button>
              {staticOut && (
                <pre className="max-h-56 overflow-auto rounded-lg border border-border/70 bg-muted/40 p-3 font-mono text-[11px]">
                  {JSON.stringify(staticOut, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 4: Zero-Trust RBAC & Audit Trail */}
        <TabsContent value="governance" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">多主体 RBAC 令牌管理</CardTitle>
              <CardDescription>按 admin / operator / reviewer / auditor 签发最小权限主体令牌。</CardDescription>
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

          <Card className="ops-surface">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-1.5 text-base">
                <ShieldAlert className="size-4 text-primary" />
                不可篡改审计日志
              </CardTitle>
              <CardDescription>记录工作流审批、RBAC 变更等关键动作。</CardDescription>
            </CardHeader>
            <CardContent className="max-h-72 space-y-1.5 overflow-auto">
              {auditEvents.map((ev) => (
                <div key={ev.id} className="rounded-lg border border-border/70 bg-muted/30 px-3 py-2 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-primary">{ev.action}</span>
                    <span className="text-muted-foreground">{ev.actor}</span>
                  </div>
                  <div className="text-muted-foreground">
                    {ev.resource_type}#{ev.resource_id} · {ev.created_at.slice(0, 19).replace("T", " ")}
                  </div>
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
