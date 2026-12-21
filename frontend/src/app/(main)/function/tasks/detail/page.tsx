"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  Bot,
  Brain,
  Check,
  CheckCircle2,
  ChevronDown,
  Download,
  Flag,
  Flame,
  GitBranch,
  History,
  MoreHorizontal,
  Pause,
  Pencil,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  Sparkles,
  Square,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { InlineInterceptBar } from "@/components/inline-intercept-bar";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  type InterceptItem,
  type KillsweepItem,
  type RiddleFinding,
  type RiddleTarget,
  type RiddleTask,
  type TaskCredentialItem,
  type TaskIntentsResponse,
  type TaskModelSwitchInfo,
  type TaskSessionsOverviewResponse,
  riddleApi,
  riddleFetch,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

import { AutonomyGraphView } from "@/components/autonomy-graph-view";
import { TaskAssistantDrawer } from "@/components/task-assistant-drawer";
import { CreateTaskDialog } from "../_components/create-task-dialog";
import { AutonomousPipelineBanner } from "./_components/autonomous-pipeline-banner";
import { CredentialVaultPanel, IntentFrontierPanel } from "./_components/dual-track-panels";
import { P1SpecialSurfacesPanel } from "./_components/p1-surfaces-panel";
import { P3GovernancePanel } from "./_components/p3-governance-panel";
import { TaskSessionsTab } from "./_components/task-sessions-tab";
import { TaskWorkspaceTab } from "./_components/task-workspace-tab";

interface LiveWorkerItem {
  worker_id?: string;
  target_id?: string;
  target?: string;
  url?: string;
  host?: string;
  status?: string;
  action?: string;
  phase?: string;
  progress?: number;
}

interface LiveEscalationItem {
  finding_id: string;
  title?: string;
  action?: string;
}

interface BoardPayload {
  task_status?: string;
  live_workers?: LiveWorkerItem[];
  live_escalations?: LiveEscalationItem[];
  stats?: Record<string, number>;
  vuln_dist?: Array<{ type: string; count: number }>;
  concurrency?: number;
  worker_summary?: { running?: number; escalating?: number; idle?: number };
  throttle?: { cap?: number; llm_under_cooldown?: boolean };
  tab_summary?: Record<string, number>;
  events?: Array<Record<string, unknown>>;
  goal_summary?: { configured?: boolean; total?: number; met_count?: number; achieved?: number; summary?: string } | null;
}

function extractFindings(res: { items?: RiddleFinding[] } | RiddleFinding[]): RiddleFinding[] {
  return Array.isArray(res) ? res : res.items ?? [];
}

function TaskDetailInner() {
  const searchParams = useSearchParams();
  const taskId = searchParams.get("id") ?? "";
  const initialTab = searchParams.get("tab") || "sessions";
  const initialSession = searchParams.get("session") || undefined;

  const [activeTab, setActiveTab] = React.useState(initialTab);
  const [task, setTask] = React.useState<RiddleTask | null>(null);
  const [board, setBoard] = React.useState<BoardPayload | null>(null);
  const [targets, setTargets] = React.useState<RiddleTarget[]>([]);
  const [targetStatus, setTargetStatus] = React.useState("all");
  const [findings, setFindings] = React.useState<RiddleFinding[]>([]);
  const [killsweeps, setKillsweeps] = React.useState<KillsweepItem[]>([]);
  const [goals, setGoals] = React.useState<Array<Record<string, unknown>>>([]);
  const [graphData, setGraphData] = React.useState<{
    nodes: Array<Record<string, unknown>>;
    edges: Array<Record<string, unknown>>;
    coverage: Record<string, unknown>;
  } | null>(null);
  const [intentsData, setIntentsData] = React.useState<TaskIntentsResponse | null>(null);
  const [credentials, setCredentials] = React.useState<TaskCredentialItem[]>([]);
  const [intercepts, setIntercepts] = React.useState<InterceptItem[]>([]);

  // Header Live Model Switcher State
  const [modelInfo, setModelInfo] = React.useState<TaskModelSwitchInfo | null>(null);
  const [modelPopoverOpen, setModelPopoverOpen] = React.useState(false);
  const [customModelInput, setCustomModelInput] = React.useState("");
  const [switchingModel, setSwitchingModel] = React.useState(false);

  const [loading, setLoading] = React.useState(true);
  const [editOpen, setEditOpen] = React.useState(false);

  // Target Trace Drawer
  const [traceTarget, setTraceTarget] = React.useState<{ id: string; label: string } | null>(null);
  const [traceEvents, setTraceEvents] = React.useState<Array<Record<string, unknown>>>([]);
  const [traceLoading, setTraceLoading] = React.useState(false);

  const loadCore = React.useCallback(
    async (quiet = false) => {
      if (!taskId) return;
      if (!quiet) setLoading(true);
      try {
        const [tRes, bRes, tgRes, fRes, kRes, gRes, grRes, itRes, crRes, icRes, ssRes] = await Promise.allSettled([
          riddleApi.getTask(taskId),
          riddleApi.getTaskBoard(taskId),
          riddleApi.getTaskTargets(taskId, targetStatus, 200),
          riddleApi.listTaskFindings(taskId, { limit: 200 }),
          riddleApi.listKillsweeps(taskId),
          riddleApi.getGoals(taskId),
          riddleApi.getFusionGraph(taskId),
          riddleApi.listTaskIntents(taskId),
          riddleApi.listTaskCredentials(taskId),
          riddleApi.listIntercepts({ task_id: taskId }),
          riddleApi.listTaskSessions(taskId),
        ]);
        if (tRes.status === "fulfilled") setTask(tRes.value);
        if (bRes.status === "fulfilled") setBoard(bRes.value as BoardPayload);
        if (tgRes.status === "fulfilled") setTargets(tgRes.value);
        if (fRes.status === "fulfilled") setFindings(extractFindings(fRes.value));
        if (kRes.status === "fulfilled") setKillsweeps(kRes.value);
        if (gRes.status === "fulfilled") setGoals(gRes.value.goals ?? []);
        if (grRes.status === "fulfilled") setGraphData(grRes.value);
        if (itRes.status === "fulfilled") setIntentsData(itRes.value);
        if (crRes.status === "fulfilled") setCredentials(crRes.value);
        if (icRes.status === "fulfilled") setIntercepts(icRes.value.items ?? []);
        if (ssRes.status === "fulfilled") setModelInfo(ssRes.value.model_info);
      } finally {
        setLoading(false);
      }
    },
    [taskId, targetStatus],
  );

  React.useEffect(() => {
    void loadCore(false);
    const timer = setInterval(() => void loadCore(true), 7000);
    return () => clearInterval(timer);
  }, [loadCore]);

  const handleControl = async (action: "start" | "pause" | "stop") => {
    if (!task) return;
    try {
      if (action === "start") await riddleApi.startTask(task.id);
      else if (action === "pause") await riddleApi.pauseTask(task.id);
      else await riddleApi.stopTask(task.id);
      toast.success(action === "start" ? "任务已启动" : action === "pause" ? "任务已暂停" : "任务已停止");
      await loadCore(true);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSwitchTaskModel = async (opt: {
    inherit_global?: boolean;
    model?: string;
    base_url?: string;
    protocol?: string;
    key_ref?: string;
  }) => {
    setSwitchingModel(true);
    try {
      const res = await riddleApi.switchTaskModel(taskId, opt);
      setModelInfo(res.model_info);
      setModelPopoverOpen(false);
      setCustomModelInput("");
      toast.success(
        opt.inherit_global ? "已恢复跟随全局激活模型" : `任务模型已实时切换为：${res.model_info.current_model}`,
      );
      await loadCore(true);
    } catch (err) {
      toast.error(`切换模型失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSwitchingModel(false);
    }
  };

  const openTrace = async (targetId: string, label: string) => {
    setTraceTarget({ id: targetId, label });
    setTraceLoading(true);
    setTraceEvents([]);
    try {
      const res = await riddleApi.getTargetTrace(taskId, targetId, 200);
      setTraceEvents(res.events ?? []);
    } finally {
      setTraceLoading(false);
    }
  };

  const handleQuickReview = async (f: RiddleFinding, status: "passed" | "rejected") => {
    try {
      const res = await riddleApi.reviewFinding(f.id, { user_status: status });
      toast.success(status === "passed" ? (res.killsweep_triggered ? "复审通过并已触发通杀" : "复审通过") : "已驳回");
      await loadCore(true);
    } catch (err) {
      toast.error(`复审失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  if (!taskId) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-12 text-center">
        <p className="text-muted-foreground text-sm">缺少任务 ID 参数</p>
        <Button variant="outline" size="sm" asChild>
          <Link href="/function/tasks">返回任务列表</Link>
        </Button>
      </div>
    );
  }

  const liveWorkers = board?.live_workers ?? [];
  const liveEscalations = board?.live_escalations ?? [];
  const stats = board?.stats ?? {};
  const totalTargets = Number(stats.total_targets ?? task?.total_targets ?? 0);
  const doneTargets = Number(stats.done_targets ?? task?.stats?.done_targets ?? 0);
  const progressPct = totalTargets > 0 ? Math.min(100, Math.round((doneTargets / totalTargets) * 100)) : 0;
  const pendingReview = Number(board?.tab_summary?.review ?? task?.pending_user_review ?? 0);
  const passedCount = Number(board?.tab_summary?.submit ?? task?.stats?.user_passed ?? 0);
  const pendingIntercepts = intercepts.filter((it) => it.status === "pending");

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Clean Sticky Header with Live Model Switcher */}
      <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b bg-background/90 px-4 backdrop-blur-md lg:px-6">
        <div className="flex min-w-0 items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Separator orientation="vertical" className="h-4" />
          <Button variant="ghost" size="icon" className="size-8" asChild>
            <Link href="/function/tasks" title="返回任务列表">
              <ArrowLeft className="size-4" />
            </Link>
          </Button>
          <h1 className="truncate font-semibold text-base">{task?.name || (loading ? "加载中…" : taskId)}</h1>
          <Badge variant="secondary" className="hidden font-mono text-[11px] sm:inline-flex">
            {taskId.slice(0, 10)}
          </Badge>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {/* Top-Bar Live Task Model Switcher */}
          <Popover open={modelPopoverOpen} onOpenChange={setModelPopoverOpen}>
            <PopoverTrigger asChild>
              <Button variant="outline" size="sm" className="h-8 gap-1.5 font-mono text-xs">
                <Brain className="size-3.5 text-muted-foreground" />
                <span className="max-w-[160px] truncate">
                  {modelInfo?.current_model || "默认模型"}
                </span>
                {!modelInfo?.inherit_global ? (
                  <Badge variant="secondary" className="px-1 py-0 text-[9px]">
                    专属
                  </Badge>
                ) : null}
                <ChevronDown className="size-3 text-muted-foreground" />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 space-y-2.5 p-3">
              <div className="font-medium text-xs">实时切换当前任务模型（无需重启任务）</div>
              <div className="max-h-52 space-y-1 overflow-y-auto">
                {(modelInfo?.options ?? []).map((opt) => {
                  const active =
                    (opt.inherit_global && modelInfo?.inherit_global) ||
                    (!opt.inherit_global && !modelInfo?.inherit_global && modelInfo?.current_model === opt.model);
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      disabled={switchingModel}
                      onClick={() =>
                        void handleSwitchTaskModel({
                          inherit_global: opt.inherit_global,
                          model: opt.model,
                          base_url: opt.base_url,
                          protocol: opt.protocol,
                          key_ref: opt.key_ref,
                        })
                      }
                      className={cn(
                        "flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left text-xs",
                        active ? "bg-accent font-medium text-accent-foreground" : "hover:bg-muted",
                      )}
                    >
                      <span className="truncate font-mono">{opt.label}</span>
                      {active ? <Check className="size-3.5 shrink-0 text-primary" /> : null}
                    </button>
                  );
                })}
              </div>

              <div className="flex gap-1.5 border-t pt-2">
                <Input
                  className="h-7 font-mono text-xs"
                  placeholder="或输入指定模型名…"
                  value={customModelInput}
                  onChange={(e) => setCustomModelInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && customModelInput.trim()) {
                      void handleSwitchTaskModel({ inherit_global: false, model: customModelInput.trim() });
                    }
                  }}
                />
                <Button
                  size="sm"
                  className="h-7 px-2.5 text-xs"
                  disabled={switchingModel || !customModelInput.trim()}
                  onClick={() => void handleSwitchTaskModel({ inherit_global: false, model: customModelInput.trim() })}
                >
                  切换
                </Button>
              </div>
            </PopoverContent>
          </Popover>

          {task ? <StatusBadge domain="task" value={task.status} dot /> : null}

          {task ? (
            task.status === "running" ? (
              <Button variant="outline" size="sm" className="h-8" onClick={() => void handleControl("pause")}>
                <Pause className="mr-1 size-3.5" /> 暂停
              </Button>
            ) : (
              <Button size="sm" className="h-8" onClick={() => void handleControl("start")}>
                <Play className="mr-1 size-3.5" /> 启动
              </Button>
            )
          ) : null}

          {task ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="icon" className="size-8">
                  <MoreHorizontal className="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-44">
                <DropdownMenuItem onClick={() => void loadCore(true)}>
                  <RefreshCw className="mr-2 size-3.5" /> 刷新任务状态
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setEditOpen(true)}>
                  <Pencil className="mr-2 size-3.5" /> 编辑任务配置
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() =>
                    void riddleApi
                      .downloadTaskReportsExport(task.id, "md")
                      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
                  }
                >
                  <Download className="mr-2 size-3.5" /> 导出漏洞报告包
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() =>
                    void riddleApi
                      .exportTaskArchiveZip(task.id)
                      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
                  }
                >
                  <Download className="mr-2 size-3.5" /> 导出归档 (.zip)
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={async () => {
                    try {
                      const res = await fetch(`/api/v1/tasks/${encodeURIComponent(task.id)}/sarif`, { credentials: "include" });
                      if (!res.ok) throw new Error(`HTTP ${res.status}`);
                      const blob = new Blob([JSON.stringify(await res.json(), null, 2)], { type: "application/sarif+json" });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = url;
                      a.download = `riddle-${task.id}.sarif`;
                      a.click();
                      URL.revokeObjectURL(url);
                      toast.success("已导出 SARIF 2.1.0 报告（仅含独立复现确认漏洞）");
                    } catch (e) {
                      toast.error(`SARIF 导出失败：${e instanceof Error ? e.message : String(e)}`);
                    }
                  }}
                >
                  <Download className="mr-2 size-3.5" /> 导出 SARIF 2.1.0
                </DropdownMenuItem>
                {task.status === "running" || task.status === "paused" ? (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem className="text-destructive" onClick={() => void handleControl("stop")}>
                      <Square className="mr-2 size-3.5" /> 停止任务
                    </DropdownMenuItem>
                  </>
                ) : null}
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}
          {task ? (
            <TaskAssistantDrawer
              taskId={task.id}
              taskName={task.name}
              taskStatus={task.status}
              onTaskMutated={() => void loadCore(true)}
            />
          ) : null}
        </div>
      </header>

      <div className="flex flex-1 flex-col gap-4 p-4 md:px-6 md:py-4">
        {task?.program_profile?.task_brief ? (
          <p className="text-muted-foreground text-xs">{task.program_profile.task_brief}</p>
        ) : null}

        {/* Autonomous Reverse -> Cyberspace Scope Confirm Banner (shown only when active/awaiting) */}
        <AutonomousPipelineBanner task={task} onUpdated={() => loadCore(true)} />

        {/* Streamlined Reference-Style Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
          <TabsList className="h-auto flex-wrap">
            <TabsTrigger value="sessions">会话</TabsTrigger>
            <TabsTrigger value="overview">总览</TabsTrigger>
            <TabsTrigger value="workspace">工作空间</TabsTrigger>
            <TabsTrigger value="findings">
              发现{findings.length > 0 ? `（${findings.length}）` : ""}
            </TabsTrigger>
            <TabsTrigger value="graph">探索链路</TabsTrigger>
            <TabsTrigger value="targets">
              测试资产{targets.length > 0 ? `（${targets.length}）` : ""}
            </TabsTrigger>
            <TabsTrigger value="intercepts" className="gap-1.5">
              拦截审批
              {pendingIntercepts.length > 0 ? (
                <span className="rounded-full bg-amber-500 px-1.5 py-0.5 font-mono text-[10px] text-white leading-none">
                  {pendingIntercepts.length}
                </span>
              ) : null}
            </TabsTrigger>
            <TabsTrigger value="killsweep">复测与治理</TabsTrigger>
          </TabsList>

          {/* ── TAB 1 (DEFAULT): MULTI-AGENT LIVE SESSIONS ── */}
          <TabsContent value="sessions">
            <TaskSessionsTab
              taskId={taskId}
              initialSessionKey={initialSession}
              onOverviewLoaded={(ov: TaskSessionsOverviewResponse) => {
                setModelInfo(ov.model_info);
              }}
            />
          </TabsContent>

          {/* ── TAB 2: MISSION OVERVIEW (STAT CARDS + WORKERS + GOALS + CONFIG) ── */}
          <TabsContent value="overview" className="space-y-4">
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
              <Card>
                <CardHeader className="pb-1">
                  <CardDescription className="text-xs">目标推进进度</CardDescription>
                  <CardTitle className="text-xl tabular-nums">
                    {doneTargets} / {totalTargets}
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-1">
                  <Progress value={progressPct} className="h-1.5" />
                  <div className="text-[11px] text-muted-foreground">完成 {progressPct}%</div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-1">
                  <CardDescription className="text-xs">在跑 Worker / 并发上限</CardDescription>
                  <CardTitle className="text-xl tabular-nums">
                    {board?.worker_summary?.running ?? liveWorkers.length} /{" "}
                    {board?.throttle?.cap ?? task?.concurrency ?? 3}
                  </CardTitle>
                </CardHeader>
                <CardContent className="text-[11px] text-muted-foreground">
                  扩大危害 {board?.worker_summary?.escalating ?? liveEscalations.length}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-1">
                  <CardDescription className="text-xs">待人工复审</CardDescription>
                  <CardTitle className="text-xl text-amber-600 tabular-nums dark:text-amber-400">
                    {pendingReview}
                  </CardTitle>
                </CardHeader>
                <CardContent className="text-[11px] text-muted-foreground">总线索 {findings.length} 条</CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-1">
                  <CardDescription className="text-xs">复审通过 / 通杀</CardDescription>
                  <CardTitle className="text-xl text-emerald-600 tabular-nums dark:text-emerald-400">
                    {passedCount} / {killsweeps.length}
                  </CardTitle>
                </CardHeader>
                <CardContent className="text-[11px] text-muted-foreground">支持公文 Word 与归档导出</CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-1">
                  <CardDescription className="text-xs">融合验收目标</CardDescription>
                  <CardTitle className="text-xl tabular-nums">
                    {board?.goal_summary?.configured
                      ? `${board.goal_summary.met_count ?? board.goal_summary.achieved ?? 0} / ${board.goal_summary.total ?? 0}`
                      : "未设"}
                  </CardTitle>
                </CardHeader>
                <CardContent className="truncate text-[11px] text-muted-foreground">
                  {board?.goal_summary?.summary || "支持自动拆解验收指标"}
                </CardContent>
              </Card>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Active Workers Quick List */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Bot className="size-4" /> 活跃 Worker 状态
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  {liveWorkers.length === 0 ? (
                    <p className="py-6 text-center text-muted-foreground text-xs">当前无在跑 Worker</p>
                  ) : (
                    liveWorkers.map((w, idx) => {
                      const tid = w.target_id || w.worker_id || String(idx);
                      const label = w.url || w.target || w.host || tid;
                      return (
                        <div key={tid} className="flex items-center justify-between gap-2 rounded-lg border p-3 text-xs">
                          <div className="min-w-0 flex-1">
                            <div className="truncate font-mono font-medium">{label}</div>
                            <div className="mt-0.5 truncate text-muted-foreground">{w.action || "正在探测…"}</div>
                          </div>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setActiveTab("sessions");
                            }}
                          >
                            进入会话
                          </Button>
                        </div>
                      );
                    })
                  )}
                  {liveEscalations.map((esc) => (
                    <div
                      key={esc.finding_id}
                      className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 p-2.5 text-xs"
                    >
                      <span className="flex items-center gap-1.5 truncate">
                        <Flame className="size-3.5 text-amber-500" /> {esc.title || esc.finding_id}
                      </span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void riddleApi.cancelEscalation(taskId, esc.finding_id).then(() => loadCore(true))}
                      >
                        取消扩大
                      </Button>
                    </div>
                  ))}
                </CardContent>
              </Card>

              {/* Goals & Config Summary */}
              <Card>
                <CardHeader className="flex flex-row items-center justify-between pb-2">
                  <div>
                    <CardTitle className="flex items-center gap-1.5 text-base">
                      <Flag className="size-4" /> 验收目标与任务配置
                    </CardTitle>
                  </div>
                  <div className="flex gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        const res = await riddleApi.suggestGoals({ task_id: taskId });
                        await riddleApi.saveGoals(taskId, res.goals ?? []);
                        await riddleFetch(`/fusion/goals/${encodeURIComponent(taskId)}/evaluate`, { method: "POST" });
                        toast.success(`已自动拆解并保存 ${res.count} 条验收目标`);
                        await loadCore(true);
                      }}
                    >
                      <Sparkles className="mr-1 size-3.5" /> 自动拆解目标
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => setEditOpen(true)}>
                      <Pencil className="mr-1 size-3.5" /> 编辑任务
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs">
                  {goals.length > 0 ? (
                    <div className="space-y-1.5">
                      {goals.map((g, idx) => (
                        <div key={idx} className="flex items-center justify-between rounded border px-3 py-2">
                          <div className="min-w-0">
                            <div className="truncate font-medium">{String(g.title ?? "")}</div>
                            <div className="truncate text-[11px] text-muted-foreground">{String(g.criteria ?? "")}</div>
                          </div>
                          <Badge variant={g.status === "achieved" ? "default" : "secondary"}>
                            {g.status === "achieved" ? (
                              <span className="flex items-center gap-1">
                                <CheckCircle2 className="size-3" /> 达成
                              </span>
                            ) : (
                              "推进中"
                            )}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  ) : null}

                  <div className="grid grid-cols-2 gap-2 rounded-lg border bg-muted/20 p-3 text-[11px]">
                    <div>轨道：{task?.track_mode || "hybrid"}</div>
                    <div>并发 / 深挖：{task?.concurrency} / {task?.deepen_cap}</div>
                    <div>角色凭据：{credentials.length} 个</div>
                    <div>限速：{task?.program_profile?.rps ? `${task.program_profile.rps} rps` : "自适应"}</div>
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ── TAB 3: UNPACKED ARTIFACT & WORKSPACE EXPLORER ── */}
          <TabsContent value="workspace">
            <TaskWorkspaceTab taskId={taskId} />
          </TabsContent>

          {/* ── TAB 4: TASK FINDINGS ── */}
          <TabsContent value="findings">
            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>漏洞标题与目标</TableHead>
                      <TableHead>等级 / 证据门禁</TableHead>
                      <TableHead>复审状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {findings.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="h-24 text-center text-muted-foreground text-sm">
                          本任务暂未发现漏洞线索。
                        </TableCell>
                      </TableRow>
                    ) : (
                      findings.map((f) => {
                        const sev = f.review?.effective_severity || f.severity_claimed || "中危";
                        return (
                          <TableRow key={f.id}>
                            <TableCell className="max-w-[360px]">
                              <Link
                                href={`/function/findings/detail?id=${encodeURIComponent(f.id)}`}
                                className="block truncate font-medium text-sm hover:text-primary hover:underline"
                              >
                                {f.title}
                              </Link>
                              <div className="truncate font-mono text-muted-foreground text-xs">{f.target_url}</div>
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-1.5">
                                <StatusBadge domain="severity" value={sev} />
                                {f.fusion_evidence?.tier_label ? (
                                  <Badge variant="outline" className="text-[11px]">
                                    {f.fusion_evidence.tier_label}
                                  </Badge>
                                ) : null}
                              </div>
                            </TableCell>
                            <TableCell>
                              <StatusBadge
                                domain="finding"
                                value={f.review?.user_status || f.review?.verdict || f.status || "pending"}
                                dot
                              />
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button size="sm" variant="ghost" onClick={() => void handleQuickReview(f, "passed")}>
                                  <Check className="size-3.5 text-emerald-600" />
                                </Button>
                                <Button size="sm" variant="ghost" onClick={() => void handleQuickReview(f, "rejected")}>
                                  <X className="size-3.5 text-destructive" />
                                </Button>
                                <Button size="sm" variant="outline" asChild>
                                  <Link href={`/function/findings/detail?id=${encodeURIComponent(f.id)}`}>
                                    血缘与详情
                                  </Link>
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── TAB 5: EXPLORATION CHAIN & DUAL GRAPH ── */}
          <TabsContent value="graph" className="space-y-4">
            <AutonomyGraphView taskId={taskId} />
            <IntentFrontierPanel taskId={taskId} data={intentsData} onRefresh={() => loadCore(true)} />
            <Card>
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <div>
                  <CardTitle className="flex items-center gap-1.5 text-base">
                    <GitBranch className="size-4" /> 资产图 × 探索图覆盖度
                  </CardTitle>
                  <CardDescription>节点 {graphData?.nodes?.length ?? 0} · 血缘边 {graphData?.edges?.length ?? 0}</CardDescription>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    await riddleApi.rebuildFusionGraph(taskId);
                    toast.success("双图已重建");
                    await loadCore(true);
                  }}
                >
                  <RefreshCw className="mr-1.5 size-3.5" /> 重建双图
                </Button>
              </CardHeader>
            </Card>
          </TabsContent>

          {/* ── TAB 6: ASSETS, VAULT & SPECIAL SURFACES ── */}
          <TabsContent value="targets" className="space-y-4">
            <Tabs defaultValue="queue" className="space-y-3">
              <TabsList>
                <TabsTrigger value="queue">目标队列（{targets.length}）</TabsTrigger>
                <TabsTrigger value="vault">多角色凭据库（{credentials.length}）</TabsTrigger>
                <TabsTrigger value="surfaces">契约·小程序·后台作业</TabsTrigger>
              </TabsList>

              <TabsContent value="queue" className="space-y-3">
                <div className="flex items-center justify-between">
                  <Select value={targetStatus} onValueChange={setTargetStatus}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部状态</SelectItem>
                      <SelectItem value="alive">探测中</SelectItem>
                      <SelectItem value="done">已完成</SelectItem>
                      <SelectItem value="dead">硬骨头</SelectItem>
                      <SelectItem value="skipped">已跳过</SelectItem>
                    </SelectContent>
                  </Select>
                  <span className="text-muted-foreground text-xs">共 {targets.length} 条目标</span>
                </div>

                <Card>
                  <CardContent className="p-0">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>目标 URL / 标题</TableHead>
                          <TableHead>归属</TableHead>
                          <TableHead>优先级</TableHead>
                          <TableHead>状态</TableHead>
                          <TableHead className="text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {targets.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={5} className="h-24 text-center text-muted-foreground text-sm">
                              暂无匹配目标
                            </TableCell>
                          </TableRow>
                        ) : (
                          targets.map((t) => (
                            <TableRow key={t.id}>
                              <TableCell className="max-w-[320px]">
                                <div className="truncate font-mono font-medium text-xs">{t.url || t.host}</div>
                                <div className="truncate text-muted-foreground text-xs">{t.title || t.ip || "—"}</div>
                              </TableCell>
                              <TableCell className="text-xs">{t.school || t.org || "—"}</TableCell>
                              <TableCell className="text-xs tabular-nums">
                                {Number(t.priority_score ?? 0).toFixed(1)}
                              </TableCell>
                              <TableCell>
                                <Badge variant={t.status === "done" ? "default" : "secondary"}>{t.status}</Badge>
                              </TableCell>
                              <TableCell className="text-right">
                                <div className="inline-flex gap-1">
                                  <Button variant="ghost" size="sm" onClick={() => void openTrace(t.id, t.url || t.host)}>
                                    <History className="mr-1 size-3.5" /> 轨迹
                                  </Button>
                                  {t.status === "queued" || t.status === "scanning" ? (
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      onClick={() =>
                                        void riddleApi.skipTaskTarget(taskId, t.id).then(() => loadCore(true))
                                      }
                                    >
                                      <ShieldBan className="mr-1 size-3.5" /> 跳过
                                    </Button>
                                  ) : null}
                                </div>
                              </TableCell>
                            </TableRow>
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="vault">
                <CredentialVaultPanel taskId={taskId} credentials={credentials} onRefresh={() => loadCore(true)} />
              </TabsContent>

              <TabsContent value="surfaces">
                <P1SpecialSurfacesPanel taskId={taskId} onAssetsUpdated={() => loadCore(true)} />
              </TabsContent>
            </Tabs>
          </TabsContent>

          {/* ── TAB 7: INLINE INTERCEPT APPROVALS ── */}
          <TabsContent value="intercepts" className="space-y-4">
            <InlineInterceptBar items={pendingIntercepts} onDecided={() => loadCore(true)} />
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldAlert className="size-4" /> 本任务敏感命令拦截台账
                </CardTitle>
                <CardDescription>待审批命令亦可在「会话」视图顶部直接一键放行或拒绝</CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>命令</TableHead>
                      <TableHead>拦截原因</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>时间</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {intercepts.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="h-24 text-center text-muted-foreground text-sm">
                          本任务暂无敏感命令拦截记录
                        </TableCell>
                      </TableRow>
                    ) : (
                      intercepts.map((ic) => (
                        <TableRow key={ic.id}>
                          <TableCell className="max-w-md truncate font-mono text-xs">{ic.command}</TableCell>
                          <TableCell className="text-muted-foreground text-xs">{ic.reason}</TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                ic.status === "approved"
                                  ? "default"
                                  : ic.status === "rejected"
                                    ? "destructive"
                                    : "secondary"
                              }
                            >
                              {ic.status}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-muted-foreground text-xs">{ic.created_at}</TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── TAB 8: KILLSWEEP & BUDGET GOVERNANCE ── */}
          <TabsContent value="killsweep" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">同款产品通杀扩展（{killsweeps.length}）</CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>通杀产品与源漏洞</TableHead>
                      <TableHead>测绘语句</TableHead>
                      <TableHead>命中资产 / 衍生洞</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {killsweeps.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="h-20 text-center text-muted-foreground text-xs">
                          人工复审通过通用产品漏洞后自动提炼指纹扩面
                        </TableCell>
                      </TableRow>
                    ) : (
                      killsweeps.map((k) => (
                        <TableRow key={k.id}>
                          <TableCell>
                            <div className="font-medium text-xs">{k.product_name || k.vuln_type}</div>
                            <div className="text-[11px] text-muted-foreground">{k.origin_title}</div>
                          </TableCell>
                          <TableCell className="max-w-xs truncate font-mono text-xs">{k.fofa_query || "—"}</TableCell>
                          <TableCell className="text-xs tabular-nums">
                            资产 {k.asset_count} · 衍生 {k.derived_count}
                          </TableCell>
                          <TableCell className="text-right">
                            {k.has_sites ? (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={async () => {
                                  await riddleApi.enqueueKillsweep(taskId, k.id, 3);
                                  toast.success("已入队 3 个同款站点");
                                  await loadCore(true);
                                }}
                              >
                                入队 3 站
                              </Button>
                            ) : null}
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            <P3GovernancePanel taskId={taskId} />
          </TabsContent>
        </Tabs>
      </div>

      <CreateTaskDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        editTask={task}
        onCreated={async () => {
          await loadCore(true);
        }}
      />

      {/* Target Trace Sheet */}
      <Sheet open={Boolean(traceTarget)} onOpenChange={(o) => !o && setTraceTarget(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>目标执行轨迹</SheetTitle>
            <SheetDescription className="truncate font-mono text-xs">{traceTarget?.label}</SheetDescription>
          </SheetHeader>
          <div className="mt-4 space-y-2">
            {traceLoading ? (
              <p className="py-10 text-center text-muted-foreground text-xs">正在加载轨迹…</p>
            ) : traceEvents.length === 0 ? (
              <p className="py-10 text-center text-muted-foreground text-xs">暂无轨迹记录</p>
            ) : (
              traceEvents.map((ev, idx) => (
                <div key={idx} className="space-y-1 rounded-lg border bg-muted/20 p-2.5 text-xs">
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {String(ev.kind ?? "trace")}
                    </Badge>
                    <span>{String(ev.ts ?? "").replace("T", " ").slice(0, 19)}</span>
                  </div>
                  <div className="break-all leading-relaxed">{String(ev.message ?? "")}</div>
                </div>
              ))
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}

export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={<div className="p-8 text-center text-muted-foreground text-sm">正在加载任务工作台…</div>}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
