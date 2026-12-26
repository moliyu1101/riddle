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
  Target,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { AutonomyGraphView } from "@/components/autonomy-graph-view";
import { InlineInterceptBar } from "@/components/inline-intercept-bar";
import { MetricStrip } from "@/components/riddle-ui";
import { StatusBadge } from "@/components/status-badge";
import { TaskAssistantDrawer } from "@/components/task-assistant-drawer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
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
import { type TaskTimelineResponse, v3Api } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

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
  action?: string;
}

interface LiveEscalationItem {
  finding_id: string;
  title?: string;
}

interface BoardPayload {
  live_workers?: LiveWorkerItem[];
  live_escalations?: LiveEscalationItem[];
  stats?: Record<string, number>;
  concurrency?: number;
  worker_summary?: { running?: number; escalating?: number; idle?: number };
  throttle?: { cap?: number };
  tab_summary?: Record<string, number>;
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
  } | null>(null);
  const [intentsData, setIntentsData] = React.useState<TaskIntentsResponse | null>(null);
  const [credentials, setCredentials] = React.useState<TaskCredentialItem[]>([]);
  const [intercepts, setIntercepts] = React.useState<InterceptItem[]>([]);

  const [modelInfo, setModelInfo] = React.useState<TaskModelSwitchInfo | null>(null);
  const [inputReqInfo, setInputReqInfo] = React.useState<{ pending_count: number; conversation_id: string }>({
    pending_count: 0,
    conversation_id: "",
  });
  const [modelPopoverOpen, setModelPopoverOpen] = React.useState(false);
  const [customModelInput, setCustomModelInput] = React.useState("");
  const [switchingModel, setSwitchingModel] = React.useState(false);

  const [loading, setLoading] = React.useState(true);
  const [editOpen, setEditOpen] = React.useState(false);

  const [traceTarget, setTraceTarget] = React.useState<{ id: string; label: string } | null>(null);
  const [traceEvents, setTraceEvents] = React.useState<Array<Record<string, unknown>>>([]);
  const [traceLoading, setTraceLoading] = React.useState(false);

  // Trusted Task Timeline (loaded strictly on-demand, zero polling overhead)
  const [timelineData, setTimelineData] = React.useState<TaskTimelineResponse | null>(null);
  const [timelineLoading, setTimelineLoading] = React.useState(false);

  const loadTimeline = React.useCallback(async () => {
    if (!taskId) return;
    setTimelineLoading(true);
    try {
      setTimelineData(await v3Api.getTaskTimeline(taskId));
    } catch {
      setTimelineData(null);
    } finally {
      setTimelineLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    if (activeTab === "timeline") {
      void loadTimeline();
    }
  }, [activeTab, loadTimeline]);

  // Lightweight core poll: only task + board + pending input requests/intercepts.
  // Heavy tab payloads (targets, findings, killsweeps, graph, intents, credentials) load strictly on demand!
  const loadCore = React.useCallback(
    async (quiet = false) => {
      if (!taskId) return;
      if (!quiet) setLoading(true);
      try {
        const [tRes, bRes, icRes, irRes] = await Promise.allSettled([
          riddleApi.getTask(taskId),
          riddleApi.getTaskBoard(taskId),
          riddleApi.listIntercepts({ task_id: taskId, status: "pending" }),
          riddleApi.listTaskInputRequests(taskId, "pending"),
        ]);
        if (tRes.status === "fulfilled") setTask(tRes.value);
        if (bRes.status === "fulfilled") setBoard(bRes.value as BoardPayload);
        if (icRes.status === "fulfilled") setIntercepts(icRes.value.items ?? []);
        if (irRes.status === "fulfilled") {
          setInputReqInfo({
            pending_count: irRes.value.pending_count ?? 0,
            conversation_id: irRes.value.conversation_id ?? "",
          });
        }
      } finally {
        setLoading(false);
      }
    },
    [taskId],
  );

  const loadTabData = React.useCallback(
    async (tab: string) => {
      if (!taskId) return;
      if (tab === "targets") {
        try {
          setTargets(await riddleApi.getTaskTargets(taskId, targetStatus, 200));
        } catch {}
      } else if (tab === "findings") {
        const [fRes, kRes] = await Promise.allSettled([
          riddleApi.listTaskFindings(taskId, { limit: 200 }),
          riddleApi.listKillsweeps(taskId),
        ]);
        if (fRes.status === "fulfilled") setFindings(extractFindings(fRes.value));
        if (kRes.status === "fulfilled") setKillsweeps(kRes.value);
      } else if (tab === "graph") {
        const [gRes, grRes, itRes] = await Promise.allSettled([
          riddleApi.getGoals(taskId),
          riddleApi.getFusionGraph(taskId),
          riddleApi.listTaskIntents(taskId),
        ]);
        if (gRes.status === "fulfilled") setGoals(gRes.value.goals ?? []);
        if (grRes.status === "fulfilled") setGraphData(grRes.value);
        if (itRes.status === "fulfilled") setIntentsData(itRes.value);
      } else if (tab === "vault") {
        const [crRes, icRes] = await Promise.allSettled([
          riddleApi.listTaskCredentials(taskId),
          riddleApi.listIntercepts({ task_id: taskId }),
        ]);
        if (crRes.status === "fulfilled") setCredentials(crRes.value);
        if (icRes.status === "fulfilled") setIntercepts(icRes.value.items ?? []);
      }
    },
    [taskId, targetStatus],
  );

  const isTaskRunning = task?.status === "running";

  React.useEffect(() => {
    void loadCore(false);
    const intervalMs = isTaskRunning ? 8000 : 25000;
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void loadCore(true);
    }, intervalMs);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void loadCore(true);
        void loadTabData(activeTab);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [loadCore, loadTabData, activeTab, isTaskRunning]);

  React.useEffect(() => {
    void loadTabData(activeTab);
    if (activeTab === "sessions" || activeTab === "timeline" || activeTab === "workspace") {
      return;
    }
    const intervalMs = isTaskRunning ? 10000 : 25000;
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void loadTabData(activeTab);
    }, intervalMs);
    return () => clearInterval(timer);
  }, [activeTab, loadTabData, isTaskRunning]);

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
      toast.success(opt.inherit_global ? "已恢复跟随全局模型" : `已切换为 ${res.model_info.current_model}`);
      await loadCore(true);
    } catch (err) {
      toast.error(`切换失败：${err instanceof Error ? err.message : String(err)}`);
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
      toast.success(status === "passed" ? (res.killsweep_triggered ? "已采纳并触发通杀" : "已采纳") : "已忽略");
      await loadCore(true);
    } catch (err) {
      toast.error(`复审失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleExportSarif = async () => {
    if (!task) return;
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
      toast.success("已导出 SARIF 2.1.0 报告");
    } catch (e) {
      toast.error(`SARIF 导出失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  if (!taskId) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-12 text-center">
        <p className="text-sm text-muted-foreground">缺少任务 ID 参数</p>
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
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      {/* Compact Sticky Mission Control Bar (52px) */}
      <header className="flex h-13 shrink-0 items-center justify-between gap-2 border-b border-border/75 bg-background/90 px-4 backdrop-blur-md">
        <div className="flex min-w-0 items-center gap-2">
          <Button variant="ghost" size="icon" className="size-8 shrink-0" asChild>
            <Link href="/function/tasks" title="返回任务列表">
              <ArrowLeft className="size-4" />
            </Link>
          </Button>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="truncate font-semibold text-sm md:text-base">
                {task?.name || (loading ? "加载中…" : taskId)}
              </h1>
              {task ? <StatusBadge domain="task" value={task.status} dot /> : null}
            </div>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {inputReqInfo.pending_count > 0 ? (
            <Button
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 border-amber-500/45 bg-amber-500/10 text-xs text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
              asChild
            >
              <Link href={inputReqInfo.conversation_id ? `/chat?c=${encodeURIComponent(inputReqInfo.conversation_id)}` : "/chat"}>
                <span>有 {inputReqInfo.pending_count} 项待补充</span>
                <span>→ 智能对话</span>
              </Link>
            </Button>
          ) : null}
          <Popover open={modelPopoverOpen} onOpenChange={setModelPopoverOpen}>
            <PopoverTrigger asChild>
              <Button variant="outline" size="sm" className="h-8 gap-1.5 font-mono text-xs">
                <Brain className="size-3.5 text-muted-foreground" />
                <span className="hidden max-w-[140px] truncate md:inline">
                  {modelInfo?.current_model || "默认模型"}
                </span>
                <ChevronDown className="size-3 text-muted-foreground" />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-76 space-y-2 p-3">
              <div className="font-medium text-xs">实时切换当前任务模型</div>
              <div className="max-h-48 space-y-1 overflow-y-auto">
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
                        active ? "bg-accent font-medium" : "hover:bg-muted",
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
                  placeholder="自定义模型名…"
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

          {task ? (
            task.status === "running" ? (
              <Button variant="outline" size="sm" className="h-8 gap-1 text-xs" onClick={() => void handleControl("pause")}>
                <Pause className="size-3.5" /> 暂停
              </Button>
            ) : (
              <Button size="sm" className="h-8 gap-1 text-xs" onClick={() => void handleControl("start")}>
                <Play className="size-3.5" /> 启动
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
              <DropdownMenuContent align="end" className="w-44 text-xs">
                <DropdownMenuItem onClick={() => void loadCore(true)}>
                  <RefreshCw className="mr-2 size-3.5" /> 刷新状态
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setEditOpen(true)}>
                  <Pencil className="mr-2 size-3.5" /> 编辑配置
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onClick={() =>
                    void riddleApi.downloadTaskReportsExport(task.id, "md").catch((e) => toast.error(String(e)))
                  }
                >
                  <Download className="mr-2 size-3.5" /> 导出 Markdown 报告
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void handleExportSarif()}>
                  <Download className="mr-2 size-3.5" /> 导出 SARIF 2.1.0
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => void riddleApi.exportTaskArchiveZip(task.id).catch((e) => toast.error(String(e)))}
                >
                  <Download className="mr-2 size-3.5" /> 导出归档 (.zip)
                </DropdownMenuItem>
                {task.status === "running" || task.status === "paused" ? (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem className="text-destructive focus:text-destructive" onClick={() => void handleControl("stop")}>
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

      {/* Scrollable Mission Content */}
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4 md:px-6">
        <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-4">
          <AutonomousPipelineBanner task={task} onUpdated={() => loadCore(true)} />

          <MetricStrip
            items={[
              {
                label: "目标推进",
                value: `${doneTargets} / ${totalTargets}`,
                icon: Target,
                hint: `完成度 ${progressPct}%`,
              },
              {
                label: "活跃并发",
                value: `${board?.worker_summary?.running ?? liveWorkers.length} / ${board?.throttle?.cap ?? task?.concurrency ?? 3}`,
                icon: Bot,
                accentClass: liveWorkers.length > 0 ? "text-emerald-500" : undefined,
                hint: `深化链路 ${board?.worker_summary?.escalating ?? liveEscalations.length}`,
              },
              {
                label: "待复审漏洞",
                value: pendingReview,
                icon: ShieldAlert,
                accentClass: pendingReview > 0 ? "text-amber-500" : undefined,
                hint: `总发现 ${Number(stats.findings_total ?? findings.length)} · 已采纳 ${passedCount}`,
              },
              {
                label: "边界审批 / 目标",
                value: pendingIntercepts.length,
                icon: Flag,
                accentClass: pendingIntercepts.length > 0 ? "text-amber-500" : undefined,
                hint: board?.goal_summary?.configured
                  ? `验收 ${board.goal_summary.met_count ?? 0}/${board.goal_summary.total ?? 0}`
                  : `凭据 ${credentials.length} · 通杀 ${killsweeps.length}`,
              },
            ]}
          />

          <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
            <TabsList className="h-auto w-full flex-wrap justify-start gap-0.5 bg-muted/45 p-1 sm:w-auto">
              <TabsTrigger value="sessions" className="h-7 px-3 text-xs">
                对话协同
              </TabsTrigger>
              <TabsTrigger value="targets" className="h-7 px-3 text-xs">
                目标队列 ({totalTargets})
              </TabsTrigger>
              <TabsTrigger value="graph" className="h-7 px-3 text-xs">
                蜂群图谱
              </TabsTrigger>
              <TabsTrigger value="timeline" className="h-7 px-3 text-xs">
                可信时间线
              </TabsTrigger>
              <TabsTrigger value="findings" className="h-7 px-3 text-xs">
                漏洞发现 ({Number(stats.findings_total ?? findings.length)})
              </TabsTrigger>
              <TabsTrigger value="workspace" className="h-7 px-3 text-xs">
                工作空间
              </TabsTrigger>
              <TabsTrigger value="vault" className="h-7 px-3 text-xs">
                凭据与护栏
                {pendingIntercepts.length > 0 ? (
                  <span className="ml-1.5 rounded-full bg-amber-500 px-1.5 py-0 text-[10px] text-white">
                    {pendingIntercepts.length}
                  </span>
                ) : null}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="sessions" className="space-y-4">
              {liveEscalations.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {liveEscalations.map((esc) => (
                    <div
                      key={esc.finding_id}
                      className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs"
                    >
                      <Flame className="size-3.5 text-amber-500" />
                      <span className="max-w-[260px] truncate">{esc.title || esc.finding_id}</span>
                      <button
                        type="button"
                        className="text-amber-700 hover:underline dark:text-amber-300"
                        onClick={() => void riddleApi.cancelEscalation(taskId, esc.finding_id).then(() => loadCore(true))}
                      >
                        取消
                      </button>
                    </div>
                  ))}
                </div>
              ) : null}
              <TaskSessionsTab
                taskId={taskId}
                initialSessionKey={initialSession}
                onOverviewLoaded={(ov: TaskSessionsOverviewResponse) => setModelInfo(ov.model_info)}
              />
            </TabsContent>

            <TabsContent value="targets" className="space-y-3">
              <div className="flex items-center justify-between">
                <Select value={targetStatus} onValueChange={setTargetStatus}>
                  <SelectTrigger className="h-8 w-36 bg-background text-xs">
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
                <span className="font-mono text-xs text-muted-foreground">{targets.length} 条目标</span>
              </div>
              <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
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
                        <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                          暂无匹配目标
                        </TableCell>
                      </TableRow>
                    ) : (
                      targets.map((t) => (
                        <TableRow key={t.id}>
                          <TableCell className="max-w-[340px]">
                            <div className="truncate font-mono font-medium text-xs">{t.url || t.host}</div>
                            <div className="truncate text-[11px] text-muted-foreground">{t.title || t.ip || "—"}</div>
                          </TableCell>
                          <TableCell className="text-xs">{t.school || t.org || "—"}</TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {Number(t.priority_score ?? 0).toFixed(1)}
                          </TableCell>
                          <TableCell>
                            <Badge variant={t.status === "done" ? "default" : "secondary"} className="text-[10px]">
                              {t.status}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex gap-1">
                              <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void openTrace(t.id, t.url || t.host)}>
                                <History className="mr-1 size-3" /> 轨迹
                              </Button>
                              {t.status === "queued" || t.status === "scanning" ? (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-7 text-xs"
                                  onClick={() => void riddleApi.skipTaskTarget(taskId, t.id).then(() => loadCore(true))}
                                >
                                  <ShieldBan className="mr-1 size-3" /> 跳过
                                </Button>
                              ) : null}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
              <P1SpecialSurfacesPanel taskId={taskId} onAssetsUpdated={() => loadCore(true)} />
            </TabsContent>

            <TabsContent value="graph" className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/80 bg-card px-4 py-2.5 text-xs">
                <div className="flex items-center gap-2">
                  <GitBranch className="size-4 text-primary" />
                  <span className="font-medium">双图与证据血缘</span>
                  <span className="font-mono text-muted-foreground">
                    节点 {graphData?.nodes?.length ?? 0} · 边 {graphData?.edges?.length ?? 0}
                  </span>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  onClick={async () => {
                    await riddleApi.rebuildFusionGraph(taskId);
                    toast.success("双图已重建");
                    await loadCore(true);
                  }}
                >
                  <RefreshCw className="mr-1 size-3" /> 重建双图
                </Button>
              </div>
              <AutonomyGraphView taskId={taskId} />
              <IntentFrontierPanel taskId={taskId} data={intentsData} onRefresh={() => loadCore(true)} />
            </TabsContent>

            <TabsContent value="timeline" className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/80 bg-card px-4 py-3 text-xs">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-semibold">可信任务时间线</span>
                  {timelineData ? (
                    <>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        期望状态: {timelineData.requested_status}
                      </Badge>
                      <Badge
                        variant={timelineData.runtime_confirmed_status === "running" ? "default" : "secondary"}
                        className="font-mono text-[10px]"
                      >
                        运行确认: {timelineData.runtime_confirmed_status}
                      </Badge>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        模式: {timelineData.execution_mode}
                      </Badge>
                      <span className="text-muted-foreground tabular-nums">
                        预算 {timelineData.budget_used_tokens.toLocaleString()} / {timelineData.max_token_budget.toLocaleString()}
                      </span>
                      <span className="text-muted-foreground tabular-nums">
                        已核验 {timelineData.verified_count} · 未决 {timelineData.unresolved_count} · 迟到拦截 {timelineData.stale_rejections}
                      </span>
                    </>
                  ) : null}
                </div>
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void loadTimeline()} disabled={timelineLoading}>
                  <RefreshCw className={cn("mr-1 size-3", timelineLoading && "animate-spin")} /> 刷新时间线
                </Button>
              </div>

              <div className="divide-y divide-border/60 rounded-xl border border-border/80 bg-card">
                {timelineLoading && !timelineData ? (
                  <div className="py-10 text-center text-xs text-muted-foreground">正在聚合权威状态与证据版本…</div>
                ) : (timelineData?.events ?? []).length === 0 ? (
                  <div className="py-10 text-center text-xs text-muted-foreground">暂无可追溯事件。</div>
                ) : (
                  (timelineData?.events ?? []).map((ev) => (
                    <div key={ev.id} className="flex flex-wrap items-center gap-2.5 px-4 py-2.5 text-xs">
                      <Badge
                        variant={ev.category === "stale_rejection" ? "destructive" : "outline"}
                        className="shrink-0 font-mono text-[10px]"
                      >
                        {ev.category}
                      </Badge>
                      <span className="min-w-0 flex-1 truncate font-medium">{ev.summary}</span>
                      {ev.evidence_version != null ? (
                        <Badge variant="secondary" className="font-mono text-[10px]">v{ev.evidence_version}</Badge>
                      ) : null}
                      <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{ev.actor || "system"}</span>
                      <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                        {(ev.timestamp || "").slice(0, 19).replace("T", " ")}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </TabsContent>

            <TabsContent value="findings" className="space-y-3">
              <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>漏洞标题与目标</TableHead>
                      <TableHead>等级 / 证据</TableHead>
                      <TableHead>复审状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {findings.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="h-24 text-center text-xs text-muted-foreground">
                          暂未发现漏洞线索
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
                              <div className="truncate font-mono text-[11px] text-muted-foreground">{f.target_url}</div>
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-1.5">
                                <StatusBadge domain="severity" value={sev} />
                                {f.fusion_evidence?.tier_label ? (
                                  <Badge variant="outline" className="text-[10px]">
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
                                <Button size="icon" variant="ghost" className="size-7" title="采纳" onClick={() => void handleQuickReview(f, "passed")}>
                                  <Check className="size-3.5 text-emerald-600" />
                                </Button>
                                <Button size="icon" variant="ghost" className="size-7" title="忽略" onClick={() => void handleQuickReview(f, "rejected")}>
                                  <X className="size-3.5 text-destructive" />
                                </Button>
                                <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                                  <Link href={`/function/findings/detail?id=${encodeURIComponent(f.id)}`}>详情</Link>
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })
                    )}
                  </TableBody>
                </Table>
              </div>
            </TabsContent>

            <TabsContent value="workspace">
              <TaskWorkspaceTab taskId={taskId} />
            </TabsContent>

            <TabsContent value="vault" className="space-y-4">
              <InlineInterceptBar items={pendingIntercepts} onDecided={() => loadCore(true)} />
              <CredentialVaultPanel taskId={taskId} credentials={credentials} onRefresh={() => loadCore(true)} />

              <div className="space-y-2 rounded-xl border border-border/80 bg-card p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-medium text-sm">
                    <Flag className="size-4 text-primary" /> 验收目标闸门
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-xs"
                    onClick={async () => {
                      const res = await riddleApi.suggestGoals({ task_id: taskId });
                      await riddleApi.saveGoals(taskId, res.goals ?? []);
                      await riddleFetch(`/fusion/goals/${encodeURIComponent(taskId)}/evaluate`, { method: "POST" });
                      toast.success(`已自动拆解 ${res.count} 条验收目标`);
                      await loadCore(true);
                    }}
                  >
                    <Sparkles className="size-3" /> 智能拆解
                  </Button>
                </div>
                {goals.length > 0 ? (
                  <div className="space-y-1.5">
                    {goals.map((g, idx) => (
                      <div key={idx} className="flex items-center justify-between gap-2 rounded-lg border bg-muted/15 px-3 py-2 text-xs">
                        <div className="min-w-0">
                          <div className="truncate font-medium">{String(g.title ?? "")}</div>
                          <div className="truncate text-[11px] text-muted-foreground">{String(g.criteria ?? "")}</div>
                        </div>
                        <Badge variant={g.status === "achieved" ? "default" : "secondary"} className="shrink-0 text-[10px]">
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
                ) : (
                  <p className="text-xs text-muted-foreground">尚未配置验收目标，点击「智能拆解」自动生成。</p>
                )}
              </div>

              <P3GovernancePanel taskId={taskId} />
            </TabsContent>
          </Tabs>
        </div>
      </div>

      <CreateTaskDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        editTask={task}
        onCreated={async () => {
          await loadCore(true);
        }}
      />

      <Sheet open={Boolean(traceTarget)} onOpenChange={(o) => !o && setTraceTarget(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>目标执行轨迹</SheetTitle>
            <SheetDescription className="truncate font-mono text-xs">{traceTarget?.label}</SheetDescription>
          </SheetHeader>
          <div className="mt-4 space-y-2">
            {traceLoading ? (
              <p className="py-10 text-center text-xs text-muted-foreground">加载轨迹中…</p>
            ) : traceEvents.length === 0 ? (
              <p className="py-10 text-center text-xs text-muted-foreground">暂无轨迹记录</p>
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
    <React.Suspense fallback={<div className="p-8 text-center text-sm text-muted-foreground">加载任务控制室…</div>}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
