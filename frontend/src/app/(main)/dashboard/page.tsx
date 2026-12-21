"use client";

import * as React from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  Bug,
  CheckCircle2,
  Cpu,
  Flame,
  KeyRound,
  Loader2,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
} from "lucide-react";
import { toast } from "sonner";

import { useCreateTaskModal } from "@/components/create-task-provider";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  riddleApi,
  type CveFeedItem,
  type FusionStatusResponse,
  type HardTargetsStats,
  type IntelStats,
  type RiddleTask,
  type RiddleVulnStats,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { v3Api, type AttentionInboxResponse, type SwarmOverviewResponse, type V3SandboxStatus } from "@/lib/v3-api";

const SRC_LABEL: Record<string, string> = {
  edusrc: "EduSRC",
  enterprise: "企业SRC",
};

const SOURCE_LABEL: Record<string, string> = {
  fofa: "测绘",
  manual: "清单",
  both: "测绘+清单",
  site: "单站协作",
};

type TaskFilter = "all" | "running" | "idle" | "done";

function getProgressPct(t: RiddleTask): number {
  const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
  const done = Number(t.stats?.done_targets ?? 0);
  if (total > 0) return Math.min(100, Math.round((done / total) * 100));
  if (typeof t.progress === "number") return Math.min(100, Math.max(0, Math.round(t.progress)));
  return 0;
}

export default function DashboardPage() {
  const { openCreateTask } = useCreateTaskModal();
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [vulnStats, setVulnStats] = React.useState<RiddleVulnStats | null>(null);
  const [vulns, setVulns] = React.useState<Array<Record<string, unknown>>>([]);
  const [hardStats, setHardStats] = React.useState<HardTargetsStats | null>(null);
  const [intelStats, setIntelStats] = React.useState<IntelStats | null>(null);
  const [fusion, setFusion] = React.useState<FusionStatusResponse | null>(null);
  const [cves, setCves] = React.useState<CveFeedItem[]>([]);
  const [logStats, setLogStats] = React.useState<{ total: number; errors: number; warns: number } | null>(null);
  const [skillCount, setSkillCount] = React.useState<number>(0);
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);
  const [swarm, setSwarm] = React.useState<SwarmOverviewResponse | null>(null);
  const [inbox, setInbox] = React.useState<AttentionInboxResponse | null>(null);

  const [taskFilter, setTaskFilter] = React.useState<TaskFilter>("all");
  const [taskSearch, setTaskSearch] = React.useState("");
  const [togglingId, setTogglingId] = React.useState<string>("");
  const [decidingId, setDecidingId] = React.useState<string>("");

  const loadAll = React.useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setRefreshing(true);
    try {
      const [tRes, vsRes, vRes, hsRes, isRes, fRes, cRes, lRes, sRes] = await Promise.allSettled([
        riddleApi.listTasks(),
        riddleApi.getVulnStats(),
        riddleApi.listVulns({ sort: "time_desc", limit: 6 }),
        riddleApi.getHardTargetsStats(),
        riddleApi.getIntelStats(),
        riddleApi.getFusionStatus(),
        riddleApi.getRecentCves(6),
        riddleApi.getRuntimeLogStats(),
        riddleApi.getSkillIndex(),
      ]);
      if (tRes.status === "fulfilled") setTasks(tRes.value);
      if (vsRes.status === "fulfilled") setVulnStats(vsRes.value);
      if (vRes.status === "fulfilled") setVulns(vRes.value.items ?? []);
      if (hsRes.status === "fulfilled") setHardStats(hsRes.value);
      if (isRes.status === "fulfilled") setIntelStats(isRes.value);
      if (fRes.status === "fulfilled") setFusion(fRes.value);
      if (cRes.status === "fulfilled") setCves(cRes.value.items ?? []);
      if (lRes.status === "fulfilled") setLogStats(lRes.value);
      if (sRes.status === "fulfilled") setSkillCount(sRes.value.count ?? 0);

      const [sbxRes, swRes, inbRes] = await Promise.allSettled([
        v3Api.getSandboxStatus(),
        v3Api.getSwarmOverview(),
        v3Api.getAttentionInbox(),
      ]);
      if (sbxRes.status === "fulfilled") setSandbox(sbxRes.value);
      if (swRes.status === "fulfilled") setSwarm(swRes.value);
      if (inbRes.status === "fulfilled") setInbox(inbRes.value);
    } catch (err) {
      toast.error(`加载态势失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll(false);
    const timer = setInterval(() => void loadAll(true), 12000);
    const onCreated = () => void loadAll(true);
    window.addEventListener("riddle:task-created", onCreated);
    return () => {
      clearInterval(timer);
      window.removeEventListener("riddle:task-created", onCreated);
    };
  }, [loadAll]);

  const handleToggleTask = async (task: RiddleTask) => {
    setTogglingId(task.id);
    try {
      if (task.status === "running") {
        await riddleApi.pauseTask(task.id);
        toast.success(`已暂停任务：${task.name}`);
      } else {
        await riddleApi.startTask(task.id);
        toast.success(`已启动任务：${task.name}`);
      }
      await loadAll(true);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTogglingId("");
    }
  };

  const handleApprovalDecision = async (itemId: string, decision: "approve" | "deny") => {
    setDecidingId(itemId);
    try {
      await v3Api.decideApproval({ source: "intercept", item_id: itemId, decision });
      toast.success(decision === "approve" ? "已放行该越界操作" : "已拒绝该越界操作");
      await loadAll(true);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDecidingId("");
    }
  };

  const runningCount = tasks.filter((t) => t.status === "running").length;
  const doneCount = tasks.filter((t) => t.status === "done").length;
  const pausedOrIdleCount = Math.max(0, tasks.length - runningCount - doneCount);
  const totalTargets = tasks.reduce((acc, t) => acc + Number(t.total_targets ?? t.stats?.total_targets ?? 0), 0);
  const pendingReviewTotal = tasks.reduce((acc, t) => acc + Number(t.pending_user_review ?? 0), 0);
  const totalRawVulns = tasks.reduce((acc, t) => acc + Number(t.total_vulns ?? 0), 0);
  const cfg = fusion?.config;
  const pendingApprovals = inbox?.boundary_approvals ?? [];
  const blockedItems = inbox?.blocked_items ?? [];
  const hasActionItems = pendingApprovals.length > 0 || blockedItems.length > 0;

  const filteredTasks = React.useMemo(() => {
    const q = taskSearch.trim().toLowerCase();
    return tasks.filter((t) => {
      if (taskFilter === "running" && t.status !== "running") return false;
      if (taskFilter === "done" && t.status !== "done") return false;
      if (taskFilter === "idle" && (t.status === "running" || t.status === "done")) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        (t.engine || "").toLowerCase().includes(q) ||
        (t.fofa_query || "").toLowerCase().includes(q)
      );
    });
  }, [tasks, taskFilter, taskSearch]);

  const sandboxLabel = sandbox?.sandbox.active_backend === "container" ? "OCI Container" : "Hardened Local";

  return (
    <div className="ops-fade-in flex flex-1 flex-col gap-5">
      {/* Command Header */}
      <section className="ops-hero rounded-2xl px-6 py-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="border-primary/40 bg-primary/10 font-mono text-[10px] tracking-wider text-primary">
                RIDDLE 1.0
              </Badge>
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                <span className="ops-pulse-dot" aria-hidden />
                {runningCount > 0 ? `蜂群运行中 · ${runningCount} 个任务` : "蜂群引擎就绪"}
              </span>
            </div>
            <h1 className="font-semibold text-2xl tracking-tight">作战总览</h1>
            <p className="text-muted-foreground text-sm">
              统一掌控挖掘任务、实证漏洞漏斗、蜂群运行态与安全护栏。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              className="gap-1.5 shadow-sm transition-transform active:scale-[0.97]"
              onClick={() => openCreateTask()}
            >
              <Plus className="size-4" />
              新建任务
            </Button>
            <Button variant="secondary" size="sm" className="gap-1.5" asChild>
              <Link href="/chat">
                <Sparkles className="size-3.5 text-primary" />
                AI 指挥台
              </Link>
            </Button>
            <Button variant="outline" size="sm" className="gap-1.5" asChild>
              <Link href="/function/findings">
                <Bug className="size-3.5" />
                漏洞复审
              </Link>
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="size-8"
              title="刷新态势"
              onClick={() => void loadAll(true)}
              disabled={refreshing}
            >
              <RefreshCw className={cn("size-3.5", refreshing && "animate-spin")} />
            </Button>
          </div>
        </div>
      </section>

      {/* Conditional Pending Action Strip (hidden completely when nothing needs approval) */}
      {hasActionItems && (
        <section className="rounded-xl border border-amber-500/35 bg-amber-500/5 px-4 py-3">
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-medium text-amber-700 dark:text-amber-300">
                <ShieldAlert className="size-4" />
                <span>待处理边界审批或阻塞项（{pendingApprovals.length + blockedItems.length}）</span>
              </div>
              <Link href="/system/intercept" className="text-xs text-primary hover:underline">
                查看全部审批 →
              </Link>
            </div>
            <div className="space-y-2">
              {pendingApprovals.slice(0, 3).map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-background/90 px-3 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono font-medium">{item.command || item.rule}</div>
                    <div className="truncate text-[11px] text-muted-foreground">{item.reason}</div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 px-2.5 text-xs"
                      disabled={decidingId === item.id}
                      onClick={() => void handleApprovalDecision(item.id, "approve")}
                    >
                      放行
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2.5 text-xs text-destructive hover:text-destructive"
                      disabled={decidingId === item.id}
                      onClick={() => void handleApprovalDecision(item.id, "deny")}
                    >
                      拒绝
                    </Button>
                  </div>
                </div>
              ))}
              {blockedItems.slice(0, 2).map((b) => (
                <div
                  key={b.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-background/90 px-3 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-medium">阻塞：{b.title || b.host}</div>
                    <div className="truncate text-[11px] text-muted-foreground">{b.reason || "需要解除外部阻塞"}</div>
                  </div>
                  <Badge variant="outline" className="shrink-0 text-[10px]">
                    {b.source}
                  </Badge>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* 4-Column Interactive Bento KPI Grid */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
        <Link href="/function/tasks" className="ops-card-interactive block rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>挖掘任务</span>
            <Target className="size-4 text-primary" />
          </div>
          <div className="ops-kpi-value mt-2 font-semibold text-2xl">
            {loading ? <Skeleton className="h-7 w-20" /> : `${runningCount} / ${tasks.length}`}
          </div>
          <div className="mt-1.5 text-xs text-muted-foreground">
            运行中 {runningCount} · 待命 {pausedOrIdleCount} · 目标 {totalTargets}
          </div>
        </Link>

        <Link href="/function/findings" className="ops-card-interactive block rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>漏洞实证漏斗</span>
            <Bug className="size-4 text-emerald-500" />
          </div>
          <div className="ops-kpi-value mt-2 font-semibold text-2xl">
            {loading ? <Skeleton className="h-7 w-16" /> : vulnStats?.total ?? 0}
          </div>
          <div className="mt-1.5 text-xs text-muted-foreground">
            待复审 {pendingReviewTotal} · 已提交 {vulnStats?.submitted ?? 0} · 总发现 {totalRawVulns}
          </div>
        </Link>

        <Link href="/function/workflows" className="ops-card-interactive block rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>蜂群与沙盒引擎</span>
            <Cpu className="size-4 text-sky-500" />
          </div>
          <div className="ops-kpi-value mt-2 flex items-baseline gap-2 font-semibold text-2xl">
            {loading ? (
              <Skeleton className="h-7 w-24" />
            ) : (
              <>
                <span>{swarm?.budget.active_bees ?? 0}</span>
                <span className="font-normal text-xs text-muted-foreground">/ {swarm?.budget.max_active_bees ?? 6} 工蜂</span>
              </>
            )}
          </div>
          <div className="mt-1.5 truncate font-mono text-[11px] text-muted-foreground">
            {sandboxLabel} · 12 原子原语
          </div>
        </Link>

        <Link href="/function/assets" className="ops-card-interactive block rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>跨任务情报与健康</span>
            <Flame className="size-4 text-amber-500" />
          </div>
          <div className="ops-kpi-value mt-2 font-semibold text-2xl">
            {loading ? <Skeleton className="h-7 w-16" /> : intelStats?.total ?? 0}
          </div>
          <div className="mt-1.5 text-xs text-muted-foreground">
            CVE {fusion?.intel_feed_count ?? 0} · 技能 {skillCount} · 异常 {logStats?.errors ?? 0}
          </div>
        </Link>
      </div>

      {/* Main 2:1 Operations Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Left 2/3: Interactive Tasks Table */}
        <Card className="flex flex-col lg:col-span-2">
          <CardHeader className="gap-3 pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base">近期挖掘任务</CardTitle>
                <CardDescription className="text-xs">支持 Web/API、APP、小程序与固件多源任务统一调度</CardDescription>
              </div>
              <Button variant="ghost" size="sm" className="h-7 text-xs" asChild>
                <Link href="/function/tasks">
                  全部任务 <ArrowRight className="ml-1 size-3.5" />
                </Link>
              </Button>
            </div>
            {tasks.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1 rounded-lg bg-muted/60 p-0.5 text-xs">
                  {(
                    [
                      { id: "all", label: `全部 (${tasks.length})` },
                      { id: "running", label: `运行中 (${runningCount})` },
                      { id: "idle", label: `待命 (${pausedOrIdleCount})` },
                      { id: "done", label: `已完成 (${doneCount})` },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setTaskFilter(tab.id)}
                      className={cn(
                        "ops-pill-tab rounded-md px-2.5 py-1 font-medium text-xs",
                        taskFilter === tab.id
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
                <div className="relative w-full sm:w-52">
                  <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                  <Input
                    value={taskSearch}
                    onChange={(e) => setTaskSearch(e.target.value)}
                    placeholder="筛选任务名 / 引擎…"
                    className="h-7.5 pl-8 text-xs"
                  />
                </div>
              </div>
            )}
          </CardHeader>
          <CardContent className="flex-1 p-0">
            {loading ? (
              <div className="space-y-2 p-4">
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
              </div>
            ) : filteredTasks.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
                <div className="flex size-11 items-center justify-center rounded-xl border bg-muted/40 text-muted-foreground">
                  <Target className="size-5" />
                </div>
                <div className="space-y-1">
                  <p className="font-medium text-sm">
                    {tasks.length === 0 ? "暂无挖掘任务" : "当前筛选条件下无匹配任务"}
                  </p>
                  <p className="text-muted-foreground text-xs">
                    {tasks.length === 0
                      ? "点击下方按钮统一新建任务，系统自动挂载蜂群引擎、安全策略与独立复核。"
                      : "切换状态标签或清空搜索关键词查看其它任务。"}
                  </p>
                </div>
                {tasks.length === 0 && (
                  <Button size="sm" className="mt-1 gap-1.5" onClick={() => openCreateTask()}>
                    <Plus className="size-4" />
                    新建第一个挖掘任务
                  </Button>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>任务名称</TableHead>
                      <TableHead>模式 / 来源</TableHead>
                      <TableHead className="w-[150px]">目标进度</TableHead>
                      <TableHead className="text-right">待审 / 漏洞</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredTasks.slice(0, 7).map((t) => {
                      const pct = getProgressPct(t);
                      const done = Number(t.stats?.done_targets ?? 0);
                      const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
                      const busy = togglingId === t.id;
                      return (
                        <TableRow key={t.id} className="transition-colors hover:bg-muted/35">
                          <TableCell className="font-medium">
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                              className="hover:text-primary hover:underline"
                            >
                              {t.name}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1">
                              <Badge variant="outline" className="text-[11px]">
                                {SRC_LABEL[t.src_type] ?? t.src_type}
                              </Badge>
                              <Badge variant="secondary" className="text-[11px] uppercase">
                                {t.engine || SOURCE_LABEL[t.target_source] || t.target_source}
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Progress value={pct} className="h-1.5 flex-1" />
                              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                                {done}/{total}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            <span className="font-medium text-amber-600 dark:text-amber-400">
                              {t.pending_user_review ?? 0}
                            </span>
                            <span className="text-muted-foreground"> / {t.total_vulns ?? 0}</span>
                          </TableCell>
                          <TableCell>
                            <StatusBadge domain="task" value={t.status} dot />
                          </TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 text-xs"
                              disabled={busy}
                              onClick={() => void handleToggleTask(t)}
                            >
                              {busy ? (
                                <Loader2 className="mr-1 size-3.5 animate-spin" />
                              ) : t.status === "running" ? (
                                <Pause className="mr-1 size-3.5" />
                              ) : (
                                <Play className="mr-1 size-3.5" />
                              )}
                              {t.status === "running" ? "暂停" : "启动"}
                            </Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Right 1/3: Security Platform Status (Clean, NO role_routing 0/1/2/3 bug!) */}
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base">安全底座与防护状态</CardTitle>
              <Link href="/system/governance" className="text-xs text-primary hover:underline">
                治理中心
              </Link>
            </div>
            <CardDescription className="text-xs">实时护栏门禁、隔离执行面与外部协同协议</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5">
              <span className="flex items-center gap-2 font-medium">
                <ShieldCheck className="size-3.5 text-emerald-500" />
                证据复核硬门禁
              </span>
              <Badge variant={cfg?.evidence_gate_hard ? "default" : "secondary"} className="text-[11px]">
                {cfg?.evidence_gate_hard ? "强拦截" : "仅标记"}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5">
              <span className="flex items-center gap-2 font-medium">
                <ShieldAlert className="size-3.5 text-sky-500" />
                授权范围守卫
              </span>
              <Badge variant={cfg?.scope_guard_hard ? "default" : "secondary"} className="text-[11px]">
                {cfg?.scope_guard_hard ? "强拦截" : "仅分类"}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5">
              <span className="flex items-center gap-2 font-medium">
                <Activity className="size-3.5 text-violet-500" />
                实证流量留痕
              </span>
              <Badge variant={cfg?.traffic_enabled ? "default" : "secondary"} className="text-[11px]">
                {cfg?.traffic_enabled ? "已开启" : "已关闭"}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5">
              <span className="flex items-center gap-2 font-medium">
                <Cpu className="size-3.5 text-primary" />
                沙盒执行隔离
              </span>
              <span className="font-mono text-[11px] font-medium">{sandboxLabel}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5">
              <span className="flex items-center gap-2 font-medium">
                <KeyRound className="size-3.5 text-emerald-500" />
                凭据代注保护
              </span>
              <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                {sandbox?.identity_broker.zero_secret_mode ? "零明文托管" : "已就绪"}
              </span>
            </div>
            <Link
              href="/system/mcp"
              className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2.5 transition-colors hover:border-primary/40 hover:bg-accent/40"
            >
              <span className="flex items-center gap-2 font-medium">
                <Radio className="size-3.5 text-amber-500" />
                双向 MCP 服务
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">riddle-1.0-mcp →</span>
            </Link>
          </CardContent>
        </Card>
      </div>

      {/* Bottom 2-Column Intelligence Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="text-base">已复核漏洞速览</CardTitle>
              <CardDescription className="text-xs">经独立复核确认的漏洞资产，支持 SARIF 2.1.0 与 Word 导出</CardDescription>
            </div>
            <Button variant="ghost" size="sm" className="h-7 text-xs" asChild>
              <Link href="/function/findings">
                查看全部 <ArrowRight className="ml-1 size-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {vulns.length === 0 ? (
              <div className="flex h-24 items-center justify-center rounded-lg border border-dashed text-xs text-muted-foreground">
                暂无已确认漏洞记录。
              </div>
            ) : (
              vulns.slice(0, 5).map((v) => {
                const sev = String(v.effective_severity ?? "中危");
                const submitted = Boolean(v.submitted);
                const fid = String(v.id ?? "");
                return (
                  <Link
                    key={fid}
                    href={`/function/findings/detail?id=${encodeURIComponent(fid)}`}
                    className="flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5 transition-colors hover:border-primary/40 hover:bg-muted/30"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <StatusBadge domain="severity" value={sev} />
                        <span className="truncate font-medium text-sm">{String(v.title ?? "未命名漏洞")}</span>
                      </div>
                      <p className="mt-0.5 truncate text-xs text-muted-foreground">
                        {String(v.task_name ?? "")} · {String(v.target_url ?? "")}
                      </p>
                    </div>
                    <Badge variant={submitted ? "default" : "outline"} className="shrink-0 text-[11px]">
                      {submitted ? (
                        <span className="flex items-center gap-1">
                          <CheckCircle2 className="size-3" /> 已提交
                        </span>
                      ) : (
                        "待提交"
                      )}
                    </Badge>
                  </Link>
                );
              })
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="text-base">最新 CVE / KEV 情报流</CardTitle>
              <CardDescription className="text-xs">来自 NVD / CISA KEV 实时同步，自动反查任务目标指纹</CardDescription>
            </div>
            <Button variant="ghost" size="sm" className="h-7 text-xs" asChild>
              <Link href="/system/vulnintel">
                情报库 <ArrowRight className="ml-1 size-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {cves.length === 0 ? (
              <div className="flex h-24 items-center justify-center rounded-lg border border-dashed text-xs text-muted-foreground">
                暂无最新 CVE 记录，前往「情报库」同步。
              </div>
            ) : (
              cves.slice(0, 5).map((cve) => (
                <div
                  key={cve.cve_id || cve.match_key}
                  className="flex items-start justify-between gap-3 rounded-lg border px-3 py-2.5 transition-colors hover:bg-muted/25"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono font-semibold text-xs">{cve.cve_id || cve.match_key}</span>
                      {cve.kev && <Badge variant="destructive" className="text-[10px]">KEV 在野</Badge>}
                      <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
                        CVSS {Number(cve.cvss ?? 0).toFixed(1)}
                      </Badge>
                    </div>
                    <p className="mt-1 line-clamp-1 text-xs text-muted-foreground">
                      {cve.summary || cve.products?.join(", ")}
                    </p>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
