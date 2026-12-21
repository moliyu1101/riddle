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
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
} from "lucide-react";
import { toast } from "sonner";

import { useCreateTaskModal } from "@/components/create-task-provider";
import { EmptyCanvas, FilterBar, MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  riddleApi,
  type CveFeedItem,
  type FusionStatusResponse,
  type IntelStats,
  type RiddleTask,
  type RiddleVulnStats,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { v3Api, type AttentionInboxResponse, type SwarmOverviewResponse, type V3SandboxStatus } from "@/lib/v3-api";

const SRC_LABEL: Record<string, string> = { edusrc: "EduSRC", enterprise: "企业SRC" };
const SOURCE_LABEL: Record<string, string> = { fofa: "测绘", manual: "清单", both: "测绘+清单", site: "单站协作" };

function calcPct(t: RiddleTask): number {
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
  const [intelStats, setIntelStats] = React.useState<IntelStats | null>(null);
  const [fusion, setFusion] = React.useState<FusionStatusResponse | null>(null);
  const [cves, setCves] = React.useState<CveFeedItem[]>([]);
  const [logStats, setLogStats] = React.useState<{ total: number; errors: number; warns: number } | null>(null);
  const [skillCount, setSkillCount] = React.useState(0);
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);
  const [swarm, setSwarm] = React.useState<SwarmOverviewResponse | null>(null);
  const [inbox, setInbox] = React.useState<AttentionInboxResponse | null>(null);

  const [tab, setTab] = React.useState("all");
  const [search, setSearch] = React.useState("");
  const [togglingId, setTogglingId] = React.useState("");
  const [decidingId, setDecidingId] = React.useState("");

  const loadAll = React.useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setRefreshing(true);
    try {
      const [tRes, vsRes, vRes, isRes, fRes, cRes, lRes, sRes, sbxRes, swRes, inbRes] = await Promise.allSettled([
        riddleApi.listTasks(),
        riddleApi.getVulnStats(),
        riddleApi.listVulns({ sort: "time_desc", limit: 6 }),
        riddleApi.getIntelStats(),
        riddleApi.getFusionStatus(),
        riddleApi.getRecentCves(6),
        riddleApi.getRuntimeLogStats(),
        riddleApi.getSkillIndex(),
        v3Api.getSandboxStatus(),
        v3Api.getSwarmOverview(),
        v3Api.getAttentionInbox(),
      ]);
      if (tRes.status === "fulfilled") setTasks(tRes.value ?? []);
      if (vsRes.status === "fulfilled") setVulnStats(vsRes.value);
      if (vRes.status === "fulfilled") setVulns(vRes.value.items ?? []);
      if (isRes.status === "fulfilled") setIntelStats(isRes.value);
      if (fRes.status === "fulfilled") setFusion(fRes.value);
      if (cRes.status === "fulfilled") setCves(cRes.value.items ?? []);
      if (lRes.status === "fulfilled") setLogStats(lRes.value);
      if (sRes.status === "fulfilled") setSkillCount(sRes.value.count ?? 0);
      if (sbxRes.status === "fulfilled") setSandbox(sbxRes.value);
      if (swRes.status === "fulfilled") setSwarm(swRes.value);
      if (inbRes.status === "fulfilled") setInbox(inbRes.value);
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

  const handleToggle = async (t: RiddleTask) => {
    setTogglingId(t.id);
    try {
      if (t.status === "running") {
        await riddleApi.pauseTask(t.id);
        toast.success(`已暂停：${t.name}`);
      } else {
        await riddleApi.startTask(t.id);
        toast.success(`已启动：${t.name}`);
      }
      await loadAll(true);
    } catch (e) {
      toast.error(`操作失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setTogglingId("");
    }
  };

  const handleDecision = async (itemId: string, decision: "approve" | "deny") => {
    setDecidingId(itemId);
    try {
      await v3Api.decideApproval({ source: "intercept", item_id: itemId, decision });
      toast.success(decision === "approve" ? "已放行越界操作" : "已拒绝越界操作");
      await loadAll(true);
    } catch (e) {
      toast.error(`裁决失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setDecidingId("");
    }
  };

  const runningCount = tasks.filter((t) => t.status === "running").length;
  const doneCount = tasks.filter((t) => t.status === "done").length;
  const idleCount = Math.max(0, tasks.length - runningCount - doneCount);
  const totalTargets = tasks.reduce((a, t) => a + Number(t.total_targets ?? t.stats?.total_targets ?? 0), 0);
  const pendingReview = tasks.reduce((a, t) => a + Number(t.pending_user_review ?? 0), 0);
  const totalRawVulns = tasks.reduce((a, t) => a + Number(t.total_vulns ?? 0), 0);
  const cfg = fusion?.config;
  const sandboxMode = sandbox?.sandbox.active_backend === "container" ? "OCI Container" : "Hardened Local";
  const pendingApprovals = inbox?.boundary_approvals ?? [];
  const blockedItems = inbox?.blocked_items ?? [];

  const filteredTasks = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return tasks.filter((t) => {
      if (tab === "running" && t.status !== "running") return false;
      if (tab === "idle" && (t.status === "running" || t.status === "done")) return false;
      if (tab === "done" && t.status !== "done") return false;
      if (!q) return true;
      return t.name.toLowerCase().includes(q) || (t.engine || "").toLowerCase().includes(q);
    });
  }, [tasks, tab, search]);

  return (
    <WorkspacePage
      title="作战总览"
      badge="1.0"
      description="统一调度挖掘任务、实证漏洞漏斗、蜂群并发状态与平台防护基线。"
      status={
        <span className="inline-flex items-center gap-1.5 text-emerald-600 text-xs font-medium dark:text-emerald-400">
          <span className="ops-pulse-dot" aria-hidden />
          {runningCount > 0 ? `运行中 · ${runningCount} 个任务` : "引擎就绪"}
        </span>
      }
      actions={
        <>
          <Button size="sm" className="h-8 gap-1.5 text-xs" onClick={() => openCreateTask()}>
            <Plus className="size-3.5" /> 新建任务
          </Button>
          <Button variant="secondary" size="sm" className="h-8 gap-1.5 text-xs" asChild>
            <Link href="/chat">
              <Sparkles className="size-3.5 text-primary" /> AI 指挥台
            </Link>
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="size-8"
            title="刷新"
            onClick={() => void loadAll(true)}
            disabled={refreshing}
          >
            <RefreshCw className={cn("size-3.5", refreshing && "animate-spin")} />
          </Button>
        </>
      }
    >
      {/* Conditional Approval Banner (ONLY when real items need decisions) */}
      {pendingApprovals.length > 0 || blockedItems.length > 0 ? (
        <div className="space-y-2 rounded-xl border border-amber-500/35 bg-amber-500/6 px-4 py-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 font-medium text-amber-700 dark:text-amber-300">
              <ShieldAlert className="size-4" />
              待处理边界审批 / 阻塞（{pendingApprovals.length + blockedItems.length}）
            </span>
            <Link href="/system/intercept" className="text-primary hover:underline">
              审批中心 →
            </Link>
          </div>
          {pendingApprovals.slice(0, 3).map((item) => (
            <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-background px-3 py-2">
              <div className="min-w-0 flex-1">
                <div className="truncate font-mono font-medium">{item.command || item.rule}</div>
                <div className="truncate text-[11px] text-muted-foreground">{item.reason}</div>
              </div>
              <div className="flex shrink-0 gap-1.5">
                <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={decidingId === item.id} onClick={() => void handleDecision(item.id, "approve")}>
                  放行
                </Button>
                <Button size="sm" variant="ghost" className="h-7 px-2.5 text-xs text-destructive" disabled={decidingId === item.id} onClick={() => void handleDecision(item.id, "deny")}>
                  拒绝
                </Button>
              </div>
            </div>
          ))}
        </div>
      ) : null}

      {/* Unified Hairline Metric Strip */}
      <MetricStrip
        items={[
          {
            label: "挖掘任务",
            value: loading ? <Skeleton className="h-6 w-16" /> : `${runningCount} / ${tasks.length}`,
            hint: `待命 ${idleCount} · 已完成 ${doneCount} · 目标 ${totalTargets}`,
            icon: Target,
            accentClass: "text-primary",
            href: "/function/tasks",
          },
          {
            label: "已复核漏洞",
            value: loading ? <Skeleton className="h-6 w-14" /> : vulnStats?.total ?? 0,
            hint: `待复审 ${pendingReview} · 已提交 ${vulnStats?.submitted ?? 0} · 总发现 ${totalRawVulns}`,
            icon: Bug,
            accentClass: "text-emerald-500",
            href: "/function/findings",
          },
          {
            label: "蜂群并发",
            value: loading ? (
              <Skeleton className="h-6 w-16" />
            ) : (
              <span>
                {swarm?.budget.active_bees ?? 0}
                <span className="ml-1 font-normal text-xs text-muted-foreground">/ {swarm?.budget.max_active_bees ?? 6}</span>
              </span>
            ),
            hint: `${sandboxMode} · 12 原子原语`,
            icon: Cpu,
            accentClass: "text-sky-500",
            href: "/function/workflows",
          },
          {
            label: "跨任务情报",
            value: loading ? <Skeleton className="h-6 w-14" /> : intelStats?.total ?? 0,
            hint: `CVE ${fusion?.intel_feed_count ?? 0} · 技能 ${skillCount} · 异常 ${logStats?.errors ?? 0}`,
            icon: Flame,
            accentClass: "text-amber-500",
            href: "/function/assets",
          },
        ]}
      />

      {/* Main 2:1 Workspace Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        {/* Tasks Stream */}
        <section className="flex min-w-0 flex-col gap-3 rounded-xl border border-border/80 bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold text-sm">任务流</h2>
            <Link href="/function/tasks" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary">
              全部任务 <ArrowRight className="size-3" />
            </Link>
          </div>

          <FilterBar
            tabs={[
              { value: "all", label: "全部", count: tasks.length },
              { value: "running", label: "运行中", count: runningCount },
              { value: "idle", label: "待命", count: idleCount },
              { value: "done", label: "完成", count: doneCount },
            ]}
            activeTab={tab}
            onTabChange={setTab}
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="筛选任务名 / 引擎…"
          />

          {loading ? (
            <div className="space-y-2 py-2">
              <Skeleton className="h-9 w-full" />
              <Skeleton className="h-9 w-full" />
              <Skeleton className="h-9 w-full" />
            </div>
          ) : filteredTasks.length === 0 ? (
            <EmptyCanvas
              icon={Target}
              title={tasks.length === 0 ? "尚未创建挖掘任务" : "无匹配任务"}
              description={
                tasks.length === 0
                  ? "统一入口创建任务，自动配置授权边界、蜂群并发队列与独立复核。"
                  : "尝试切换状态筛选或清空搜索词。"
              }
              action={
                tasks.length === 0 ? (
                  <Button size="sm" className="gap-1.5" onClick={() => openCreateTask()}>
                    <Plus className="size-3.5" /> 新建第一个任务
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-border/60">
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/30">
                    <TableHead className="text-xs">任务</TableHead>
                    <TableHead className="text-xs">来源</TableHead>
                    <TableHead className="w-[140px] text-xs">进度</TableHead>
                    <TableHead className="text-right text-xs">待审/漏洞</TableHead>
                    <TableHead className="text-xs">状态</TableHead>
                    <TableHead className="text-right text-xs">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredTasks.slice(0, 8).map((t) => {
                    const pct = calcPct(t);
                    const done = Number(t.stats?.done_targets ?? 0);
                    const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
                    return (
                      <TableRow key={t.id} className="hover:bg-muted/30">
                        <TableCell className="max-w-[240px] truncate font-medium text-xs">
                          <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`} className="hover:text-primary hover:underline">
                            {t.name}
                          </Link>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1">
                            <Badge variant="outline" className="text-[10px]">{SRC_LABEL[t.src_type] ?? t.src_type}</Badge>
                            <Badge variant="secondary" className="text-[10px] uppercase">{t.engine || SOURCE_LABEL[t.target_source] || t.target_source}</Badge>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={pct} className="h-1.5 flex-1" />
                            <span className="font-mono text-[10px] text-muted-foreground tabular-nums">{done}/{total}</span>
                          </div>
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          <span className="text-amber-600 dark:text-amber-400">{t.pending_user_review ?? 0}</span>
                          <span className="text-muted-foreground"> / {t.total_vulns ?? 0}</span>
                        </TableCell>
                        <TableCell>
                          <StatusBadge domain="task" value={t.status} dot />
                        </TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" disabled={togglingId === t.id} onClick={() => void handleToggle(t)}>
                            {togglingId === t.id ? (
                              <Loader2 className="size-3.5 animate-spin" />
                            ) : t.status === "running" ? (
                              <Pause className="mr-1 size-3" />
                            ) : (
                              <Play className="mr-1 size-3" />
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
        </section>

        {/* Right Rail: Platform Guardrails & Runtime */}
        <aside className="flex flex-col gap-3 rounded-xl border border-border/80 bg-card p-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-sm">平台基线与护栏</h2>
            <Link href="/system/governance" className="text-xs text-muted-foreground hover:text-primary">治理</Link>
          </div>
          <div className="divide-y divide-border/60 rounded-lg border border-border/60 text-xs">
            {[
              { icon: ShieldCheck, color: "text-emerald-500", label: "证据复核硬门禁", value: cfg?.evidence_gate_hard ? "强拦截" : "标记" },
              { icon: ShieldAlert, color: "text-sky-500", label: "授权范围守卫", value: cfg?.scope_guard_hard ? "强拦截" : "分类" },
              { icon: Activity, color: "text-violet-500", label: "实证流量留痕", value: cfg?.traffic_enabled ? "开启" : "关闭" },
              { icon: Cpu, color: "text-primary", label: "沙盒执行隔离", value: sandboxMode },
              { icon: KeyRound, color: "text-emerald-500", label: "凭据零明文代注", value: sandbox?.identity_broker.zero_secret_mode ? "已启用" : "就绪" },
              { icon: Radio, color: "text-amber-500", label: "双向 MCP 服务", value: "1.0 · 5 工具", href: "/system/mcp" },
            ].map((row) => {
              const inner = (
                <div className="flex items-center justify-between gap-2 px-3 py-2.5 transition-colors hover:bg-muted/30">
                  <span className="flex items-center gap-2 text-muted-foreground">
                    <row.icon className={cn("size-3.5", row.color)} />
                    {row.label}
                  </span>
                  <span className="font-mono text-[11px] font-medium text-foreground">{row.value}</span>
                </div>
              );
              return row.href ? (
                <Link key={row.label} href={row.href} className="block">{inner}</Link>
              ) : (
                <div key={row.label}>{inner}</div>
              );
            })}
          </div>
          <div className="mt-auto grid grid-cols-2 gap-2 pt-1">
            <Button variant="outline" size="sm" className="h-8 text-xs" asChild>
              <Link href="/system/agents">引擎配置</Link>
            </Button>
            <Button variant="outline" size="sm" className="h-8 text-xs" asChild>
              <Link href="/system/llm">模型池</Link>
            </Button>
          </div>
        </aside>
      </div>

      {/* Bottom Intelligence Row */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-sm">最新复核漏洞</h2>
            <Link href="/function/findings" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary">
              全部 <ArrowRight className="size-3" />
            </Link>
          </div>
          {vulns.length === 0 ? (
            <EmptyCanvas icon={CheckCircle2} title="暂无已确认漏洞" description="独立复核通过的漏洞会自动汇入此处。" className="py-8" />
          ) : (
            <div className="divide-y divide-border/60 rounded-lg border border-border/60">
              {vulns.slice(0, 5).map((v) => {
                const fid = String(v.id ?? "");
                return (
                  <Link
                    key={fid}
                    href={`/function/findings/detail?id=${encodeURIComponent(fid)}`}
                    className="flex items-center justify-between gap-3 px-3 py-2.5 text-xs transition-colors hover:bg-muted/35"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <StatusBadge domain="severity" value={String(v.effective_severity ?? "中危")} />
                        <span className="truncate font-medium">{String(v.title ?? "未命名漏洞")}</span>
                      </div>
                      <p className="mt-0.5 truncate text-[11px] text-muted-foreground">{String(v.target_url ?? "")}</p>
                    </div>
                    <Badge variant={v.submitted ? "default" : "outline"} className="shrink-0 text-[10px]">
                      {v.submitted ? "已提交" : "待提交"}
                    </Badge>
                  </Link>
                );
              })}
            </div>
          )}
        </section>

        <section className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-sm">CVE / KEV 情报流</h2>
            <Link href="/system/vulnintel" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary">
              情报库 <ArrowRight className="size-3" />
            </Link>
          </div>
          {cves.length === 0 ? (
            <EmptyCanvas icon={ShieldCheck} title="暂无 CVE 情报" description="前往情报库同步最新 NVD / CISA KEV 记录。" className="py-8" />
          ) : (
            <div className="divide-y divide-border/60 rounded-lg border border-border/60">
              {cves.slice(0, 5).map((cve) => (
                <div key={cve.cve_id || cve.match_key} className="px-3 py-2.5 text-xs hover:bg-muted/25">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono font-semibold">{cve.cve_id || cve.match_key}</span>
                    {cve.kev ? <Badge variant="destructive" className="text-[9px]">KEV</Badge> : null}
                    <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
                      CVSS {Number(cve.cvss ?? 0).toFixed(1)}
                    </Badge>
                  </div>
                  <p className="mt-1 line-clamp-1 text-[11px] text-muted-foreground">
                    {cve.summary || cve.products?.join(", ")}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </WorkspacePage>
  );
}
