"use client";

import * as React from "react";
import Link from "next/link";
import {
  Archive,
  Bug,
  CheckCircle2,
  Download,
  Eye,
  Flag,
  FolderInput,
  LayoutGrid,
  List,
  ListChecks,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Square,
  Target,
  Trash2,
  Undo2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import {
  EmptyCanvas,
  FilterBar,
  FloatingActionBar,
  MetricStrip,
  WorkspacePage,
} from "@/components/riddle-ui";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  type RiddleTask,
  type ScopeCandidateItem,
  type StoredTaskArchiveItem,
  riddleApi,
  riddleFetch,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

import { CreateTaskDialog } from "./_components/create-task-dialog";

const CATEGORY_LABELS: Record<string, string> = {
  web_src: "Web / API",
  mobile_app: "移动 APP",
  miniprogram: "微信小程序",
  firmware_device: "固件与设备",
  firmware: "固件与设备",
  net_device: "固件与设备",
};

function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

function calcProgress(t: RiddleTask): number {
  const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
  const done = Number(t.stats?.done_targets ?? 0);
  if (total > 0) return Math.min(100, Math.round((done / total) * 100));
  if (typeof t.progress === "number") return Math.min(100, Math.max(0, Math.round(t.progress)));
  return 0;
}

export default function TasksPage() {
  const [activeMainTab, setActiveMainTab] = React.useState<"active" | "archived">("active");
  const [viewMode, setViewMode] = React.useState<"grid" | "table">("grid");
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [archives, setArchives] = React.useState<StoredTaskArchiveItem[]>([]);
  const [pendingScopeByTask, setPendingScopeByTask] = React.useState<Record<string, number>>({});
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const reconnectTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const [search, setSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [srcFilter, setSrcFilter] = React.useState("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [selectedTaskIds, setSelectedTaskIds] = React.useState<Set<string>>(new Set());
  const [createOpen, setCreateOpen] = React.useState(false);
  const [editingTask, setEditingTask] = React.useState<RiddleTask | null>(null);

  const [importingZip, setImportingZip] = React.useState(false);
  const importZipInputRef = React.useRef<HTMLInputElement>(null);

  const [scopeModalTask, setScopeModalTask] = React.useState<RiddleTask | null>(null);
  const [scopeCandidates, setScopeCandidates] = React.useState<ScopeCandidateItem[]>([]);
  const [checkedCandidateUrls, setCheckedCandidateUrls] = React.useState<Set<string>>(new Set());
  const [confirmingScope, setConfirmingScope] = React.useState(false);

  const [goalTask, setGoalTask] = React.useState<RiddleTask | null>(null);
  const [goals, setGoals] = React.useState<Array<Record<string, unknown>>>([]);
  const [goalEval, setGoalEval] = React.useState<Record<string, unknown> | null>(null);
  const [goalLoading, setGoalLoading] = React.useState(false);

  const loadAll = React.useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const [taskRes, archRes, scopeRes] = await Promise.allSettled([
        riddleApi.listTasks(),
        riddleApi.listStoredTaskArchives(),
        riddleApi.getScopeCandidatesSummary(),
      ]);
      if (taskRes.status === "fulfilled") {
        setTasks(taskRes.value ?? []);
        setLoadError(null);
        if (reconnectTimerRef.current) {
          clearTimeout(reconnectTimerRef.current);
          reconnectTimerRef.current = null;
        }
      } else {
        const msg =
          taskRes.reason instanceof Error
            ? taskRes.reason.message
            : String(taskRes.reason || "加载任务列表失败");
        setLoadError(msg);
        // 后端重启中（网络错误 / 502 / 503）自动 2.5s 快速重连一次
        const lower = msg.toLowerCase();
        const isRestarting =
          lower.includes("failed to fetch") ||
          lower.includes("network") ||
          lower.includes("502") ||
          lower.includes("503") ||
          lower.includes("504");
        if (isRestarting && !reconnectTimerRef.current) {
          reconnectTimerRef.current = setTimeout(() => {
            reconnectTimerRef.current = null;
            void loadAll(true);
          }, 2500);
        }
      }
      if (archRes.status === "fulfilled") setArchives(archRes.value.items ?? []);
      if (scopeRes.status === "fulfilled") setPendingScopeByTask(scopeRes.value.pending_by_task ?? {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLoadError(msg);
      toast.error(`加载任务数据失败：${msg}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll(false);
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void loadAll(true);
    }, 10000);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void loadAll(true);
      }
    };
    const onCreated = () => void loadAll(true);
    window.addEventListener("riddle:task-created", onCreated);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(timer);
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      window.removeEventListener("riddle:task-created", onCreated);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [loadAll]);

  const filteredTasks = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (srcFilter !== "all" && t.src_type !== srcFilter) return false;
      const rawCat = t.program_profile?.task_category || "web_src";
      const normCat = rawCat === "firmware" || rawCat === "net_device" ? "firmware_device" : rawCat;
      if (categoryFilter !== "all" && normCat !== categoryFilter) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        (t.fofa_query || "").toLowerCase().includes(q) ||
        (t.engine || "").toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, search, statusFilter, srcFilter, categoryFilter]);

  const filteredArchives = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return archives;
    return archives.filter(
      (a) =>
        a.task_name.toLowerCase().includes(q) ||
        a.origin_task_id.toLowerCase().includes(q) ||
        a.id.toLowerCase().includes(q),
    );
  }, [archives, search]);

  const metrics = React.useMemo(() => {
    const running = tasks.filter((t) => t.status === "running").length;
    const pendingScope = Object.values(pendingScopeByTask).reduce((s, v) => s + (v > 0 ? 1 : 0), 0);
    const pendingReview = tasks.reduce((s, t) => s + (t.pending_user_review ?? 0), 0);
    return { total: tasks.length, running, pendingScope, pendingReview };
  }, [tasks, pendingScopeByTask]);

  const openScopeConfirmModal = async (task: RiddleTask) => {
    setScopeModalTask(task);
    try {
      const res = await riddleApi.listTaskScopeCandidates(task.id);
      const pending = (res.items ?? []).filter((x) => x.status === "pending");
      setScopeCandidates(pending);
      setCheckedCandidateUrls(new Set(pending.map((p) => p.url)));
    } catch (err) {
      toast.error(`读取待确认资产失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleConfirmScopeAndStart = async () => {
    if (!scopeModalTask) return;
    const urls = Array.from(checkedCandidateUrls);
    if (urls.length === 0) {
      toast.error("请至少勾选 1 个授权目标");
      return;
    }
    setConfirmingScope(true);
    try {
      const res = await riddleApi.confirmTaskScopeCandidates(scopeModalTask.id, {
        selected_urls: urls,
        start_task: true,
      });
      toast.success(`已确认 ${res.confirmed_count} 个目标并启动验证`);
      setScopeModalTask(null);
      await loadAll(true);
    } catch (err) {
      toast.error(`确认失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setConfirmingScope(false);
    }
  };

  const handleAction = async (t: RiddleTask, action: "start" | "pause" | "stop" | "delete") => {
    const pStage = String((t.program_profile?.category_meta as Record<string, unknown> | undefined)?.pipeline_stage || "");
    if (action === "start" && ((pendingScopeByTask[t.id] ?? 0) > 0 || pStage === "awaiting_scope_confirm")) {
      if ((pendingScopeByTask[t.id] ?? 0) > 0) {
        toast.info("请先确认测绘资产测试范围");
        await openScopeConfirmModal(t);
      } else {
        window.location.href = `/function/tasks/detail?id=${encodeURIComponent(t.id)}`;
      }
      return;
    }
    try {
      if (action === "start") {
        await riddleApi.startTask(t.id);
        toast.success(`已启动：${t.name}`);
      } else if (action === "pause") {
        await riddleApi.pauseTask(t.id);
        toast.success(`已暂停：${t.name}`);
      } else if (action === "stop") {
        await riddleApi.stopTask(t.id);
        toast.success(`已停止：${t.name}`);
      } else if (action === "delete") {
        if (!window.confirm(`确定删除任务「${t.name}」？`)) return;
        await riddleApi.deleteTask(t.id);
        toast.success(`已删除：${t.name}`);
      }
      await loadAll(true);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleArchiveSingleTask = async (t: RiddleTask) => {
    const removeActive =
      t.status !== "running"
        ? window.confirm(`归档任务「${t.name}」：\n确定 = 移入归档列表（随时可还原）\n取消 = 仅保存快照`)
        : false;
    try {
      await riddleApi.archiveTaskToStore(t.id, removeActive);
      toast.success(removeActive ? `已归档：${t.name}` : `已生成快照：${t.name}`);
      await loadAll(true);
      if (removeActive) setActiveMainTab("archived");
    } catch (err) {
      toast.error(`归档失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleBatchArchiveSelected = async () => {
    const chosen = tasks.filter((t) => selectedTaskIds.has(t.id) && t.status !== "running");
    if (chosen.length === 0) {
      toast.error("请勾选至少一个非运行中的任务");
      return;
    }
    let okCount = 0;
    for (const tk of chosen) {
      try {
        await riddleApi.archiveTaskToStore(tk.id, true);
        okCount += 1;
      } catch {}
    }
    toast.success(`已归档 ${okCount} 个任务`);
    setSelectedTaskIds(new Set());
    await loadAll(true);
    setActiveMainTab("archived");
  };

  const handleImportExternalZip = async (file: File | null) => {
    if (!file) return;
    setImportingZip(true);
    try {
      const res = await riddleApi.importTaskArchiveZip(file);
      toast.success(`已恢复归档任务「${res.task_name}」`);
      await loadAll(true);
      setActiveMainTab("active");
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImportingZip(false);
      if (importZipInputRef.current) importZipInputRef.current.value = "";
    }
  };

  const handleRestoreArchive = async (arch: StoredTaskArchiveItem) => {
    try {
      const res = await riddleApi.restoreStoredTaskArchive(arch.id, true);
      toast.success(`已还原任务「${res.task_name}」`);
      await loadAll(true);
      setActiveMainTab("active");
    } catch (err) {
      toast.error(`还原失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleDeleteArchive = async (arch: StoredTaskArchiveItem) => {
    if (!window.confirm(`确定永久删除归档「${arch.task_name}」？`)) return;
    try {
      await riddleApi.deleteStoredTaskArchive(arch.id);
      toast.success("已删除归档");
      await loadAll(true);
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const openGoalsModal = async (task: RiddleTask) => {
    setGoalTask(task);
    setGoalLoading(true);
    setGoalEval(null);
    try {
      const res = await riddleApi.getGoals(task.id);
      setGoals(res.goals ?? []);
      const ev = await riddleFetch<Record<string, unknown>>(`/fusion/goals/${encodeURIComponent(task.id)}/evaluate`, {
        method: "POST",
      });
      setGoalEval(ev);
    } catch (err) {
      toast.error(`读取目标闸门失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setGoalLoading(false);
    }
  };

  const handleSuggestGoalsForTask = async () => {
    if (!goalTask) return;
    setGoalLoading(true);
    try {
      const res = await riddleApi.suggestGoals({ task_id: goalTask.id });
      setGoals(res.goals ?? []);
      toast.success(`已拆解 ${res.count} 条验收目标`);
    } catch (err) {
      toast.error(`拆解失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setGoalLoading(false);
    }
  };

  const handleSaveGoals = async () => {
    if (!goalTask) return;
    setGoalLoading(true);
    try {
      await riddleApi.saveGoals(goalTask.id, goals);
      toast.success("已保存目标闸门");
      await loadAll(true);
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setGoalLoading(false);
    }
  };

  const toggleSelect = (id: string, checked: boolean) => {
    setSelectedTaskIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const allFilteredSelected =
    filteredTasks.length > 0 && filteredTasks.every((t) => selectedTaskIds.has(t.id));

  return (
    <WorkspacePage
      title="评估任务"
      description="统一管理 Web/API、移动 APP、微信小程序与固件评估任务，查看进度并介入执行。"
      actions={
        <>
          <input
            ref={importZipInputRef}
            type="file"
            accept=".zip"
            className="hidden"
            onChange={(e) => void handleImportExternalZip(e.target.files?.[0] ?? null)}
          />
          <Button variant="outline" size="sm" onClick={() => void loadAll(true)}>
            <RefreshCw className="mr-1.5 size-3.5" />
            刷新
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={importingZip}
            onClick={() => importZipInputRef.current?.click()}
          >
            <FolderInput className="mr-1.5 size-3.5" />
            {importingZip ? "导入中…" : "导入归档"}
          </Button>
          <Button
            size="sm"
            onClick={() => {
              setEditingTask(null);
              setCreateOpen(true);
            }}
          >
            <Plus className="mr-1.5 size-3.5" />
            新建任务
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "活跃任务", value: metrics.total, icon: Target, hint: `归档 ${archives.length} 份` },
          {
            label: "运行中",
            value: metrics.running,
            icon: Play,
            accentClass: metrics.running > 0 ? "text-emerald-500" : undefined,
            hint: "蜂群自治推进中",
          },
          {
            label: "待确认范围",
            value: metrics.pendingScope,
            icon: ShieldAlert,
            accentClass: metrics.pendingScope > 0 ? "text-amber-500" : undefined,
            hint: "逆向测绘待确认",
          },
          {
            label: "待复审漏洞",
            value: metrics.pendingReview,
            icon: Bug,
            accentClass: metrics.pendingReview > 0 ? "text-primary" : undefined,
            href: "/function/findings",
            hint: "前往复审工作台",
          },
        ]}
      />

      <FilterBar
        tabs={[
          { value: "active", label: "活跃任务", count: tasks.length },
          { value: "archived", label: "归档任务", count: archives.length },
        ]}
        activeTab={activeMainTab}
        onTabChange={(v) => {
          setActiveMainTab(v as "active" | "archived");
          setSelectedTaskIds(new Set());
        }}
        search={search}
        onSearchChange={setSearch}
        searchPlaceholder={activeMainTab === "active" ? "搜索任务名、测绘语句或 ID…" : "搜索归档名称或原任务 ID…"}
        rightSlot={
          activeMainTab === "active" ? (
            <div className="flex flex-wrap items-center gap-2">
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="h-8 w-[124px] bg-background text-xs">
                  <SelectValue placeholder="分类" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部分类</SelectItem>
                  <SelectItem value="web_src">Web / API</SelectItem>
                  <SelectItem value="mobile_app">移动 APP</SelectItem>
                  <SelectItem value="miniprogram">微信小程序</SelectItem>
                  <SelectItem value="firmware_device">固件与设备</SelectItem>
                </SelectContent>
              </Select>
              <Select value={srcFilter} onValueChange={setSrcFilter}>
                <SelectTrigger className="h-8 w-[112px] bg-background text-xs">
                  <SelectValue placeholder="标准" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部标准</SelectItem>
                  <SelectItem value="enterprise">企业授权</SelectItem>
                  <SelectItem value="edusrc">EduSRC</SelectItem>
                </SelectContent>
              </Select>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="h-8 w-[108px] bg-background text-xs">
                  <SelectValue placeholder="状态" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部状态</SelectItem>
                  <SelectItem value="running">运行中</SelectItem>
                  <SelectItem value="created">待命</SelectItem>
                  <SelectItem value="paused">已暂停</SelectItem>
                  <SelectItem value="stopped">已停止</SelectItem>
                </SelectContent>
              </Select>
              <div className="flex items-center rounded-lg bg-muted/50 p-0.5">
                <button
                  type="button"
                  onClick={() => setViewMode("grid")}
                  className={cn(
                    "rounded-md p-1.5 transition-colors",
                    viewMode === "grid" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                  )}
                  title="卡片视图"
                >
                  <LayoutGrid className="size-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("table")}
                  className={cn(
                    "rounded-md p-1.5 transition-colors",
                    viewMode === "table" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                  )}
                  title="列表视图"
                >
                  <List className="size-3.5" />
                </button>
              </div>
            </div>
          ) : (
            <Button
              size="sm"
              variant="outline"
              className="h-8 text-xs"
              disabled={importingZip}
              onClick={() => importZipInputRef.current?.click()}
            >
              <Upload className="mr-1.5 size-3.5" /> 恢复外部 .zip
            </Button>
          )
        }
      />

      {loadError ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-destructive/40 bg-destructive/5 px-4 py-2.5 text-xs text-destructive">
          <div className="flex items-center gap-2">
            <ShieldAlert className="size-4 shrink-0" />
            <span>任务列表暂时无法加载（{loadError}），若服务正在重启将在数秒内自动重连。</span>
          </div>
          <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => void loadAll(false)}>
            <RefreshCw className="mr-1 size-3" /> 立即重试
          </Button>
        </div>
      ) : null}

      {activeMainTab === "active" ? (
        loading ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {[1, 2, 3].map((i) => (
              <div key={i} className="h-44 animate-pulse rounded-xl border bg-muted/25" />
            ))}
          </div>
        ) : filteredTasks.length === 0 ? (
          <EmptyCanvas
            icon={Target}
            title={search || statusFilter !== "all" || categoryFilter !== "all" || srcFilter !== "all" ? "无匹配任务" : "还没有评估任务"}
            description="点击「新建任务」配置授权目标或上传应用包，蜂群将自动完成资产探测、验证与独立复核。"
            action={
              <Button
                size="sm"
                onClick={() => {
                  setEditingTask(null);
                  setCreateOpen(true);
                }}
              >
                <Plus className="mr-1.5 size-3.5" /> 新建任务
              </Button>
            }
          />
        ) : viewMode === "grid" ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {filteredTasks.map((t) => {
              const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
              const done = Number(t.stats?.done_targets ?? 0);
              const pct = calcProgress(t);
              const pendingCnt = pendingScopeByTask[t.id] ?? 0;
              const selected = selectedTaskIds.has(t.id);
              const pStage = String((t.program_profile?.category_meta as Record<string, unknown> | undefined)?.pipeline_stage || "");

              return (
                <div
                  key={t.id}
                  className={cn(
                    "group flex flex-col justify-between gap-3.5 rounded-xl border bg-card p-4 transition-all hover:border-primary/35 hover:shadow-xs",
                    selected ? "border-primary bg-primary/4 ring-1 ring-primary/20" : "border-border/80",
                  )}
                >
                  <div className="space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-start gap-2.5">
                        <Checkbox
                          className="mt-1"
                          checked={selected}
                          onCheckedChange={(v) => toggleSelect(t.id, v === true)}
                        />
                        <div className="min-w-0">
                          <Link
                            href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                            className="block truncate font-semibold text-sm hover:text-primary"
                          >
                            {t.name}
                          </Link>
                          <div className="mt-1 flex flex-wrap items-center gap-1">
                            <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
                              {CATEGORY_LABELS[t.program_profile?.task_category || "web_src"] || "Web / API"}
                            </Badge>
                            <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
                              {t.src_type === "edusrc" ? "EduSRC" : "企业授权"}
                            </Badge>
                            {t.engine ? (
                              <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] uppercase">
                                {t.engine}
                              </Badge>
                            ) : null}
                          </div>
                        </div>
                      </div>
                      <StatusBadge domain="task" value={t.status} dot />
                    </div>

                    {pendingCnt > 0 || pStage === "awaiting_scope_confirm" ? (
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 w-full justify-start gap-1.5 border-amber-500/45 bg-amber-500/10 text-amber-700 text-xs hover:bg-amber-500/20 dark:text-amber-300"
                        onClick={() =>
                          pendingCnt > 0
                            ? void openScopeConfirmModal(t)
                            : (window.location.href = `/function/tasks/detail?id=${encodeURIComponent(t.id)}`)
                        }
                      >
                        <ListChecks className="size-3.5" />
                        {pendingCnt > 0 ? `待确认测绘范围 (${pendingCnt})` : "待确认范围 / 查看汇报"}
                      </Button>
                    ) : t.fofa_query ? (
                      <div className="truncate rounded-md bg-muted/40 px-2 py-1 font-mono text-[11px] text-muted-foreground">
                        {t.fofa_query}
                      </div>
                    ) : (
                      <div className="text-[11px] text-muted-foreground">
                        目标 {total || (t.manual_targets?.length ?? 0)} 条 · 并发 {t.concurrency} · 红线 {t.guard_ops?.length ?? 0} 项
                      </div>
                    )}

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                        <span>目标进度</span>
                        <span className="font-mono tabular-nums">
                          {done}/{total} ({pct}%)
                        </span>
                      </div>
                      <Progress value={pct} className="h-1.5" />
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 border-t border-border/60 pt-2.5">
                    <div className="text-xs tabular-nums">
                      <span className="font-semibold text-amber-600 dark:text-amber-400">
                        {t.pending_user_review ?? 0}
                      </span>
                      <span className="text-muted-foreground"> 待审 / {t.total_vulns ?? 0} 漏洞</span>
                    </div>

                    <div className="flex items-center gap-0.5">
                      <Button variant="ghost" size="icon" className="size-7" title="任务控制室" asChild>
                        <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}>
                          <Eye className="size-3.5" />
                        </Link>
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title="编辑配置"
                        onClick={() => {
                          setEditingTask(t);
                          setCreateOpen(true);
                        }}
                      >
                        <Pencil className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title="目标闸门"
                        onClick={() => void openGoalsModal(t)}
                      >
                        <Flag className="size-3.5" />
                      </Button>
                      {t.status === "running" ? (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          title="暂停"
                          onClick={() => void handleAction(t, "pause")}
                        >
                          <Pause className="size-3.5" />
                        </Button>
                      ) : (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          title="启动"
                          onClick={() => void handleAction(t, "start")}
                        >
                          <Play className="size-3.5 text-emerald-600" />
                        </Button>
                      )}
                      {t.status === "running" || t.status === "paused" ? (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          title="停止"
                          onClick={() => void handleAction(t, "stop")}
                        >
                          <Square className="size-3.5" />
                        </Button>
                      ) : null}
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title="归档"
                        onClick={() => void handleArchiveSingleTask(t)}
                      >
                        <Archive className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7 text-destructive hover:text-destructive"
                        title="删除"
                        onClick={() => void handleAction(t, "delete")}
                      >
                        <Trash2 className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        checked={allFilteredSelected}
                        onCheckedChange={(v) =>
                          setSelectedTaskIds(v === true ? new Set(filteredTasks.map((t) => t.id)) : new Set())
                        }
                      />
                    </TableHead>
                    <TableHead className="min-w-[220px]">任务</TableHead>
                    <TableHead>分类 / 标准</TableHead>
                    <TableHead className="w-[170px]">目标推进</TableHead>
                    <TableHead className="text-right">待审 / 总数</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredTasks.map((t) => {
                    const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
                    const done = Number(t.stats?.done_targets ?? 0);
                    const pct = calcProgress(t);
                    const pendingCnt = pendingScopeByTask[t.id] ?? 0;
                    return (
                      <TableRow key={t.id}>
                        <TableCell>
                          <Checkbox
                            checked={selectedTaskIds.has(t.id)}
                            onCheckedChange={(v) => toggleSelect(t.id, v === true)}
                          />
                        </TableCell>
                        <TableCell>
                          <Link
                            href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                            className="font-medium text-sm hover:text-primary hover:underline"
                          >
                            {t.name}
                          </Link>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                            {pendingCnt > 0 ? (
                              <button
                                type="button"
                                onClick={() => void openScopeConfirmModal(t)}
                                className="font-sans text-amber-600 hover:underline dark:text-amber-400"
                              >
                                待确认测绘范围 ({pendingCnt})
                              </button>
                            ) : (
                              t.fofa_query || `目标 ${t.manual_targets?.length ?? total} 条`
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline" className="text-[10px]">
                              {CATEGORY_LABELS[t.program_profile?.task_category || "web_src"] || "Web / API"}
                            </Badge>
                            <Badge variant="secondary" className="text-[10px]">
                              {t.src_type === "edusrc" ? "EduSRC" : "企业"}
                            </Badge>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={pct} className="h-1.5 flex-1" />
                            <span className="font-mono text-xs tabular-nums text-muted-foreground">
                              {done}/{total}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          <span className="font-semibold text-amber-600 dark:text-amber-400">
                            {t.pending_user_review ?? 0}
                          </span>
                          <span className="text-muted-foreground"> / {t.total_vulns ?? 0}</span>
                        </TableCell>
                        <TableCell>
                          <StatusBadge domain="task" value={t.status} dot />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-0.5">
                            <Button variant="ghost" size="icon" className="size-7" asChild>
                              <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}>
                                <Eye className="size-3.5" />
                              </Link>
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-7"
                              onClick={() => {
                                setEditingTask(t);
                                setCreateOpen(true);
                              }}
                            >
                              <Pencil className="size-3.5" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-7"
                              onClick={() => void riddleApi.exportTaskArchiveZip(t.id)}
                            >
                              <Download className="size-3.5" />
                            </Button>
                            {t.status === "running" ? (
                              <Button variant="ghost" size="icon" className="size-7" onClick={() => void handleAction(t, "pause")}>
                                <Pause className="size-3.5" />
                              </Button>
                            ) : (
                              <Button variant="ghost" size="icon" className="size-7" onClick={() => void handleAction(t, "start")}>
                                <Play className="size-3.5 text-emerald-600" />
                              </Button>
                            )}
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-7 text-destructive"
                              onClick={() => void handleAction(t, "delete")}
                            >
                              <Trash2 className="size-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </div>
        )
      ) : filteredArchives.length === 0 ? (
        <EmptyCanvas
          icon={Archive}
          title="暂无归档任务"
          description="已结束的任务可打包归档保存证据快照，或从外部导入 .zip 归档恢复。"
          action={
            <Button size="sm" variant="outline" onClick={() => importZipInputRef.current?.click()}>
              <Upload className="mr-1.5 size-3.5" /> 导入 .zip 归档
            </Button>
          }
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>归档名称</TableHead>
                <TableHead>标准 / 原状态</TableHead>
                <TableHead>证据包内容</TableHead>
                <TableHead>体积 / 校验</TableHead>
                <TableHead>归档时间</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredArchives.map((arch) => (
                <TableRow key={arch.id}>
                  <TableCell>
                    <div className="font-medium text-sm">{arch.task_name}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">#{arch.origin_task_id.slice(0, 10)}</div>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      <Badge variant="outline" className="text-[10px]">
                        {arch.src_type === "edusrc" ? "EduSRC" : "企业"}
                      </Badge>
                      <Badge variant="secondary" className="text-[10px]">
                        {arch.orig_status}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    目标 {arch.counts?.targets ?? 0} · 漏洞 {arch.counts?.findings ?? 0} · 双图 {arch.counts?.fusion_graph_nodes ?? 0}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    <div>{fmtBytes(arch.size_bytes)}</div>
                    <div className="text-[10px] text-muted-foreground">{arch.bundle_sha256.slice(0, 12)}…</div>
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    {arch.created_at.replace("T", " ").slice(0, 19)}
                  </TableCell>
                  <TableCell className="space-x-1 text-right">
                    <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void handleRestoreArchive(arch)}>
                      <Undo2 className="mr-1 size-3" /> 还原
                    </Button>
                    <Button size="icon" variant="ghost" className="size-7" onClick={() => void riddleApi.downloadStoredTaskArchive(arch.id)}>
                      <Download className="size-3.5" />
                    </Button>
                    <Button size="icon" variant="ghost" className="size-7 text-destructive" onClick={() => void handleDeleteArchive(arch)}>
                      <Trash2 className="size-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <FloatingActionBar
        count={selectedTaskIds.size}
        onClear={() => setSelectedTaskIds(new Set())}
      >
        <Button size="sm" variant="secondary" className="h-7 gap-1.5 text-xs" onClick={() => void handleBatchArchiveSelected()}>
          <Archive className="size-3.5" /> 批量归档
        </Button>
      </FloatingActionBar>

      <CreateTaskDialog
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setEditingTask(null);
        }}
        editTask={editingTask}
        existingTasks={tasks}
        onCreated={async () => {
          await loadAll(true);
        }}
      />

      {/* Scope Confirmation Modal */}
      <Dialog open={Boolean(scopeModalTask)} onOpenChange={(open) => !open && setScopeModalTask(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>确认测绘范围 · {scopeModalTask?.name}</DialogTitle>
            <DialogDescription>
              勾选确认授权测试目标，确认后将启动完整漏洞复现验证。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">
                共 {scopeCandidates.length} 条候选 · 已勾选 {checkedCandidateUrls.size} 条
              </span>
              <div className="flex gap-1.5">
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => setCheckedCandidateUrls(new Set(scopeCandidates.map((c) => c.url)))}>
                  全选
                </Button>
                <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setCheckedCandidateUrls(new Set())}>
                  清空
                </Button>
              </div>
            </div>
            <div className="max-h-80 space-y-1.5 overflow-y-auto rounded-lg border p-2">
              {scopeCandidates.map((c) => (
                <label
                  key={c.url}
                  className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border bg-muted/15 px-3 py-2 hover:bg-muted/35"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Checkbox
                      checked={checkedCandidateUrls.has(c.url)}
                      onCheckedChange={(v) =>
                        setCheckedCandidateUrls((prev) => {
                          const next = new Set(prev);
                          if (v === true) next.add(c.url);
                          else next.delete(c.url);
                          return next;
                        })
                      }
                    />
                    <div className="min-w-0">
                      <div className="truncate font-mono font-semibold">{c.url}</div>
                      <div className="truncate text-[11px] text-muted-foreground">
                        {c.title || "-"} · {c.org || c.domain || c.ip}
                      </div>
                    </div>
                  </div>
                  <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                    {c.ip}:{c.port || "-"}
                  </Badge>
                </label>
              ))}
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setScopeModalTask(null)}>
              取消
            </Button>
            <Button disabled={confirmingScope || checkedCandidateUrls.size === 0} onClick={() => void handleConfirmScopeAndStart()}>
              <CheckCircle2 className="mr-1.5 size-3.5" />
              {confirmingScope ? "确认中…" : `确认并启动 (${checkedCandidateUrls.size})`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* GoalGate Modal */}
      <Dialog open={Boolean(goalTask)} onOpenChange={(open) => !open && setGoalTask(null)}>
        <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>验收目标闸门 · {goalTask?.name}</DialogTitle>
            <DialogDescription>定义可核验的完成标准，驱动任务诚实终态判断。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-muted-foreground">
                {goalEval ? `评估状态：${String(goalEval.summary ?? "未评估")}` : "点击自动拆解可核验标准"}
              </div>
              <Button variant="outline" size="sm" onClick={() => void handleSuggestGoalsForTask()} disabled={goalLoading}>
                <Sparkles className="mr-1.5 size-3.5" /> 智能拆解
              </Button>
            </div>
            {goals.map((g, idx) => (
              <div key={String(g.id ?? g.goal_key ?? idx)} className="space-y-1.5 rounded-lg border p-3">
                <Input
                  value={String(g.title ?? "")}
                  onChange={(e) =>
                    setGoals((prev) => prev.map((item, i) => (i === idx ? { ...item, title: e.target.value } : item)))
                  }
                  className="h-8 font-medium text-sm"
                />
                <Input
                  value={String(g.criteria ?? "")}
                  onChange={(e) =>
                    setGoals((prev) => prev.map((item, i) => (i === idx ? { ...item, criteria: e.target.value } : item)))
                  }
                  className="h-8 text-xs text-muted-foreground"
                />
              </div>
            ))}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setGoalTask(null)}>
              关闭
            </Button>
            <Button onClick={() => void handleSaveGoals()} disabled={goalLoading || goals.length === 0}>
              保存目标闸门
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
