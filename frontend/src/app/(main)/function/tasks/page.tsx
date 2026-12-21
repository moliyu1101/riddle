"use client";

import { HubTabs } from "@/components/hub-tabs";

import * as React from "react";
import Link from "next/link";
import {
  Archive,
  CheckCircle2,
  Download,
  Eye,
  Flag,
  FolderInput,
  ListChecks,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Square,
  Trash2,
  Undo2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  type RiddleTask,
  type ScopeCandidateItem,
  type StoredTaskArchiveItem,
  riddleApi,
  riddleFetch,
} from "@/lib/riddle-api";

import { CreateTaskDialog } from "./_components/create-task-dialog";

const SOURCE_LABELS: Record<string, string> = {
  fofa: "测绘发现",
  manual: "已确认目标",
  both: "测绘 + 手动",
  site: "单站协作",
};

const CATEGORY_LABELS: Record<string, string> = {
  web_src: "Web / API",
  mobile_app: "移动 APP",
  miniprogram: "微信小程序",
  firmware_device: "固件与网络设备",
  firmware: "固件与网络设备",
  net_device: "固件与网络设备",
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
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [archives, setArchives] = React.useState<StoredTaskArchiveItem[]>([]);
  const [pendingScopeByTask, setPendingScopeByTask] = React.useState<Record<string, number>>({});
  const [loading, setLoading] = React.useState(true);

  // Active Tasks Filters & Selection
  const [search, setSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [srcFilter, setSrcFilter] = React.useState("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [selectedTaskIds, setSelectedTaskIds] = React.useState<Set<string>>(new Set());
  const [createOpen, setCreateOpen] = React.useState(false);
  const [editingTask, setEditingTask] = React.useState<RiddleTask | null>(null);

  // Archives Filters & Import Ref
  const [archiveSearch, setArchiveSearch] = React.useState("");
  const [importingZip, setImportingZip] = React.useState(false);
  const importZipInputRef = React.useRef<HTMLInputElement>(null);

  // Scope Confirmation Modal State (for Firmware & Network Device mapped candidates)
  const [scopeModalTask, setScopeModalTask] = React.useState<RiddleTask | null>(null);
  const [scopeCandidates, setScopeCandidates] = React.useState<ScopeCandidateItem[]>([]);
  const [checkedCandidateUrls, setCheckedCandidateUrls] = React.useState<Set<string>>(new Set());
  const [confirmingScope, setConfirmingScope] = React.useState(false);

  // Fusion Goal Dialog state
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
      if (taskRes.status === "fulfilled") setTasks(taskRes.value ?? []);
      if (archRes.status === "fulfilled") setArchives(archRes.value.items ?? []);
      if (scopeRes.status === "fulfilled") setPendingScopeByTask(scopeRes.value.pending_by_task ?? {});
    } catch (err) {
      toast.error(`加载任务数据失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll(false);
    const timer = setInterval(() => void loadAll(true), 10000);
    const onCreated = () => void loadAll(true);
    window.addEventListener("riddle:task-created", onCreated);
    return () => {
      clearInterval(timer);
      window.removeEventListener("riddle:task-created", onCreated);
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
    const q = archiveSearch.trim().toLowerCase();
    if (!q) return archives;
    return archives.filter(
      (a) =>
        a.task_name.toLowerCase().includes(q) ||
        a.origin_task_id.toLowerCase().includes(q) ||
        a.id.toLowerCase().includes(q),
    );
  }, [archives, archiveSearch]);

  const openScopeConfirmModal = async (task: RiddleTask) => {
    setScopeModalTask(task);
    try {
      const res = await riddleApi.listTaskScopeCandidates(task.id);
      const pending = (res.items ?? []).filter((x) => x.status === "pending");
      setScopeCandidates(pending);
      setCheckedCandidateUrls(new Set(pending.map((p) => p.url)));
    } catch (err) {
      toast.error(`读取待确认测绘资产失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleConfirmScopeAndStart = async () => {
    if (!scopeModalTask) return;
    const urls = Array.from(checkedCandidateUrls);
    if (urls.length === 0) {
      toast.error("请至少勾选确认 1 个测试目标");
      return;
    }
    setConfirmingScope(true);
    try {
      const res = await riddleApi.confirmTaskScopeCandidates(scopeModalTask.id, {
        selected_urls: urls,
        start_task: true,
      });
      toast.success(`已确认 ${res.confirmed_count} 个目标范围并启动智能体复现验证`);
      setScopeModalTask(null);
      await loadAll(true);
    } catch (err) {
      toast.error(`确认范围失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setConfirmingScope(false);
    }
  };

  const handleAction = async (t: RiddleTask, action: "start" | "pause" | "stop" | "delete") => {
    const pStage = String((t.program_profile?.category_meta as Record<string, unknown> | undefined)?.pipeline_stage || "");
    if (action === "start" && ((pendingScopeByTask[t.id] ?? 0) > 0 || pStage === "awaiting_scope_confirm")) {
      if ((pendingScopeByTask[t.id] ?? 0) > 0) {
        toast.info("该任务已完成逆向与测绘，请先确认测试范围后再继续验证");
        await openScopeConfirmModal(t);
      } else {
        toast.info("请进入任务页面查看测绘汇报并确认测试范围");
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
        if (!window.confirm(`确定删除任务「${t.name}」及其关联数据？`)) return;
        await riddleApi.deleteTask(t.id);
        toast.success(`已删除：${t.name}`);
      }
      await loadAll(true);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleArchiveSingleTask = async (t: RiddleTask) => {
    const canMove = t.status !== "running";
    const removeActive = canMove
      ? window.confirm(
          `归档任务「${t.name}」：\n点击「确定」打包移入归档任务列表并从当前列表移出（随时可一键还原）；\n点击「取消」仅生成归档快照。`,
        )
      : false;
    try {
      await riddleApi.archiveTaskToStore(t.id, removeActive);
      toast.success(removeActive ? `任务「${t.name}」已归档` : `已生成任务「${t.name}」归档快照`);
      await loadAll(true);
      if (removeActive) setActiveMainTab("archived");
    } catch (err) {
      toast.error(`归档失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleBatchArchiveSelected = async () => {
    const chosen = tasks.filter((t) => selectedTaskIds.has(t.id) && t.status !== "running");
    if (chosen.length === 0) {
      toast.error("请勾选至少一个非运行中的任务执行归档");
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
      toast.success(`已从归档包恢复任务「${res.task_name}」`);
      await loadAll(true);
      setActiveMainTab("active");
    } catch (err) {
      toast.error(`归档导入失败：${err instanceof Error ? err.message : String(err)}`);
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
      toast.success("已永久删除归档");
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
      toast.success(`智能拆解了 ${res.count} 条可核验目标`);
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
      toast.success("已保存目标闸门配置");
      await loadAll(true);
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setGoalLoading(false);
    }
  };

  const allFilteredSelected =
    filteredTasks.length > 0 && filteredTasks.every((t) => selectedTaskIds.has(t.id));

  return (
    <div className="flex flex-1 flex-col gap-5">
      <input
        ref={importZipInputRef}
        type="file"
        accept=".zip"
        className="hidden"
        onChange={(e) => void handleImportExternalZip(e.target.files?.[0] ?? null)}
      />

      <HubTabs group="tasks" />
      <PageHeader
        title="挖掘任务"
        description="按 Web/API、移动 APP、微信小程序、固件与网络设备分类驱动多智能体逆向解析、范围确权与漏洞复现。"
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => void loadAll(true)}>
              <RefreshCw className="mr-1.5 size-3.5" />
              刷新
            </Button>
            <Button variant="secondary" size="sm" asChild>
              <Link href="/function/workflows">自主编排态势</Link>
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={importingZip}
              onClick={() => importZipInputRef.current?.click()}
            >
              <FolderInput className="mr-1.5 size-3.5" />
              {importingZip ? "恢复中…" : "导入归档 (.zip)"}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setEditingTask(null);
                setCreateOpen(true);
              }}
            >
              <Plus className="mr-1.5 size-3.5" />
              新建挖掘任务
            </Button>
          </>
        }
      />

      <Tabs
        value={activeMainTab}
        onValueChange={(v) => setActiveMainTab(v as "active" | "archived")}
        className="space-y-4"
      >
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="active">活跃任务 ({tasks.length})</TabsTrigger>
          <TabsTrigger value="archived">
            <Archive className="mr-1.5 size-3.5" /> 归档任务 ({archives.length})
          </TabsTrigger>
        </TabsList>

        {/* TAB 1: ACTIVE TASKS */}
        <TabsContent value="active" className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-[240px] max-w-md flex-1">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
              <Input
                placeholder="搜索任务名、测绘语句、引擎…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="pl-8"
              />
            </div>
            <Select value={categoryFilter} onValueChange={setCategoryFilter}>
              <SelectTrigger className="w-[155px]">
                <SelectValue placeholder="任务分类" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部分类</SelectItem>
                <SelectItem value="web_src">Web / API</SelectItem>
                <SelectItem value="mobile_app">移动 APP</SelectItem>
                <SelectItem value="miniprogram">微信小程序</SelectItem>
                <SelectItem value="firmware_device">固件与网络设备</SelectItem>
              </SelectContent>
            </Select>
            <Select value={srcFilter} onValueChange={setSrcFilter}>
              <SelectTrigger className="w-[145px]">
                <SelectValue placeholder="SRC 模式" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部模式</SelectItem>
                <SelectItem value="edusrc">EduSRC (高校)</SelectItem>
                <SelectItem value="enterprise">企业 / 授权</SelectItem>
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-[140px]">
                <SelectValue placeholder="状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="running">运行中</SelectItem>
                <SelectItem value="created">已创建</SelectItem>
                <SelectItem value="paused">已暂停</SelectItem>
                <SelectItem value="stopped">已停止</SelectItem>
              </SelectContent>
            </Select>

            {selectedTaskIds.size > 0 ? (
              <div className="flex items-center gap-2">
                <Badge variant="secondary">已选 {selectedTaskIds.size} 项</Badge>
                <Button size="sm" variant="outline" onClick={() => void handleBatchArchiveSelected()}>
                  <Archive className="mr-1.5 size-3.5" /> 归档选中
                </Button>
              </div>
            ) : null}
          </div>

          <Card>
            <CardContent className="p-0">
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10">
                        <Checkbox
                          checked={allFilteredSelected}
                          onCheckedChange={(checked) => {
                            if (checked === true) {
                              setSelectedTaskIds(new Set(filteredTasks.map((t) => t.id)));
                            } else {
                              setSelectedTaskIds(new Set());
                            }
                          }}
                          aria-label="全选当前页任务"
                        />
                      </TableHead>
                      <TableHead className="min-w-[220px]">任务与范围状态</TableHead>
                      <TableHead>分类 / 轨道 / 来源</TableHead>
                      <TableHead className="w-[170px]">目标推进</TableHead>
                      <TableHead className="text-right">待复审 / 总漏洞</TableHead>
                      <TableHead>并发 / 护栏</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {loading ? (
                      <TableRow>
                        <TableCell colSpan={8} className="h-28 text-center text-sm text-muted-foreground">
                          正在加载任务列表…
                        </TableCell>
                      </TableRow>
                    ) : filteredTasks.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="h-28 text-center text-sm text-muted-foreground">
                          暂无匹配任务，点击右上角「新建挖掘任务」开始。
                        </TableCell>
                      </TableRow>
                    ) : (
                      filteredTasks.map((t) => {
                        const total = Number(t.total_targets ?? t.stats?.total_targets ?? 0);
                        const done = Number(t.stats?.done_targets ?? 0);
                        const pct = calcProgress(t);
                        const pendingCnt = pendingScopeByTask[t.id] ?? 0;
                        return (
                          <TableRow key={t.id}>
                            <TableCell>
                              <Checkbox
                                checked={selectedTaskIds.has(t.id)}
                                onCheckedChange={(checked) =>
                                  setSelectedTaskIds((prev) => {
                                    const next = new Set(prev);
                                    if (checked === true) next.add(t.id);
                                    else next.delete(t.id);
                                    return next;
                                  })
                                }
                              />
                            </TableCell>
                            <TableCell>
                              <div className="space-y-1">
                                <Link
                                  href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                                  className="font-medium text-sm hover:text-primary hover:underline"
                                >
                                  {t.name}
                                </Link>
                                <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                                  {pendingCnt > 0 ? (
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      className="h-6 border-amber-500/60 bg-amber-500/10 px-2 text-[11px] text-amber-700 dark:text-amber-300"
                                      onClick={() => void openScopeConfirmModal(t)}
                                    >
                                      <ListChecks className="mr-1 size-3" />
                                      待确认测绘范围 ({pendingCnt} 台)
                                    </Button>
                                  ) : String((t.program_profile?.category_meta as Record<string, unknown> | undefined)?.pipeline_stage || "") ===
                                    "awaiting_scope_confirm" ? (
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      className="h-6 border-amber-500/60 bg-amber-500/10 px-2 text-[11px] text-amber-700 dark:text-amber-300"
                                      asChild
                                    >
                                      <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}>
                                        <ListChecks className="mr-1 size-3" />
                                        待确认范围 / 查看测绘汇报
                                      </Link>
                                    </Button>
                                  ) : t.fofa_query ? (
                                    <span className="max-w-[240px] truncate font-mono">{t.fofa_query}</span>
                                  ) : (t.manual_targets?.length ?? 0) === 0 &&
                                    ["mobile_app", "miniprogram", "firmware_device"].includes(
                                      String(t.program_profile?.task_category || ""),
                                    ) ? (
                                    <span>由逆向智能体自动提取加入清单</span>
                                  ) : (
                                    <span>目标 {t.manual_targets?.length ?? 0} 条</span>
                                  )}
                                  {Array.isArray((t.program_profile?.category_meta as Record<string, unknown> | undefined)?.staged_files) &&
                                  ((t.program_profile?.category_meta as Record<string, unknown>).staged_files as unknown[]).length > 0 ? (
                                    <Badge variant="secondary" className="text-[10px]">
                                      含逆向附件
                                    </Badge>
                                  ) : null}
                                </div>
                              </div>
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-wrap items-center gap-1">
                                <Badge variant="outline" className="border-primary/40 text-xs font-medium">
                                  {CATEGORY_LABELS[t.program_profile?.task_category || "web_src"] || "Web / API"}
                                </Badge>
                                <Badge variant={t.src_type === "edusrc" ? "default" : "secondary"} className="text-xs">
                                  {t.src_type === "edusrc" ? "EduSRC" : "企业SRC"}
                                </Badge>
                                <Badge variant="outline" className="text-xs uppercase">
                                  {t.engine || SOURCE_LABELS[t.target_source] || t.target_source}
                                </Badge>
                              </div>
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-2">
                                <Progress value={pct} className="h-1.5 flex-1" />
                                <span className="text-xs tabular-nums text-muted-foreground">
                                  {done}/{total}
                                </span>
                              </div>
                            </TableCell>
                            <TableCell className="text-right text-sm tabular-nums">
                              <span className="font-semibold text-amber-600 dark:text-amber-400">
                                {t.pending_user_review ?? 0}
                              </span>
                              <span className="text-muted-foreground"> / {t.total_vulns ?? 0}</span>
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground">
                              <div>
                                {t.concurrency} 并发 · 深挖 {t.deepen_cap}
                              </div>
                              <div>护栏 {t.guard_ops?.length ?? 0} 项</div>
                            </TableCell>
                            <TableCell>
                              <StatusBadge domain="task" value={t.status} dot />
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-0.5">
                                <Button variant="ghost" size="icon" title="任务大屏" asChild>
                                  <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}>
                                    <Eye className="size-4" />
                                  </Link>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title="编辑配置"
                                  onClick={() => {
                                    setEditingTask(t);
                                    setCreateOpen(true);
                                  }}
                                >
                                  <Pencil className="size-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title="目标闸门"
                                  onClick={() => void openGoalsModal(t)}
                                >
                                  <Flag className="size-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title="归档任务"
                                  onClick={() => void handleArchiveSingleTask(t)}
                                >
                                  <Archive className="size-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title="下载 .zip 归档包"
                                  onClick={() => void riddleApi.exportTaskArchiveZip(t.id)}
                                >
                                  <Download className="size-4" />
                                </Button>
                                {t.status === "running" ? (
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    title="暂停"
                                    onClick={() => void handleAction(t, "pause")}
                                  >
                                    <Pause className="size-4" />
                                  </Button>
                                ) : (
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    title="启动"
                                    onClick={() => void handleAction(t, "start")}
                                  >
                                    <Play className="size-4 text-emerald-600" />
                                  </Button>
                                )}
                                {t.status === "running" || t.status === "paused" ? (
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    title="停止"
                                    onClick={() => void handleAction(t, "stop")}
                                  >
                                    <Square className="size-4" />
                                  </Button>
                                ) : null}
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title="删除任务"
                                  onClick={() => void handleAction(t, "delete")}
                                >
                                  <Trash2 className="size-4 text-destructive" />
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
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 2: ARCHIVED TASKS */}
        <TabsContent value="archived" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative min-w-[240px] max-w-md flex-1">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
              <Input
                placeholder="搜索归档任务名或原任务 ID…"
                value={archiveSearch}
                onChange={(e) => setArchiveSearch(e.target.value)}
                className="pl-8"
              />
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={importingZip}
              onClick={() => importZipInputRef.current?.click()}
            >
              <Upload className="mr-1.5 size-3.5" /> 上传外部 `.zip` 归档恢复
            </Button>
          </div>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>归档任务名称</TableHead>
                    <TableHead>原模式与状态</TableHead>
                    <TableHead>证据包数据量</TableHead>
                    <TableHead>体积与 SHA-256</TableHead>
                    <TableHead>归档时间</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredArchives.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="h-28 text-center text-sm text-muted-foreground">
                        暂无已归档任务。
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredArchives.map((arch) => (
                      <TableRow key={arch.id}>
                        <TableCell>
                          <div className="font-medium text-sm">{arch.task_name}</div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            #{arch.origin_task_id.slice(0, 10)}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline" className="text-xs">
                              {arch.src_type === "edusrc" ? "EduSRC" : "企业SRC"}
                            </Badge>
                            <Badge variant="secondary" className="text-xs">
                              {arch.orig_status}
                            </Badge>
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          目标 {arch.counts?.targets ?? 0} · 意图 {arch.counts?.exploration_intents ?? 0} · 漏洞{" "}
                          {arch.counts?.findings ?? 0} · 双图 {arch.counts?.fusion_graph_nodes ?? 0}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          <div>{fmtBytes(arch.size_bytes)}</div>
                          <div className="text-[10px] text-muted-foreground">
                            sha256:{arch.bundle_sha256.slice(0, 12)}…
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {arch.created_at.replace("T", " ").slice(0, 19)}
                        </TableCell>
                        <TableCell className="text-right space-x-1">
                          <Button size="sm" variant="outline" onClick={() => void handleRestoreArchive(arch)}>
                            <Undo2 className="mr-1 size-3.5" /> 还原
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => void riddleApi.downloadStoredTaskArchive(arch.id)}
                          >
                            <Download className="size-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => void handleDeleteArchive(arch)}
                          >
                            <Trash2 className="size-3.5 text-destructive" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Right-Side Create / Edit Task Drawer */}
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

      {/* Cyberspace Candidate Scope Confirmation Modal */}
      <Dialog open={Boolean(scopeModalTask)} onOpenChange={(open) => !open && setScopeModalTask(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>确认测绘资产测试范围 — {scopeModalTask?.name}</DialogTitle>
            <DialogDescription>
              智能体已根据逆向提取的固件/设备指纹检索出以下候选公网资产。请勾选确认授权测试范围，确认后智能体将对选中目标执行完整漏洞复现验证。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">
                共 {scopeCandidates.length} 台候选资产，当前已勾选 {checkedCandidateUrls.size} 台
              </span>
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  onClick={() => setCheckedCandidateUrls(new Set(scopeCandidates.map((c) => c.url)))}
                >
                  全选
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 text-xs"
                  onClick={() => setCheckedCandidateUrls(new Set())}
                >
                  清空
                </Button>
              </div>
            </div>
            <div className="max-h-80 space-y-1.5 overflow-y-auto rounded-lg border p-2">
              {scopeCandidates.map((c) => (
                <label
                  key={c.url}
                  className="flex cursor-pointer items-center justify-between gap-3 rounded border bg-muted/15 px-3 py-2 hover:bg-muted/35"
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
                        标题：{c.title || "-"} · 归属：{c.org || c.domain || c.ip}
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
              暂不启动
            </Button>
            <Button
              disabled={confirmingScope || checkedCandidateUrls.size === 0}
              onClick={() => void handleConfirmScopeAndStart()}
            >
              <CheckCircle2 className="mr-1.5 size-3.5" />
              {confirmingScope ? "确认中…" : `确认范围并启动复现验证 (${checkedCandidateUrls.size})`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Fusion Goal Gate Modal */}
      <Dialog open={Boolean(goalTask)} onOpenChange={(open) => !open && setGoalTask(null)}>
        <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>融合目标闸门 — {goalTask?.name}</DialogTitle>
            <DialogDescription>
              为任务定义可核验的验收标准（GoalGate），决定任务诚实终态（achieved / incomplete）。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-muted-foreground">
                {goalEval
                  ? `评估状态：${String(goalEval.summary ?? "未评估")}`
                  : "点击「智能拆解目标」自动生成可核验标准"}
              </div>
              <Button variant="outline" size="sm" onClick={() => void handleSuggestGoalsForTask()} disabled={goalLoading}>
                <Sparkles className="mr-1.5 size-3.5" />
                智能拆解目标
              </Button>
            </div>
            {goals.map((g, idx) => (
              <div key={String(g.id ?? g.goal_key ?? idx)} className="space-y-1.5 rounded-lg border p-3">
                <Input
                  value={String(g.title ?? "")}
                  onChange={(e) =>
                    setGoals((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, title: e.target.value } : item)),
                    )
                  }
                  className="h-8 font-medium text-sm"
                />
                <Input
                  value={String(g.criteria ?? "")}
                  onChange={(e) =>
                    setGoals((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, criteria: e.target.value } : item)),
                    )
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
    </div>
  );
}
