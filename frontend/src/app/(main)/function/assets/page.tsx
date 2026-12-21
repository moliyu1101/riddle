"use client";

import * as React from "react";
import Link from "next/link";
import {
  Database,
  Flame,
  GitBranch,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldBan,
  Sparkles,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { FloatingActionBar, MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  riddleApi,
  type AssetCompanyItem,
  type AssetsOverviewResponse,
  type HardTargetsStats,
  type KillsweepItem,
  type RiddleTarget,
  type RiddleTask,
} from "@/lib/riddle-api";
import { DualGraphViewer } from "./_components/dual-graph-viewer";
import { GlobalAssetLibrary } from "./_components/global-asset-library";

export default function AssetsPage() {
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [selectedTaskId, setSelectedTaskId] = React.useState("");
  const [assetOverview, setAssetOverview] = React.useState<AssetsOverviewResponse | null>(null);
  const [companies, setCompanies] = React.useState<AssetCompanyItem[]>([]);
  const [graphRefreshToken, setGraphRefreshToken] = React.useState(0);

  const [targetStatus, setTargetStatus] = React.useState("all");
  const [targetSearch, setTargetSearch] = React.useState("");
  const [targets, setTargets] = React.useState<RiddleTarget[]>([]);
  const [targetsLoading, setTargetsLoading] = React.useState(false);

  const [hardStats, setHardStats] = React.useState<HardTargetsStats | null>(null);
  const [hardStatus, setHardStatus] = React.useState("all");
  const [hardQuery, setHardQuery] = React.useState("");
  const [hardItems, setHardItems] = React.useState<RiddleTarget[]>([]);
  const [hardTotal, setHardTotal] = React.useState(0);
  const [hardLoading, setHardLoading] = React.useState(false);
  const [selectedHardIds, setSelectedHardIds] = React.useState<string[]>([]);
  const [injectIntel, setInjectIntel] = React.useState(true);
  const [reviving, setReviving] = React.useState(false);
  const [revivedTaskIds, setRevivedTaskIds] = React.useState<string[]>([]);

  const [killsweeps, setKillsweeps] = React.useState<KillsweepItem[]>([]);
  const [ksLoading, setKsLoading] = React.useState(false);
  const [ksOnlyHits, setKsOnlyHits] = React.useState(false);

  const loadAssetMeta = React.useCallback(async () => {
    try {
      const [ov, comp] = await Promise.all([riddleApi.getAssetsOverview(), riddleApi.listAssetCompanies()]);
      setAssetOverview(ov);
      setCompanies(comp.companies ?? []);
      setGraphRefreshToken((n) => n + 1);
    } catch {}
  }, []);

  const loadTasks = React.useCallback(async () => {
    try {
      const list = await riddleApi.listTasks();
      setTasks(list);
      if (list.length > 0 && !selectedTaskId) setSelectedTaskId(list[0].id);
    } catch {}
  }, [selectedTaskId]);

  const loadHardTargets = React.useCallback(async () => {
    setHardLoading(true);
    try {
      const [statsRes, listRes] = await Promise.all([
        riddleApi.getHardTargetsStats(),
        riddleApi.listHardTargets({ status: hardStatus, q: hardQuery.trim() || undefined, limit: 100 }),
      ]);
      setHardStats(statsRes);
      setHardItems(listRes.items ?? []);
      setHardTotal(listRes.total ?? 0);
      setSelectedHardIds([]);
    } catch {} finally {
      setHardLoading(false);
    }
  }, [hardStatus, hardQuery]);

  const loadTaskTargets = React.useCallback(async () => {
    if (!selectedTaskId) return;
    setTargetsLoading(true);
    try {
      setTargets(await riddleApi.getTaskTargets(selectedTaskId, targetStatus, 200));
    } catch {} finally {
      setTargetsLoading(false);
    }
  }, [selectedTaskId, targetStatus]);

  const loadKillsweeps = React.useCallback(async () => {
    if (!selectedTaskId) return;
    setKsLoading(true);
    try {
      setKillsweeps(await riddleApi.listKillsweeps(selectedTaskId, { only_hits: ksOnlyHits }));
    } catch {} finally {
      setKsLoading(false);
    }
  }, [selectedTaskId, ksOnlyHits]);

  React.useEffect(() => {
    void loadTasks();
    void loadHardTargets();
    void loadAssetMeta();
  }, [loadTasks, loadHardTargets, loadAssetMeta]);

  React.useEffect(() => {
    if (selectedTaskId) {
      void loadTaskTargets();
      void loadKillsweeps();
    }
  }, [selectedTaskId, loadTaskTargets, loadKillsweeps]);

  const filteredTargets = React.useMemo(() => {
    const q = targetSearch.trim().toLowerCase();
    if (!q) return targets;
    return targets.filter(
      (t) =>
        (t.host || "").toLowerCase().includes(q) ||
        (t.url || "").toLowerCase().includes(q) ||
        (t.title || "").toLowerCase().includes(q) ||
        (t.school || "").toLowerCase().includes(q) ||
        (t.org || "").toLowerCase().includes(q),
    );
  }, [targets, targetSearch]);

  const handleRevive = async (ids?: string[]) => {
    setReviving(true);
    try {
      const res = await riddleApi.reviveHardTargets({
        target_ids: ids && ids.length > 0 ? ids : undefined,
        status: hardStatus,
        q: hardQuery.trim() || undefined,
        limit: 50,
        inject_latest_intel: injectIntel,
      });
      setRevivedTaskIds(Array.isArray(res.task_ids) ? (res.task_ids as string[]) : []);
      toast.success(`已唤醒 ${Number(res.revived_count ?? res.revived ?? res.count ?? 0)} 个硬骨头目标`);
      await loadHardTargets();
    } catch (err) {
      toast.error(`唤醒失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setReviving(false);
    }
  };

  const handleKillsweepAction = async (k: KillsweepItem, action: "retry" | "enqueue" | "invalidate") => {
    try {
      if (action === "retry") await riddleApi.retryKillsweep(k.task_id, k.id);
      else if (action === "enqueue") await riddleApi.enqueueKillsweep(k.task_id, k.id, 3);
      else await riddleApi.invalidateKillsweep(k.task_id, k.id);
      toast.success("已执行通杀操作");
      await loadKillsweeps();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  return (
    <WorkspacePage
      title="攻击面资产"
      description="统一管理企业、根域、子域、IP、服务与接口真值库，支持双图拓扑、硬骨头唤醒与通杀扩面。"
      actions={
        <>
          <Button size="sm" asChild>
            <Link href="/function/collect">
              <Radar className="mr-1.5 size-3.5" /> 空间测绘收集
            </Link>
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void loadAssetMeta();
              void loadHardTargets();
              void loadTaskTargets();
              void loadKillsweeps();
            }}
          >
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "共享资产真值", value: assetOverview?.total_assets ?? 0, icon: Database, hint: `归属主体 ${companies.length}` },
          {
            label: "硬骨头 / 跳过",
            value: hardStats?.total ?? 0,
            icon: Flame,
            accentClass: (hardStats?.dead ?? 0) > 0 ? "text-amber-500" : undefined,
            hint: `死磕 ${hardStats?.dead ?? 0} · 跳过 ${hardStats?.skipped ?? 0}`,
          },
          { label: "当前任务目标池", value: targets.length, icon: GitBranch, hint: "可按状态筛选" },
          { label: "通杀候选", value: killsweeps.length, icon: Zap, hint: "采纳通用洞后自动扩面" },
        ]}
      />

      <Tabs defaultValue="library" className="space-y-4">
        <TabsList className="h-auto flex-wrap bg-muted/45 p-1">
          <TabsTrigger value="library" className="h-7 px-3 text-xs">
            <Database className="mr-1.5 size-3.5" /> 资产库
          </TabsTrigger>
          <TabsTrigger value="dualgraph" className="h-7 px-3 text-xs">
            <GitBranch className="mr-1.5 size-3.5" /> 双图拓扑
          </TabsTrigger>
          <TabsTrigger value="hard" className="h-7 px-3 text-xs">
            <Flame className="mr-1.5 size-3.5" /> 硬骨头 ({hardStats?.total ?? 0})
          </TabsTrigger>
          <TabsTrigger value="targets" className="h-7 px-3 text-xs">
            目标池 ({targets.length})
          </TabsTrigger>
          <TabsTrigger value="killsweep" className="h-7 px-3 text-xs">
            <Zap className="mr-1.5 size-3.5" /> 通杀 ({killsweeps.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="library">
          <GlobalAssetLibrary overview={assetOverview} companies={companies} onReloadAll={() => void loadAssetMeta()} />
        </TabsContent>

        <TabsContent value="dualgraph">
          <DualGraphViewer tasks={tasks} companies={companies} refreshToken={graphRefreshToken} />
        </TabsContent>

        <TabsContent value="hard" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px]">
                <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                <Input value={hardQuery} onChange={(e) => setHardQuery(e.target.value)} placeholder="搜索主机、原因…" className="h-8 bg-background pl-8 text-xs" />
              </div>
              <Select value={hardStatus} onValueChange={setHardStatus}>
                <SelectTrigger className="h-8 w-[128px] bg-background text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部状态</SelectItem>
                  <SelectItem value="dead">死磕失败</SelectItem>
                  <SelectItem value="skipped">已跳过</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="flex cursor-pointer items-center gap-1.5">
                <Checkbox checked={injectIntel} onCheckedChange={(v) => setInjectIntel(Boolean(v))} />
                注入最新情报
              </label>
              <Button size="sm" variant="secondary" className="h-8 text-xs" disabled={reviving || hardTotal === 0} onClick={() => void handleRevive()}>
                <Sparkles className="mr-1.5 size-3.5" /> 回捞前 50 条
              </Button>
            </div>
          </div>

          {revivedTaskIds.length > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-4 py-2.5 text-xs">
              <span>已重新入队，涉及 {revivedTaskIds.length} 个任务。</span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  className="h-7 text-xs"
                  onClick={async () => {
                    for (const tid of revivedTaskIds) {
                      try {
                        await riddleApi.startTask(tid);
                      } catch {}
                    }
                    toast.success("已启动涉及任务");
                    setRevivedTaskIds([]);
                  }}
                >
                  <Play className="mr-1 size-3" /> 启动
                </Button>
                <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setRevivedTaskIds([])}>
                  关闭
                </Button>
              </div>
            </div>
          ) : null}

          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10">
                    <Checkbox
                      checked={hardItems.length > 0 && selectedHardIds.length === hardItems.length}
                      onCheckedChange={(v) => setSelectedHardIds(v ? hardItems.map((i) => i.id) : [])}
                    />
                  </TableHead>
                  <TableHead>目标主机</TableHead>
                  <TableHead>任务 / 归属</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>原因</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {hardLoading ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      加载中…
                    </TableCell>
                  </TableRow>
                ) : hardItems.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      暂无硬骨头目标
                    </TableCell>
                  </TableRow>
                ) : (
                  hardItems.map((it) => (
                    <TableRow key={it.id}>
                      <TableCell>
                        <Checkbox
                          checked={selectedHardIds.includes(it.id)}
                          onCheckedChange={(v) =>
                            setSelectedHardIds((prev) => (v ? [...prev, it.id] : prev.filter((x) => x !== it.id)))
                          }
                        />
                      </TableCell>
                      <TableCell className="max-w-[280px]">
                        <div className="truncate font-mono font-medium text-xs">{it.url || it.host}</div>
                        <div className="truncate text-[11px] text-muted-foreground">{it.title || it.ip || "-"}</div>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div>{it.task_name || it.task_id}</div>
                        <div className="text-[11px] text-muted-foreground">{it.school || it.org || "-"}</div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={it.status === "dead" ? "destructive" : "secondary"} className="text-[10px]">
                          {it.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[280px] truncate text-xs text-muted-foreground">
                        {it.dead_reason || it.last_error || it.priority_reason || "-"}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>

          <FloatingActionBar count={selectedHardIds.length} onClear={() => setSelectedHardIds([])}>
            <Button size="sm" variant="secondary" className="h-7 gap-1 text-xs" disabled={reviving} onClick={() => void handleRevive(selectedHardIds)}>
              <RotateCcw className="size-3" /> 唤醒重新入队
            </Button>
          </FloatingActionBar>
        </TabsContent>

        <TabsContent value="targets" className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={selectedTaskId} onValueChange={setSelectedTaskId}>
              <SelectTrigger className="h-8 w-[210px] bg-background text-xs">
                <SelectValue placeholder="选择任务" />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {t.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={targetStatus} onValueChange={setTargetStatus}>
              <SelectTrigger className="h-8 w-[124px] bg-background text-xs">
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
            <div className="relative min-w-[200px] flex-1 max-w-sm">
              <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
              <Input value={targetSearch} onChange={(e) => setTargetSearch(e.target.value)} placeholder="筛选 URL、标题…" className="h-8 bg-background pl-8 text-xs" />
            </div>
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
                {targetsLoading ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      加载中…
                    </TableCell>
                  </TableRow>
                ) : filteredTargets.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      暂无匹配目标
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredTargets.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell className="max-w-[320px]">
                        <div className="truncate font-mono font-medium text-xs">{t.url || t.host}</div>
                        <div className="truncate text-[11px] text-muted-foreground">{t.title || t.ip || "-"}</div>
                      </TableCell>
                      <TableCell className="text-xs">{t.school || t.org || "-"}</TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">{Number(t.priority_score ?? 0).toFixed(1)}</TableCell>
                      <TableCell>
                        <Badge variant={t.status === "done" ? "default" : "secondary"} className="text-[10px]">
                          {t.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        {t.status === "queued" || t.status === "scanning" ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-7 text-xs"
                            onClick={async () => {
                              await riddleApi.skipTaskTarget(selectedTaskId, t.id);
                              toast.success("已跳过");
                              await loadTaskTargets();
                            }}
                          >
                            <ShieldBan className="mr-1 size-3" /> 跳过
                          </Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        <TabsContent value="killsweep" className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <Select value={selectedTaskId} onValueChange={setSelectedTaskId}>
              <SelectTrigger className="h-8 w-[210px] bg-background text-xs">
                <SelectValue placeholder="选择任务" />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {t.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <label className="flex cursor-pointer items-center gap-1.5 text-xs">
              <Checkbox checked={ksOnlyHits} onCheckedChange={(v) => setKsOnlyHits(Boolean(v))} />
              仅看确认命中
            </label>
          </div>

          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>产品与源漏洞</TableHead>
                  <TableHead>测绘语法</TableHead>
                  <TableHead>命中 / 衍生洞</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ksLoading ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      加载中…
                    </TableCell>
                  </TableRow>
                ) : killsweeps.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      暂无通杀候选记录
                    </TableCell>
                  </TableRow>
                ) : (
                  killsweeps.map((k) => (
                    <TableRow key={k.id}>
                      <TableCell className="max-w-[260px]">
                        <div className="truncate font-medium text-xs">{k.product_name || k.vuln_type}</div>
                        <div className="truncate text-[11px] text-muted-foreground">{k.origin_title || k.vuln_summary}</div>
                      </TableCell>
                      <TableCell className="max-w-[240px] truncate font-mono text-xs text-muted-foreground">
                        {k.fofa_query || k.fingerprint || "-"}
                      </TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">
                        {k.asset_count} / {k.derived_count}
                      </TableCell>
                      <TableCell>
                        <Badge variant={k.is_killsweep ? "default" : "secondary"} className="text-[10px]">
                          {k.status || "pending"}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1">
                          {k.has_sites ? (
                            <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => void handleKillsweepAction(k, "enqueue")}>
                              入队 3 站
                            </Button>
                          ) : null}
                          {k.retryable ? (
                            <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void handleKillsweepAction(k, "retry")}>
                              重试
                            </Button>
                          ) : null}
                          <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void handleKillsweepAction(k, "invalidate")}>
                            无效
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
