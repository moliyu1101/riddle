"use client";

import * as React from "react";
import { Archive, Coins, Eye, Gauge, RefreshCw, Save, Search } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import {
  type BudgetPolicyConfig,
  type ContextDigestItem,
  riddleApi,
  type TaskBudgetGateResponse,
  type TaskContextPreviewResponse,
} from "@/lib/riddle-api";

interface Props {
  taskId: string;
}

export function P3GovernancePanel({ taskId }: Props) {
  const [ctxPreview, setCtxPreview] = React.useState<TaskContextPreviewResponse | null>(null);
  const [budgetGate, setBudgetGate] = React.useState<TaskBudgetGateResponse | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [compacting, setCompacting] = React.useState(false);
  const [savingBudget, setSavingBudget] = React.useState(false);

  const [policyForm, setPolicyForm] = React.useState<BudgetPolicyConfig>({
    max_task_tokens: 0,
    max_task_usd: 0,
    max_intent_tokens: 0,
    max_intent_usd: 0,
    warn_ratio: 0.8,
    economy_model: "",
  });

  const [expandedDigest, setExpandedDigest] = React.useState<{
    id: string;
    title: string;
    raw: Record<string, unknown>;
  } | null>(null);

  const [traceKeyword, setTraceKeyword] = React.useState("");
  const [traceResults, setTraceResults] = React.useState<{
    events: Array<Record<string, unknown>>;
    intents: Array<Record<string, unknown>>;
  } | null>(null);

  const loadAll = React.useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    try {
      const [ctx, bgt] = await Promise.all([
        riddleApi.getTaskContextPreview(taskId),
        riddleApi.getTaskBudgetGate(taskId),
      ]);
      setCtxPreview(ctx);
      setBudgetGate(bgt);
      if (bgt?.status?.policy) {
        setPolicyForm(bgt.status.policy);
      }
    } catch (err) {
      toast.error(`加载治理视图失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveBudget = async () => {
    setSavingBudget(true);
    try {
      const res = await riddleApi.updateTaskBudgetPolicy(taskId, policyForm);
      setBudgetGate(res.gate);
      toast.success("双层成本预算策略已更新并实时生效");
    } catch (err) {
      toast.error(`保存预算失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingBudget(false);
    }
  };

  const handleCompactGraph = async () => {
    setCompacting(true);
    try {
      const res = await riddleApi.compactTaskGraph(taskId, { hot_keep: 4, min_batch: 1, force: true });
      toast.success(
        res.created_count > 0
          ? `已生成 ${res.created_count} 个冷图 Digest 节点（归档 ${res.archived_intents} 条终态意图）`
          : "当前无可归档的超出热窗终态意图",
      );
      await loadAll();
    } catch (err) {
      toast.error(`冷图压缩失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCompacting(false);
    }
  };

  const handleExpandDigest = async (d: ContextDigestItem) => {
    try {
      const res = await riddleApi.expandContextDigest(d.id, taskId);
      setExpandedDigest({ id: d.id, title: res.title, raw: res.raw });
    } catch (err) {
      toast.error(`展开冷图节点失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSearchTraces = async () => {
    try {
      const res = await riddleApi.searchSiblingTraces(taskId, { keyword: traceKeyword, limit: 15 });
      setTraceResults({ events: res.events ?? [], intents: res.intents ?? [] });
    } catch (err) {
      toast.error(`检索跨 Worker 轨迹失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const taskUsage = budgetGate?.status?.task_usage;
  const usagePct = Math.min(100, Math.round((budgetGate?.usage_ratio ?? 0) * 100));
  const indexLayer = ctxPreview?.layers?.index;
  const summaryLayer = ctxPreview?.layers?.summary;
  const discLayer = ctxPreview?.layers?.discipline;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Card 1: Dual-Layer Token & USD Budget Gateway */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Coins className="size-4 text-primary" /> 任务级 / 意图级双层成本预算网关
              </CardTitle>
              <CardDescription className="text-xs">
                达 80% 自动切换高性价比模型并注入收敛提示；达 100% 优雅收尾保留全部证据与反思。
              </CardDescription>
            </div>
            <Badge
              variant={
                budgetGate?.tier === "exhausted"
                  ? "destructive"
                  : budgetGate?.tier === "economy_converge"
                    ? "secondary"
                    : "default"
              }
            >
              {budgetGate?.tier === "exhausted"
                ? "100% 已封顶收敛"
                : budgetGate?.tier === "economy_converge"
                  ? "80% 经济收敛中"
                  : "正常水位"}
            </Badge>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="rounded-lg border bg-muted/20 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">累计 Token / 估算美元成本：</span>
                <span className="font-mono font-semibold">
                  {(taskUsage?.total_tokens ?? 0).toLocaleString()} tok · ${(taskUsage?.cost_usd ?? 0).toFixed(4)}
                </span>
              </div>
              <Progress value={usagePct} className="h-1.5" />
              <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                <span>请求次数：{taskUsage?.requests ?? 0} 次（缓存命中 {(taskUsage?.cache_hit_tokens ?? 0).toLocaleString()} tok）</span>
                <span>预算占用率：{usagePct}%</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <label className="text-muted-foreground">任务 Token 上限（0=不限）</label>
                <Input
                  type="number"
                  className="h-8 text-xs"
                  value={policyForm.max_task_tokens}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, max_task_tokens: Number(e.target.value || 0) }))}
                />
              </div>
              <div className="space-y-1">
                <label className="text-muted-foreground">任务美元上限 USD（0=不限）</label>
                <Input
                  type="number"
                  step="0.1"
                  className="h-8 text-xs"
                  value={policyForm.max_task_usd}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, max_task_usd: Number(e.target.value || 0) }))}
                />
              </div>
              <div className="space-y-1">
                <label className="text-muted-foreground">单条意图 Token 上限（0=不限）</label>
                <Input
                  type="number"
                  className="h-8 text-xs"
                  value={policyForm.max_intent_tokens}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, max_intent_tokens: Number(e.target.value || 0) }))}
                />
              </div>
              <div className="space-y-1">
                <label className="text-muted-foreground">单条意图 USD 上限（0=不限）</label>
                <Input
                  type="number"
                  step="0.05"
                  className="h-8 text-xs"
                  value={policyForm.max_intent_usd}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, max_intent_usd: Number(e.target.value || 0) }))}
                />
              </div>
              <div className="space-y-1">
                <label className="text-muted-foreground">收敛预警比例（0.50 ~ 0.98）</label>
                <Input
                  type="number"
                  step="0.05"
                  className="h-8 text-xs"
                  value={policyForm.warn_ratio}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, warn_ratio: Number(e.target.value || 0.8) }))}
                />
              </div>
              <div className="space-y-1">
                <label className="text-muted-foreground">80% 自动切换轻量模型名</label>
                <Input
                  className="h-8 text-xs font-mono"
                  placeholder="如 deepseek-chat / gpt-4o-mini"
                  value={policyForm.economy_model}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, economy_model: e.target.value }))}
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onClick={() => void loadAll()} disabled={loading}>
                <RefreshCw className="mr-1.5 size-3.5" /> 刷新计量
              </Button>
              <Button size="sm" onClick={() => void handleSaveBudget()} disabled={savingBudget}>
                <Save className="mr-1.5 size-3.5" /> 保存预算策略
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Card 2: Three-Tier Context Economy & Cold-Graph Digests */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Gauge className="size-4 text-primary" /> 三层上下文预算（Index / Summary / Raw）
              </CardTitle>
              <CardDescription className="text-xs">
                Index ≤ 3KB、Summary ≤ 12KB、Discipline 合规约束永不折叠；历史连通子图自动冷压为 Digest。
              </CardDescription>
            </div>
            <Button size="sm" variant="secondary" onClick={() => void handleCompactGraph()} disabled={compacting}>
              <Archive className="mr-1.5 size-3.5" /> 冷压历史探索图
            </Button>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
              <div className="space-y-1">
                <div className="flex justify-between">
                  <span>Index 索引层（上限 3,072 B）</span>
                  <span className="font-mono">
                    {indexLayer?.bytes ?? 0} / {indexLayer?.max_bytes ?? 3072} B
                  </span>
                </div>
                <Progress value={Math.min(100, Math.round((indexLayer?.utilization ?? 0) * 100))} className="h-1.5" />
              </div>
              <div className="space-y-1">
                <div className="flex justify-between">
                  <span>Summary 摘要层（上限 12,288 B）</span>
                  <span className="font-mono">
                    {summaryLayer?.bytes ?? 0} / {summaryLayer?.max_bytes ?? 12288} B
                  </span>
                </div>
                <Progress value={Math.min(100, Math.round((summaryLayer?.utilization ?? 0) * 100))} className="h-1.5" />
              </div>
              <div className="flex items-center justify-between pt-1 text-[11px] text-muted-foreground">
                <span>Discipline 不可折叠层：{discLayer?.bytes ?? 0} B（{discLayer?.blocks_count ?? 0} 块硬约束）</span>
                <span>冷图 Digest 节点：{ctxPreview?.digests?.length ?? 0} 个</span>
              </div>
            </div>

            <div className="space-y-1.5 max-h-48 overflow-y-auto">
              {(ctxPreview?.digests ?? []).length === 0 ? (
                <div className="rounded border border-dashed py-6 text-center text-muted-foreground">
                  暂无冷图归档节点（已完成意图超过热窗口或点击右上角按钮即可生成 Digest）
                </div>
              ) : (
                (ctxPreview?.digests ?? []).map((d) => (
                  <div key={d.id} className="flex items-center justify-between gap-2 rounded border p-2">
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{d.title}</div>
                      <div className="truncate text-[11px] text-muted-foreground">{d.summary}</div>
                    </div>
                    <Button size="sm" variant="ghost" onClick={() => void handleExpandDigest(d)}>
                      <Eye className="mr-1 size-3.5" /> 展开 Raw
                    </Button>
                  </div>
                ))
              )}
            </div>

            {expandedDigest ? (
              <div className="space-y-1 rounded-lg border bg-muted/30 p-2.5">
                <div className="flex items-center justify-between font-medium">
                  <span>Raw 无损展开：{expandedDigest.title}</span>
                  <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" onClick={() => setExpandedDigest(null)}>
                    收起
                  </Button>
                </div>
                <pre className="max-h-48 overflow-auto font-mono text-[11px]">
                  {JSON.stringify(expandedDigest.raw, null, 2)}
                </pre>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {/* Card 3: Raw Tier On-Demand Cross-Worker Trace Search */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Search className="size-4 text-primary" /> 跨兄弟 Worker 持久化原始轨迹按需检索（Raw Tier）
          </CardTitle>
          <CardDescription className="text-xs">
            对应智能体原生工具 `query_sibling_traces`，支持按端点路径、关键字或状态码跨 Worker 检索落盘历史动作。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="flex gap-2">
            <Input
              className="h-8 text-xs"
              placeholder="输入路径关键字（如 /api/admin、orders、SQL 或意图标题）…"
              value={traceKeyword}
              onChange={(e) => setTraceKeyword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleSearchTraces();
              }}
            />
            <Button size="sm" onClick={() => void handleSearchTraces()}>
              <Search className="mr-1.5 size-3.5" /> 检索轨迹
            </Button>
          </div>
          {traceResults ? (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2 max-h-56 overflow-y-auto">
              <div className="space-y-1.5 rounded border p-2">
                <div className="font-semibold text-muted-foreground">工具与事件轨迹 ({traceResults.events.length})</div>
                {traceResults.events.map((ev, i) => (
                  <div key={i} className="rounded bg-muted/25 p-1.5 font-mono text-[11px]">
                    [{String(ev.kind ?? "")}] {String(ev.message || ev.url || ev.command || "")}
                  </div>
                ))}
              </div>
              <div className="space-y-1.5 rounded border p-2">
                <div className="font-semibold text-muted-foreground">关联意图结论 ({traceResults.intents.length})</div>
                {traceResults.intents.map((it, i) => (
                  <div key={i} className="rounded bg-muted/25 p-1.5 text-[11px]">
                    <span className="font-mono font-medium">[{String(it.dimension ?? "")}]</span> {String(it.title ?? "")} —{" "}
                    <span className="text-muted-foreground">{String(it.reflection || it.result_summary || "")}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
