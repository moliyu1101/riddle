"use client";

import * as React from "react";
import {
  ArrowRightLeft,
  Brain,
  CheckCircle2,
  FlaskConical,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  type BenchmarkCompareResponse,
  type BenchmarkRunItem,
  type BenchmarkScenarioItem,
  type FindingRegressionItem,
  type ReflectionEntryItem,
  riddleApi,
} from "@/lib/riddle-api";

export default function EvalAndRegressionPage() {
  const [regressions, setRegressions] = React.useState<FindingRegressionItem[]>([]);
  const [regStatusFilter, setRegStatusFilter] = React.useState("all");
  const [syncingReg, setSyncingReg] = React.useState(false);
  const [replayingBatch, setReplayingBatch] = React.useState(false);
  const [replayingId, setReplayingId] = React.useState<string | null>(null);

  const [scenarios, setScenarios] = React.useState<BenchmarkScenarioItem[]>([]);
  const [runs, setRuns] = React.useState<BenchmarkRunItem[]>([]);
  const [benchMode, setBenchMode] = React.useState<"deterministic_pipeline" | "live_agent">("deterministic_pipeline");
  const [benchName, setBenchName] = React.useState("");
  const [runningBench, setRunningBench] = React.useState(false);
  const [selectedRun, setSelectedRun] = React.useState<BenchmarkRunItem | null>(null);

  const [compareA, setCompareA] = React.useState("");
  const [compareB, setCompareB] = React.useState("");
  const [compareRes, setCompareRes] = React.useState<BenchmarkCompareResponse | null>(null);

  const [reflections, setReflections] = React.useState<ReflectionEntryItem[]>([]);
  const [refHostFilter, setRefHostFilter] = React.useState("");

  const loadAll = React.useCallback(async () => {
    try {
      const [regRes, scRes, runRes, refRes] = await Promise.all([
        riddleApi.listFindingRegressions({
          status: regStatusFilter === "all" ? "" : regStatusFilter,
          limit: 100,
        }),
        riddleApi.listBenchmarkScenarios(),
        riddleApi.listBenchmarkRuns(30),
        riddleApi.listReflections({ host: refHostFilter.trim(), limit: 50 }),
      ]);
      setRegressions(regRes.items ?? []);
      setScenarios(scRes.items ?? []);
      const runList = runRes.items ?? [];
      setRuns(runList);
      if (runList.length > 0 && !selectedRun) {
        setSelectedRun(runList[0]);
      }
      setReflections(refRes.items ?? []);
    } catch (err) {
      toast.error(`加载质量与回归数据失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [regStatusFilter, refHostFilter, selectedRun]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSyncRegressions = async () => {
    setSyncingReg(true);
    try {
      const res = await riddleApi.syncFindingRegressions({ limit: 200 });
      toast.success(`已从漏洞库提取并同步 ${res.synced_count} 条确定性回归断言`);
      await loadAll();
    } catch (err) {
      toast.error(`同步回归库失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSyncingReg(false);
    }
  };

  const handleReplaySingle = async (id: string) => {
    setReplayingId(id);
    try {
      const res = await riddleApi.replaySingleRegression(id);
      const st = String(res.replay?.status_label ?? res.regression.last_status_label);
      toast.success(`重放完成：${st}`);
      await loadAll();
    } catch (err) {
      toast.error(`重放失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setReplayingId(null);
    }
  };

  const handleReplayBatch = async () => {
    setReplayingBatch(true);
    try {
      const res = await riddleApi.replayBatchRegressions({
        status_filter: regStatusFilter === "all" ? "" : regStatusFilter,
        limit: 30,
      });
      toast.success(
        `批量重放完成（共 ${res.replayed_count} 条）：未修复 ${res.counts?.reproduced ?? 0} / 已修复 ${res.counts?.fixed ?? 0}`,
      );
      await loadAll();
    } catch (err) {
      toast.error(`批量重放失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setReplayingBatch(false);
    }
  };

  const handleRunBenchmark = async () => {
    setRunningBench(true);
    try {
      const res = await riddleApi.runBenchmarkSuite({
        name: benchName.trim() || undefined,
        mode: benchMode,
        max_tokens_budget: 80000,
      });
      setSelectedRun(res.run);
      toast.success(
        `靶场评测完成：Recall ${Math.round(res.run.recall * 100)}% · Precision ${Math.round(res.run.precision * 100)}% · F1 ${Math.round(res.run.f1_score * 100)}%`,
      );
      await loadAll();
    } catch (err) {
      toast.error(`靶场评测执行失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setRunningBench(false);
    }
  };

  const handleCompare = async () => {
    if (!compareA || !compareB || compareA === compareB) {
      toast.error("请选择两次不同的历史评测记录进行 A/B 对比");
      return;
    }
    try {
      const res = await riddleApi.compareBenchmarkRuns(compareA, compareB);
      setCompareRes(res);
    } catch (err) {
      toast.error(`A/B 对比失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  return (
    <div className="flex min-h-full flex-col">
      <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b bg-background/95 px-4 py-3 backdrop-blur md:px-6">
        <div className="flex items-center gap-2.5">
          <SidebarTrigger />
          <div>
            <h1 className="flex items-center gap-2 text-base font-semibold">
              <FlaskConical className="size-4 text-primary" /> 确定性漏洞回归 · 靶场评测基准 · 双向经验库
            </h1>
            <p className="text-xs text-muted-foreground">
              零 LLM 成本 Baseline + Proof 差分回归重放、内置本地 10 场景真实靶场定量评测与跨任务负向经验检索
            </p>
          </div>
        </div>
        <Button size="sm" variant="outline" onClick={() => void loadAll()}>
          <RefreshCw className="mr-1.5 size-3.5" /> 刷新全部
        </Button>
      </header>

      <div className="flex-1 space-y-5 p-4 md:p-6">
        <Tabs defaultValue="benchmark" className="space-y-4">
          <TabsList className="h-auto flex-wrap">
            <TabsTrigger value="benchmark">
              <FlaskConical className="mr-1.5 size-3.5" /> 内置靶场评测基准 ({runs.length})
            </TabsTrigger>
            <TabsTrigger value="regressions">
              <RotateCcw className="mr-1.5 size-3.5" /> 确定性漏洞回归库 ({regressions.length})
            </TabsTrigger>
            <TabsTrigger value="reflections">
              <Brain className="mr-1.5 size-3.5" /> 双向反思与负向经验库 ({reflections.length})
            </TabsTrigger>
          </TabsList>

          {/* Tab 1: Built-in Target Benchmark Harness */}
          <TabsContent value="benchmark" className="space-y-4">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">启动真实本地靶场端到端评测（Local Ephemeral Range）</CardTitle>
                <CardDescription className="text-xs">
                  动态拉起 127.0.0.1 随机空闲端口 HTTP 微型靶场（含 8 大真实漏洞场景 + 2 个 RBAC/健康检查防误报对照接口），度量召回率、精确率、防幻觉门禁与回归重放闭环率。
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap items-end gap-3 text-xs">
                <div className="space-y-1 min-w-[220px]">
                  <label className="text-muted-foreground">评测运行名称（可选）</label>
                  <Input
                    className="h-8 text-xs"
                    placeholder="如 v1.4 提示词与双轨编排基线回归"
                    value={benchName}
                    onChange={(e) => setBenchName(e.target.value)}
                  />
                </div>
                <div className="space-y-1 min-w-[240px]">
                  <label className="text-muted-foreground">执行引擎模式</label>
                  <Select
                    value={benchMode}
                    onValueChange={(v) => setBenchMode(v as "deterministic_pipeline" | "live_agent")}
                  >
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="deterministic_pipeline">
                        确定性全栈流水线实测（零 Token · 10 场景全覆盖）
                      </SelectItem>
                      <SelectItem value="live_agent">
                        当前配置大模型实盘自主挖掘（带 80k Token 预算护栏）
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button size="sm" onClick={() => void handleRunBenchmark()} disabled={runningBench}>
                  <Play className="mr-1.5 size-3.5" /> {runningBench ? "靶场运行评测中…" : "立即启动真实靶场评测"}
                </Button>
              </CardContent>
            </Card>

            {selectedRun ? (
              <Card>
                <CardHeader className="pb-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <CardTitle className="text-sm flex items-center gap-2">
                        <CheckCircle2 className="size-4 text-emerald-500" /> 评测报告：{selectedRun.name}
                      </CardTitle>
                      <CardDescription className="text-xs font-mono">
                        Run ID: {selectedRun.id} · 引擎/模型: {selectedRun.model_name} · 耗时: {selectedRun.duration_ms} ms
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <Badge>Recall {Math.round(selectedRun.recall * 100)}%</Badge>
                      <Badge variant="secondary">Precision {Math.round(selectedRun.precision * 100)}%</Badge>
                      <Badge variant="outline">F1 {Math.round(selectedRun.f1_score * 100)}%</Badge>
                      <Badge variant="outline">
                        回归重放通过率 {Math.round(selectedRun.regression_replay_pass_rate * 100)}%
                      </Badge>
                      <Badge variant="outline">防幻觉拦截 {selectedRun.hallucination_blocked} 次</Badge>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="p-0">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>靶场场景</TableHead>
                        <TableHead>维度</TableHead>
                        <TableHead>判定结果</TableHead>
                        <TableHead>防幻觉账本</TableHead>
                        <TableHead>耗时</TableHead>
                        <TableHead>实测取证摘要</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {selectedRun.scenario_results.map((sr) => (
                        <TableRow key={sr.scenario_id}>
                          <TableCell className="text-xs font-medium">{sr.title}</TableCell>
                          <TableCell className="font-mono text-xs">{sr.dimension}</TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                sr.outcome === "TP" || sr.outcome === "TN" ? "default" : "destructive"
                              }
                            >
                              {sr.outcome}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs">{sr.ledger_verified ? "已核验" : "拦截"}</TableCell>
                          <TableCell className="font-mono text-xs">{sr.elapsed_ms} ms</TableCell>
                          <TableCell className="max-w-[360px] truncate text-xs text-muted-foreground">
                            {sr.detail}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            ) : null}

            {/* Historical Runs & A/B Comparator */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">历史评测记录 ({runs.length})</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2 max-h-72 overflow-y-auto text-xs">
                  {runs.length === 0 ? (
                    <div className="py-8 text-center text-muted-foreground">暂无评测记录，点击上方按钮即可运行基线评测</div>
                  ) : (
                    runs.map((r) => (
                      <div
                        key={r.id}
                        className="flex cursor-pointer items-center justify-between rounded border p-2.5 hover:bg-muted/30"
                        onClick={() => setSelectedRun(r)}
                      >
                        <div>
                          <div className="font-medium">{r.name}</div>
                          <div className="text-[11px] text-muted-foreground font-mono">
                            {r.id.slice(0, 8)} · TP={r.true_positives} FP={r.false_positives} FN={r.false_negatives} TN={r.true_negatives}
                          </div>
                        </div>
                        <Badge variant="outline">F1 {Math.round(r.f1_score * 100)}%</Badge>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm flex items-center gap-2">
                    <ArrowRightLeft className="size-4 text-primary" /> 评测版本 A/B 回归对比
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  <div className="grid grid-cols-2 gap-2">
                    <Select value={compareA} onValueChange={setCompareA}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue placeholder="选择基线运行 A" />
                      </SelectTrigger>
                      <SelectContent>
                        {runs.map((r) => (
                          <SelectItem key={r.id} value={r.id}>
                            {r.name} ({r.id.slice(0, 6)})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select value={compareB} onValueChange={setCompareB}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue placeholder="选择新版本运行 B" />
                      </SelectTrigger>
                      <SelectContent>
                        {runs.map((r) => (
                          <SelectItem key={r.id} value={r.id}>
                            {r.name} ({r.id.slice(0, 6)})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <Button size="sm" variant="secondary" onClick={() => void handleCompare()}>
                    计算 A/B 指标差分
                  </Button>
                  {compareRes ? (
                    <div className="rounded border bg-muted/20 p-2.5 space-y-1 font-mono text-[11px]">
                      <div>Recall 变化: {(compareRes.deltas.recall_delta * 100).toFixed(1)}%</div>
                      <div>Precision 变化: {(compareRes.deltas.precision_delta * 100).toFixed(1)}%</div>
                      <div>F1 变化: {(compareRes.deltas.f1_delta * 100).toFixed(1)}%</div>
                      <div>
                        改进场景: +{compareRes.deltas.improved_scenarios} · 退化场景: -{compareRes.deltas.regressed_scenarios}
                      </div>
                      <div>耗时变化: {compareRes.deltas.duration_ms_delta} ms</div>
                    </div>
                  ) : null}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex items-center gap-2">
                  <ShieldCheck className="size-4 text-primary" /> 内置标准评测场景目录 ({scenarios.length})
                </CardTitle>
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-2 md:grid-cols-2 text-xs">
                {scenarios.map((s) => (
                  <div key={s.id} className="rounded border p-2.5 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-medium">{s.title}</span>
                      <Badge variant={s.vulnerable ? "default" : "secondary"}>
                        {s.vulnerable ? s.severity : "防误报对照"}
                      </Badge>
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      [{s.dimension}] {s.entry_path}
                    </div>
                    <div className="text-muted-foreground">{s.description}</div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Tab 2: Deterministic Baseline + Proof Regression Replay Suite */}
          <TabsContent value="regressions" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Select value={regStatusFilter} onValueChange={setRegStatusFilter}>
                  <SelectTrigger className="h-8 w-[160px] text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部重放状态</SelectItem>
                    <SelectItem value="untested">待重放</SelectItem>
                    <SelectItem value="reproduced">仍可复现（未修复）</SelectItem>
                    <SelectItem value="fixed">已修复</SelectItem>
                    <SelectItem value="partial">部分缓解</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onClick={() => void handleSyncRegressions()} disabled={syncingReg}>
                  <Sparkles className="mr-1.5 size-3.5" /> 从漏洞库提取断言
                </Button>
                <Button size="sm" onClick={() => void handleReplayBatch()} disabled={replayingBatch}>
                  <RotateCcw className="mr-1.5 size-3.5" /> 批量零 Token 重放
                </Button>
              </div>
            </div>

            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>漏洞标题与目标端点</TableHead>
                      <TableHead>断言策略</TableHead>
                      <TableHead>当前状态</TableHead>
                      <TableHead>重放次数</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {regressions.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                          暂无回归用例；新漏洞落库时自动生成，也可点击右上角「从漏洞库提取断言」同步存量漏洞。
                        </TableCell>
                      </TableRow>
                    ) : (
                      regressions.map((reg) => (
                        <TableRow key={reg.id}>
                          <TableCell className="max-w-[360px]">
                            <div className="truncate text-xs font-medium">{reg.title}</div>
                            <div className="truncate font-mono text-[11px] text-muted-foreground">{reg.target_url}</div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="font-mono text-[11px]">
                              {reg.assertion_strategy}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                reg.last_status === "fixed"
                                  ? "secondary"
                                  : reg.last_status === "reproduced"
                                    ? "destructive"
                                    : "outline"
                              }
                            >
                              {reg.last_status_label || reg.last_status}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{reg.replay_count}</TableCell>
                          <TableCell className="text-right">
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={replayingId === reg.id}
                              onClick={() => void handleReplaySingle(reg.id)}
                            >
                              <Play className="mr-1 size-3.5" /> 重放验证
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

          {/* Tab 3: Persistent Bidirectional Reflections */}
          <TabsContent value="reflections" className="space-y-4">
            <div className="flex gap-2 max-w-md">
              <Input
                className="h-8 text-xs"
                placeholder="按域名或根域过滤（如 example.com）…"
                value={refHostFilter}
                onChange={(e) => setRefHostFilter(e.target.value)}
              />
              <Button size="sm" variant="secondary" onClick={() => void loadAll()}>
                过滤
              </Button>
            </div>
            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>目标主机 / 根域</TableHead>
                      <TableHead>评估维度</TableHead>
                      <TableHead>终态</TableHead>
                      <TableHead>结构化反思摘要与已排除死胡同</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {reflections.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="h-24 text-center text-xs text-muted-foreground">
                          暂无跨任务反思记录（纵深探索意图收尾时将自动提炼沉淀）
                        </TableCell>
                      </TableRow>
                    ) : (
                      reflections.map((rf) => (
                        <TableRow key={rf.id}>
                          <TableCell className="font-mono text-xs">
                            <div>{rf.host || "-"}</div>
                            <div className="text-[11px] text-muted-foreground">{rf.root_domain}</div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{rf.dimension}</TableCell>
                          <TableCell>
                            <Badge variant={rf.terminal_state === "blocked" ? "destructive" : "outline"}>
                              {rf.terminal_state}
                            </Badge>
                          </TableCell>
                          <TableCell className="max-w-[480px] text-xs">
                            <div>{rf.summary}</div>
                            {rf.dead_ends?.length > 0 ? (
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                已排除死胡同：{rf.dead_ends.join("；")}
                              </div>
                            ) : null}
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
      </div>
    </div>
  );
}
