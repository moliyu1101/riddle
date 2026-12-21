"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  Brain,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Loader2,
  Network,
  Radar,
  RefreshCw,
  Rocket,
  Settings2,
  SlidersHorizontal,
  Sparkles,
  Square,
  Terminal,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { RichMarkdown } from "@/app/(main)/chat/_components/chat-transcript";
import { AssetAutoCollectPanel } from "@/app/(main)/function/assets/_components/asset-auto-collect";
import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { fmtDuration, fmtTokens } from "@/lib/chat-utils";
import {
  riddleApi,
  type AICollectTraceItem,
  type AssetCollectJobItem,
  type AssetCompanyItem,
  type AssetsOverviewResponse,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const PRESETS = [
  { label: "全量域名与Web", prompt: "全面收集 example.edu.cn 的子域名、IP C 段和存活 Web 服务，识别教务、OA、统一认证与管理后台。" },
  { label: "测绘暴露面", prompt: "使用已配置测绘引擎检索目标相关暴露资产，完成 DNS 归并与 HTTP 指纹识别，汇总高价值目标。" },
  { label: "补全历史资产", prompt: "同步历史任务已发现资产，补充 DNS 解析与轻量 HTTP 存活指纹探测。" },
];

function TraceStepCard({ item }: { item: AICollectTraceItem }) {
  const [open, setOpen] = React.useState(item.kind === "summary" || item.kind === "error");
  const hasDetail = Boolean(item.detail && item.detail.trim());
  const Icon =
    item.kind === "thinking" ? Brain : item.kind === "tool_use" ? Wrench : item.kind === "tool_result" ? Terminal : item.kind === "error" ? AlertCircle : CheckCircle2;

  return (
    <div className={cn("rounded-lg border text-xs", item.kind === "error" ? "border-destructive/40 bg-destructive/5" : "bg-background")}>
      <button
        type="button"
        onClick={() => hasDetail && setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-muted/35"
      >
        {hasDetail ? (open ? <ChevronDown className="size-3.5 text-muted-foreground" /> : <ChevronRight className="size-3.5 text-muted-foreground" />) : <span className="w-3.5" />}
        <Icon className="size-3.5 shrink-0 text-primary" />
        <span className="min-w-0 flex-1 truncate font-medium">{item.title}</span>
        <span className="font-mono text-[10px] text-muted-foreground">{item.ts?.slice(11, 19)}</span>
        {item.duration_ms ? <Badge variant="outline" className="font-mono text-[10px]">{fmtDuration(item.duration_ms)}</Badge> : null}
      </button>
      {open && hasDetail ? (
        <div className="border-t bg-muted/20 px-3 py-2.5">
          {item.kind === "summary" ? (
            <RichMarkdown content={item.detail} />
          ) : (
            <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground">
              {item.detail}
            </pre>
          )}
        </div>
      ) : null}
    </div>
  );
}

export default function CollectPage() {
  const router = useRouter();
  const [overview, setOverview] = React.useState<AssetsOverviewResponse | null>(null);
  const [companies, setCompanies] = React.useState<AssetCompanyItem[]>([]);
  const [jobs, setJobs] = React.useState<AssetCollectJobItem[]>([]);
  const [loadingJobs, setLoadingJobs] = React.useState(true);
  const [activeJobId, setActiveJobId] = React.useState<string | null>(null);

  const [prompt, setPrompt] = React.useState("");
  const [companyId, setCompanyId] = React.useState("auto");
  const [preferredEngine, setPreferredEngine] = React.useState("auto");
  const [maxRounds, setMaxRounds] = React.useState(8);
  const [launching, setLaunching] = React.useState(false);
  const [convertingTask, setConvertingTask] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    try {
      const [ov, comp, jRes] = await Promise.all([
        riddleApi.getAssetsOverview(),
        riddleApi.listAssetCompanies(),
        riddleApi.listAssetCollectJobs(30),
      ]);
      setOverview(ov);
      setCompanies(comp.companies ?? []);
      const list = jRes.jobs ?? [];
      setJobs(list);
      if (list.length > 0 && !activeJobId) setActiveJobId(list[0].id);
    } catch {} finally {
      setLoadingJobs(false);
    }
  }, [activeJobId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const anyRunning = React.useMemo(() => jobs.some((j) => j.status === "running" || j.running), [jobs]);

  React.useEffect(() => {
    if (!anyRunning) return;
    const timer = window.setInterval(() => void loadAll(), 1800);
    return () => window.clearInterval(timer);
  }, [anyRunning, loadAll]);

  const handleLaunchAI = async () => {
    if (!prompt.trim()) return;
    setLaunching(true);
    try {
      const res = await riddleApi.startAICollectJob({
        prompt: prompt.trim(),
        company_id: companyId === "auto" ? null : companyId,
        preferred_engine: preferredEngine === "auto" ? "" : preferredEngine,
        max_rounds: maxRounds,
      });
      toast.success(`已启动收集任务：${res.job.name}`);
      setActiveJobId(res.job.id);
      await loadAll();
    } catch (err) {
      toast.error(`启动失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLaunching(false);
    }
  };

  const handleConvertCompanyToTask = async (targetCompanyId: string, label: string) => {
    setConvertingTask(true);
    try {
      const res = await riddleApi.createTaskFromAssets({
        company_id: targetCompanyId,
        name: `[资产收集] ${label}`,
        start_immediately: true,
      });
      toast.success(`已将 ${res.target_count} 个资产转为任务并启动`);
      router.push(`/function/tasks/detail?id=${encodeURIComponent(res.task.id)}`);
    } catch (err) {
      toast.error(`转换失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setConvertingTask(false);
    }
  };

  const activeJob = jobs.find((j) => j.id === activeJobId) ?? jobs[0] ?? null;
  const llmReady = overview?.llm_ready !== false;

  return (
    <WorkspacePage
      title="空间测绘"
      description="用自然语言驱动六大测绘引擎、证书透明度与指纹探测，或使用规则批量种子采集。"
      actions={
        <>
          {!llmReady ? (
            <Button size="sm" variant="outline" className="border-amber-500/45 bg-amber-500/10 text-amber-700 text-xs dark:text-amber-300" asChild>
              <Link href="/system/llm">
                <Settings2 className="mr-1.5 size-3.5" /> 配置模型
              </Link>
            </Button>
          ) : null}
          <Button variant="outline" size="sm" asChild>
            <Link href="/function/assets">
              <Network className="mr-1.5 size-3.5" /> 资产库 ({overview?.total_assets ?? 0})
            </Link>
          </Button>
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
        </>
      }
    >
      <Tabs defaultValue="ai" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="ai" className="h-7 gap-1.5 px-3 text-xs">
            <Sparkles className="size-3.5" /> AI 测绘收集
          </TabsTrigger>
          <TabsTrigger value="manual" className="h-7 gap-1.5 px-3 text-xs">
            <SlidersHorizontal className="size-3.5" /> 规则批量收集
          </TabsTrigger>
        </TabsList>

        <TabsContent value="ai" className="space-y-4">
          {/* Modern Prompt Composer */}
          <div className="space-y-3 rounded-2xl border border-border/80 bg-card p-4 shadow-2xs">
            <textarea
              rows={2}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="描述要摸排的授权组织、域名或重点系统，AI 将自动生成测绘语法并执行探测…"
              className="w-full resize-none bg-transparent text-sm leading-relaxed outline-none placeholder:text-muted-foreground/75"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setPrompt(p.prompt)}
                    className="rounded-full border border-border/75 bg-muted/30 px-2.5 py-0.5 text-[11px] text-muted-foreground hover:border-primary/40 hover:text-foreground"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Select value={companyId} onValueChange={setCompanyId}>
                  <SelectTrigger className="h-7 w-[140px] bg-background text-[11px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动建档主体</SelectItem>
                    {companies.map((c) => (
                      <SelectItem key={c.id} value={c.id}>
                        {c.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={preferredEngine} onValueChange={setPreferredEngine}>
                  <SelectTrigger className="h-7 w-[140px] bg-background text-[11px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动选引擎</SelectItem>
                    {(overview?.engines ?? []).map((e) => (
                      <SelectItem key={e.name} value={e.name}>
                        {e.display_name} ({e.key_set ? "就绪" : "未配"})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={String(maxRounds)} onValueChange={(v) => setMaxRounds(Number(v) || 8)}>
                  <SelectTrigger className="h-7 w-[92px] bg-background text-[11px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="6">6 轮</SelectItem>
                    <SelectItem value="8">8 轮</SelectItem>
                    <SelectItem value="10">10 轮</SelectItem>
                  </SelectContent>
                </Select>
                <Button size="sm" className="h-7 gap-1.5 px-3 text-xs" disabled={launching || !prompt.trim() || !llmReady} onClick={() => void handleLaunchAI()}>
                  {launching ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />}
                  开始收集
                </Button>
              </div>
            </div>
          </div>

          <SplitPane
            className="min-h-[460px] lg:grid-cols-[300px_minmax(0,1fr)]"
            left={
              <div className="min-h-0 flex-1 divide-y divide-border/60 overflow-y-auto">
                {loadingJobs ? (
                  <div className="py-12 text-center text-xs text-muted-foreground">加载中…</div>
                ) : jobs.length === 0 ? (
                  <div className="p-5">
                    <EmptyCanvas icon={Radar} title="暂无收集记录" description="在上方输入指令发起首次空间测绘收集。" />
                  </div>
                ) : (
                  jobs.map((j) => (
                    <button
                      key={j.id}
                      type="button"
                      onClick={() => setActiveJobId(j.id)}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        activeJob?.id === j.id ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-1.5">
                        {j.status === "running" ? (
                          <Loader2 className="size-3 shrink-0 animate-spin text-primary" />
                        ) : (
                          <CheckCircle2 className={cn("size-3 shrink-0", j.status === "failed" ? "text-destructive" : "text-emerald-500")} />
                        )}
                        <span className="min-w-0 flex-1 truncate font-medium text-xs">{j.name}</span>
                        <Badge variant="outline" className="h-4 px-1 text-[9px]">
                          {j.mode === "ai" ? "AI" : "规则"}
                        </Badge>
                      </div>
                      <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                        <span>{j.created_at?.slice(5, 19).replace("T", " ")}</span>
                        <span className="font-mono text-foreground">+{j.stats?.total_upserted ?? 0}</span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            }
            right={
              !activeJob ? (
                <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
                  选择左侧任务查看思考轨迹、资产统计与摸排报告。
                </div>
              ) : (
                <div className="flex min-h-0 flex-1 flex-col">
                  <div className="shrink-0 space-y-3 border-b border-border/70 bg-muted/10 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-2">
                        <h3 className="truncate font-semibold text-sm">{activeJob.name}</h3>
                        <Badge variant="secondary" className="text-[10px]">{activeJob.status}</Badge>
                        {activeJob.stats?.input_tokens || activeJob.stats?.output_tokens ? (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {fmtTokens(activeJob.stats.input_tokens || 0)}↑ / {fmtTokens(activeJob.stats.output_tokens || 0)}↓
                          </Badge>
                        ) : null}
                      </div>
                      <div className="flex items-center gap-1.5">
                        {activeJob.status === "running" ? (
                          <Button
                            size="sm"
                            variant="destructive"
                            className="h-7 text-xs"
                            onClick={async () => {
                              await riddleApi.stopAssetCollectJob(activeJob.id);
                              await loadAll();
                            }}
                          >
                            <Square className="mr-1 size-3" /> 停止
                          </Button>
                        ) : null}
                        {activeJob.company_id ? (
                          <Button
                            size="sm"
                            className="h-7 text-xs"
                            disabled={convertingTask}
                            onClick={() => void handleConvertCompanyToTask(activeJob.company_id!, activeJob.company_name || activeJob.name)}
                          >
                            <Rocket className="mr-1 size-3" /> 转评估任务
                          </Button>
                        ) : null}
                        <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                          <Link href="/function/assets">
                            <Database className="mr-1 size-3" /> 资产
                          </Link>
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-4 gap-1.5 sm:grid-cols-7">
                      {[
                        ["根域", activeJob.stats?.root_domain ?? 0],
                        ["子域", activeJob.stats?.subdomain ?? 0],
                        ["IP", activeJob.stats?.ip ?? 0],
                        ["服务", activeJob.stats?.service ?? 0],
                        ["应用", activeJob.stats?.app ?? 0],
                        ["接口", activeJob.stats?.endpoint ?? 0],
                        ["探活", activeJob.stats?.probed ?? 0],
                      ].map(([label, val]) => (
                        <div key={String(label)} className="rounded-lg border bg-background px-2 py-1 text-center">
                          <div className="text-[10px] text-muted-foreground">{label}</div>
                          <div className="font-mono font-semibold text-xs tabular-nums">{val}</div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <Tabs defaultValue={activeJob.ai_summary ? "summary" : "trace"} key={activeJob.id} className="flex min-h-0 flex-1 flex-col">
                    <TabsList className="h-9 w-full shrink-0 justify-start gap-1 rounded-none border-b border-border/60 bg-muted/20 px-4">
                      <TabsTrigger value="trace" className="h-6 px-2.5 text-xs">
                        执行轨迹 ({activeJob.ai_trace?.length ?? 0})
                      </TabsTrigger>
                      <TabsTrigger value="summary" className="h-6 px-2.5 text-xs">
                        摸排报告
                      </TabsTrigger>
                      <TabsTrigger value="logs" className="h-6 px-2.5 text-xs">
                        日志 ({activeJob.logs?.length ?? 0})
                      </TabsTrigger>
                    </TabsList>
                    <div className="min-h-0 flex-1 overflow-y-auto p-4">
                      <TabsContent value="trace" className="mt-0 space-y-2">
                        {(activeJob.ai_trace ?? []).length === 0 ? (
                          <div className="py-10 text-center text-xs text-muted-foreground">规则收集模式请查看「日志」标签</div>
                        ) : (
                          (activeJob.ai_trace ?? []).map((item, idx) => <TraceStepCard key={idx} item={item} />)
                        )}
                      </TabsContent>
                      <TabsContent value="summary" className="mt-0">
                        {activeJob.ai_summary ? (
                          <RichMarkdown content={activeJob.ai_summary} />
                        ) : (
                          <div className="py-10 text-center text-xs text-muted-foreground">暂无摸排总结报告</div>
                        )}
                      </TabsContent>
                      <TabsContent value="logs" className="mt-0">
                        <div className="space-y-1 rounded-xl border bg-muted/20 p-3 font-mono text-[11px]">
                          {(activeJob.logs ?? []).map((lg, idx) => (
                            <div key={idx} className="flex gap-2">
                              <span className="shrink-0 text-muted-foreground">{lg.ts?.slice(11, 19)}</span>
                              <span className="break-words">{lg.message}</span>
                            </div>
                          ))}
                        </div>
                      </TabsContent>
                    </div>
                  </Tabs>
                </div>
              )
            }
          />
        </TabsContent>

        <TabsContent value="manual">
          <AssetAutoCollectPanel companies={companies} overview={overview} onAssetsUpdated={() => void loadAll()} />
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
