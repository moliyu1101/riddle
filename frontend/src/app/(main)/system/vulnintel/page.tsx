"use client";

import * as React from "react";
import { Flame, RefreshCw, ShieldAlert, ShieldCheck, Sparkles, Trash2 } from "lucide-react";
import { toast } from "sonner";

import {
  EmptyCanvas,
  FilterBar,
  MetricStrip,
  SplitPane,
  WorkspacePage,
} from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type CveFeedItem, type IntelItem, type IntelStats } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const KIND_LABELS: Record<string, string> = {
  cred: "凭证",
  fingerprint: "指纹",
  endpoint: "端点",
  profile: "画像",
  lesson: "经验",
  cve_feed: "CVE",
};

export default function VulnIntelPage() {
  const [stats, setStats] = React.useState<IntelStats | null>(null);
  const [intelItems, setIntelItems] = React.useState<IntelItem[]>([]);
  const [selectedIntel, setSelectedIntel] = React.useState<IntelItem | null>(null);
  const [kindFilter, setKindFilter] = React.useState("all");
  const [search, setSearch] = React.useState("");
  const [loadingIntel, setLoadingIntel] = React.useState(true);

  const [cves, setCves] = React.useState<CveFeedItem[]>([]);
  const [selectedCve, setSelectedCve] = React.useState<CveFeedItem | null>(null);
  const [syncingCve, setSyncingCve] = React.useState(false);
  const [cveSort, setCveSort] = React.useState("risk");
  const [cveKevOnly, setCveKevOnly] = React.useState(false);
  const [cveMinEpss, setCveMinEpss] = React.useState("0");

  const [techInput, setTechInput] = React.useState("Server: Microsoft-IIS/7.5\nApache Tomcat/8.5.32\nServ-U/15.1.6");
  const [includeUnaffected, setIncludeUnaffected] = React.useState(false);
  const [matchResults, setMatchResults] = React.useState<Array<Record<string, unknown>>>([]);
  const [matching, setMatching] = React.useState(false);
  const [kbStats, setKbStats] = React.useState<{ fingerprint_rules: number; eol_tracked_rules: number; local_cve_feed: number } | null>(null);
  const [parallelResult, setParallelResult] = React.useState<{
    total_cve_count: number;
    eol_warnings: string[];
    components: Array<{ id: string; display_name: string; version: string; is_eol: boolean }>;
    latest_disclosures: Array<{ cve_id: string; cvss: number; published?: string; summary?: string; source?: string }>;
    verification_references: string[];
    injected_directive: string;
  } | null>(null);
  const [parallelLoading, setParallelLoading] = React.useState(false);

  const loadKbStats = React.useCallback(async () => {
    try {
      const resp = await fetch("/api/v1/vuln-kb/stats");
      if (resp.ok) setKbStats(await resp.json());
    } catch {}
  }, []);

  React.useEffect(() => {
    void loadKbStats();
  }, [loadKbStats]);

  const handleParallelLookup = async () => {
    if (!techInput.trim()) return;
    setParallelLoading(true);
    try {
      const resp = await fetch("/api/v1/vuln-kb/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: techInput, online: true }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      setParallelResult(data);
      toast.success(`并行检索完成：识别 ${data.signals_detected ?? 0} 个组件，关联公开漏洞≈${data.total_cve_count ?? 0} 条`);
      void loadKbStats();
    } catch (err) {
      toast.error(`并行检索失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setParallelLoading(false);
    }
  };

  const loadIntel = React.useCallback(async () => {
    setLoadingIntel(true);
    try {
      const [sRes, lRes] = await Promise.all([
        riddleApi.getIntelStats(),
        riddleApi.listIntel({ kind: kindFilter, confidence: "all", q: search.trim() || undefined, limit: 300 }),
      ]);
      setStats(sRes);
      setIntelItems(lRes);
      if (lRes.length > 0) setSelectedIntel((prev) => prev ?? lRes[0]);
    } catch {} finally {
      setLoadingIntel(false);
    }
  }, [kindFilter, search]);

  const loadCves = React.useCallback(async () => {
    try {
      const res = await riddleApi.getRecentCves(200, {
        sort: cveSort,
        kev_only: cveKevOnly,
        min_epss: Number(cveMinEpss || 0),
      });
      const items = res.items ?? [];
      setCves(items);
      if (items.length > 0) setSelectedCve((prev) => prev ?? items[0]);
    } catch {}
  }, [cveSort, cveKevOnly, cveMinEpss]);

  React.useEffect(() => {
    void loadIntel();
  }, [loadIntel]);

  React.useEffect(() => {
    void loadCves();
  }, [loadCves]);

  const handleSyncCves = async () => {
    setSyncingCve(true);
    try {
      const res = await riddleApi.syncCves();
      toast.success(`同步完成：更新 ${Number(res.stored ?? res.synced ?? 0)} 条`);
      await loadCves();
    } catch (err) {
      toast.error(`同步失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSyncingCve(false);
    }
  };

  const handleMatchVersions = async () => {
    const techs = techInput.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (techs.length === 0) return;
    setMatching(true);
    try {
      const res = await riddleApi.matchCveTechnologies(techs, includeUnaffected);
      setMatchResults(res.hints ?? []);
      toast.success(`命中 ${res.count ?? res.hints?.length ?? 0} 条关联情报`);
    } catch (err) {
      toast.error(`反查失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setMatching(false);
    }
  };

  const kevCount = cves.filter((c) => c.kev).length;

  return (
    <WorkspacePage
      title="CVE 情报雷达"
      description="跨任务实战情报沉淀、NVD / CISA KEV / FIRST EPSS 风险流同步与组件版本区间反查。"
      actions={
        <>
          <Button size="sm" disabled={syncingCve} onClick={() => void handleSyncCves()}>
            <RefreshCw className={cn("mr-1.5 size-3.5", syncingCve && "animate-spin")} />
            {syncingCve ? "同步中…" : "同步 KEV / CVE"}
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={async () => {
              const res = await riddleApi.applyCurateIntel(1000);
              toast.success(`已清理 ${Number(res.deleted ?? res.pruned ?? 0)} 条低价值情报`);
              await loadIntel();
            }}
          >
            <Sparkles className="mr-1.5 size-3.5" /> 策展清理
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "实战情报总量", value: stats?.total ?? 0, icon: ShieldCheck, hint: `高可信 ${stats?.verified ?? 0}` },
          { label: "跨任务复用", value: stats?.reused ?? 0, icon: Sparkles, accentClass: "text-primary", hint: `凭证 ${stats?.by_kind?.cred ?? 0} · 指纹 ${stats?.by_kind?.fingerprint ?? 0}` },
          { label: "已同步 CVE", value: cves.length, icon: ShieldAlert, hint: "按 KEV > EPSS > CVSS 排序" },
          { label: "KEV 在野利用", value: kevCount, icon: Flame, accentClass: kevCount > 0 ? "text-rose-500" : undefined, hint: "自动注入验证提示" },
        ]}
      />

      <Tabs defaultValue="cve" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="cve" className="h-7 px-3 text-xs">
            CVE / KEV 雷达 ({cves.length})
          </TabsTrigger>
          <TabsTrigger value="practical" className="h-7 px-3 text-xs">
            实战情报 ({stats?.total ?? 0})
          </TabsTrigger>
          <TabsTrigger value="match" className="h-7 px-3 text-xs">
            版本区间反查
          </TabsTrigger>
        </TabsList>

        {/* CVE / KEV Radar */}
        <TabsContent value="cve" className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={cveSort} onValueChange={setCveSort}>
              <SelectTrigger className="h-8 w-[160px] bg-background text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="risk">综合风险排序</SelectItem>
                <SelectItem value="epss">EPSS 降序</SelectItem>
                <SelectItem value="cvss">CVSS 降序</SelectItem>
                <SelectItem value="recent">最近同步</SelectItem>
              </SelectContent>
            </Select>
            <Select value={cveMinEpss} onValueChange={setCveMinEpss}>
              <SelectTrigger className="h-8 w-[130px] bg-background text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">EPSS 不限</SelectItem>
                <SelectItem value="0.1">EPSS ≥ 10%</SelectItem>
                <SelectItem value="0.5">EPSS ≥ 50%</SelectItem>
                <SelectItem value="0.8">EPSS ≥ 80%</SelectItem>
              </SelectContent>
            </Select>
            <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border bg-card px-2.5 py-1.5 text-xs">
              <Checkbox checked={cveKevOnly} onCheckedChange={(v) => setCveKevOnly(Boolean(v))} />
              仅看 KEV ({kevCount})
            </label>
          </div>

          <SplitPane
            className="min-h-[460px] lg:grid-cols-[minmax(320px,420px)_minmax(0,1fr)]"
            left={
              <div className="min-h-0 flex-1 divide-y divide-border/60 overflow-y-auto">
                {cves.length === 0 ? (
                  <div className="p-6">
                    <EmptyCanvas icon={ShieldAlert} title="暂无 CVE 记录" description="点击右上角「同步 KEV / CVE」拉取最新情报。" />
                  </div>
                ) : (
                  cves.map((c) => (
                    <button
                      key={c.cve_id || c.match_key}
                      type="button"
                      onClick={() => setSelectedCve(c)}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        selectedCve?.cve_id === c.cve_id ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono font-semibold text-xs">{c.cve_id || c.match_key}</span>
                        {c.kev ? (
                          <Badge variant="destructive" className="h-4 px-1 text-[9px]">
                            KEV
                          </Badge>
                        ) : null}
                        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
                          CVSS {Number(c.cvss ?? 0).toFixed(1)}
                        </span>
                      </div>
                      <div className="line-clamp-1 text-[11px] text-muted-foreground">{c.summary || "-"}</div>
                    </button>
                  ))
                )}
              </div>
            }
            right={
              !selectedCve ? (
                <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
                  选择左侧 CVE 查看风险评分与关联组件。
                </div>
              ) : (
                <div className="space-y-4 overflow-y-auto p-5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono font-semibold text-lg">{selectedCve.cve_id || selectedCve.match_key}</h2>
                    {selectedCve.kev ? <Badge variant="destructive">CISA KEV 在野利用</Badge> : null}
                    <Badge variant="outline" className="font-mono">CVSS {Number(selectedCve.cvss ?? 0).toFixed(1)}</Badge>
                    <Badge variant="outline" className="font-mono">EPSS {(Number(selectedCve.epss ?? 0) * 100).toFixed(1)}%</Badge>
                  </div>
                  <p className="rounded-xl border bg-muted/20 p-4 leading-relaxed text-foreground/90">{selectedCve.summary || "暂无摘要"}</p>
                  <div className="space-y-1.5">
                    <div className="font-medium text-muted-foreground">关联产品与组件</div>
                    <div className="flex flex-wrap gap-1.5">
                      {(selectedCve.products ?? []).length === 0 ? (
                        <span className="text-muted-foreground">—</span>
                      ) : (
                        (selectedCve.products ?? []).map((p) => (
                          <Badge key={p} variant="secondary" className="font-mono text-[11px]">
                            {p}
                          </Badge>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              )
            }
          />
        </TabsContent>

        {/* Practical Intel */}
        <TabsContent value="practical" className="space-y-3">
          <FilterBar
            tabs={[
              { value: "all", label: "全部", count: intelItems.length },
              { value: "cred", label: "凭证" },
              { value: "fingerprint", label: "指纹" },
              { value: "endpoint", label: "端点" },
              { value: "lesson", label: "经验" },
            ]}
            activeTab={kindFilter}
            onTabChange={setKindFilter}
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="搜索 match_key 或摘要…"
          />

          <SplitPane
            className="min-h-[440px] lg:grid-cols-[minmax(320px,420px)_minmax(0,1fr)]"
            left={
              <div className="min-h-0 flex-1 divide-y divide-border/60 overflow-y-auto">
                {loadingIntel ? (
                  <div className="py-12 text-center text-xs text-muted-foreground">加载中…</div>
                ) : intelItems.length === 0 ? (
                  <div className="p-6">
                    <EmptyCanvas icon={Sparkles} title="暂无实战情报" description="任务运行后沉淀的指纹、端点与经验将自动汇总至此。" />
                  </div>
                ) : (
                  intelItems.map((it) => (
                    <button
                      key={it.id}
                      type="button"
                      onClick={() => setSelectedIntel(it)}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        selectedIntel?.id === it.id ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className="h-4.5 px-1.5 text-[10px]">
                          {KIND_LABELS[it.kind] ?? it.kind}
                        </Badge>
                        <span className="truncate font-mono text-[11px] font-medium">{it.match_key}</span>
                        <span className="ml-auto font-mono text-[10px] text-muted-foreground">效用 {it.utility_score}</span>
                      </div>
                      <div className="line-clamp-1 text-[11px] text-muted-foreground">{it.summary || "-"}</div>
                    </button>
                  ))
                )}
              </div>
            }
            right={
              !selectedIntel ? (
                <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
                  选择左侧条目查看情报详情。
                </div>
              ) : (
                <div className="space-y-4 overflow-y-auto p-5 text-xs">
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <Badge variant="outline">{KIND_LABELS[selectedIntel.kind] ?? selectedIntel.kind}</Badge>
                        <Badge variant={selectedIntel.confidence === "verified" ? "default" : "secondary"}>{selectedIntel.confidence}</Badge>
                      </div>
                      <div className="break-all font-mono font-semibold text-sm">{selectedIntel.match_key}</div>
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-destructive"
                      onClick={async () => {
                        await riddleApi.deleteIntel(selectedIntel.id);
                        toast.success("已删除");
                        setSelectedIntel(null);
                        await loadIntel();
                      }}
                    >
                      <Trash2 className="mr-1 size-3.5" /> 删除
                    </Button>
                  </div>
                  <p className="rounded-xl border bg-muted/20 p-4 leading-relaxed">{selectedIntel.summary || "—"}</p>
                  <div className="grid grid-cols-3 gap-2 rounded-xl border bg-muted/15 p-3 font-mono text-[11px]">
                    <div>命中 {selectedIntel.hit_count}</div>
                    <div>注入 {selectedIntel.injected_count}</div>
                    <div>转化 {selectedIntel.converted_count}</div>
                  </div>
                </div>
              )
            }
          />
        </TabsContent>

        {/* Version Range Match */}
        <TabsContent value="match" className="space-y-4">
          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-sm">
                60+ 组件指纹并行搜洞（本地漏洞库 + 联网最新披露 · EOL 平台 ≠ 无新洞）
              </div>
              {kbStats ? (
                <Badge variant="outline" className="font-mono text-[10px]">
                  指纹规则 {kbStats.fingerprint_rules} · EOL 追踪 {kbStats.eol_tracked_rules} · 本地 CVE {kbStats.local_cve_feed}
                </Badge>
              ) : null}
            </div>
            <Textarea rows={4} className="font-mono text-xs" value={techInput} onChange={(e) => setTechInput(e.target.value)} />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex cursor-pointer items-center gap-2 text-xs">
                <Checkbox checked={includeUnaffected} onCheckedChange={(v) => setIncludeUnaffected(Boolean(v))} />
                包含不受影响说明
              </label>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" disabled={parallelLoading} onClick={() => void handleParallelLookup()}>
                  <Sparkles className="mr-1.5 size-3.5" /> {parallelLoading ? "并行联网搜洞中…" : "并行联网搜洞"}
                </Button>
                <Button size="sm" disabled={matching} onClick={() => void handleMatchVersions()}>
                  <ShieldCheck className="mr-1.5 size-3.5" /> {matching ? "反查中…" : "本地区间反查"}
                </Button>
              </div>
            </div>
          </div>

          {parallelResult ? (
            <div className="space-y-3 rounded-xl border border-border/80 bg-card p-4 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold">并行情报汇总</span>
                <Badge variant="outline">公开漏洞总量 ≈ {parallelResult.total_cve_count}</Badge>
                {parallelResult.components.map((c) => (
                  <Badge key={c.id} variant={c.is_eol ? "destructive" : "secondary"} className="font-mono text-[10px]">
                    {c.display_name} {c.version || ""} {c.is_eol ? "[EOL]" : ""}
                  </Badge>
                ))}
              </div>
              {parallelResult.eol_warnings.length > 0 ? (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-[11px] text-amber-800 dark:text-amber-300">
                  {parallelResult.eol_warnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              ) : null}
              {parallelResult.injected_directive ? (
                <pre className="whitespace-pre-wrap rounded-lg border bg-muted/25 p-3 font-mono text-[11px] leading-relaxed">
                  {parallelResult.injected_directive}
                </pre>
              ) : null}
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {parallelResult.latest_disclosures.slice(0, 8).map((d) => (
                  <div key={d.cve_id} className="space-y-1 rounded-lg border bg-muted/10 p-2.5">
                    <div className="flex items-center gap-1.5 font-mono font-medium">
                      <span>{d.cve_id}</span>
                      <Badge variant="outline" className="text-[10px]">CVSS {d.cvss}</Badge>
                      {d.source ? <Badge variant="secondary" className="text-[10px]">{d.source}</Badge> : null}
                    </div>
                    <p className="line-clamp-2 text-[11px] text-muted-foreground">{d.summary || "—"}</p>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {matchResults.length > 0 ? (
            <div className="space-y-2">
              {matchResults.map((h, i) => (
                <div key={i} className="space-y-1 rounded-xl border border-border/80 bg-card p-3.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2 font-medium">
                    <span className="font-mono">{String(h.cve_id ?? "")}</span>
                    <Badge variant="outline">CVSS {String(h.cvss ?? 0)}</Badge>
                    <Badge variant="outline">EPSS {(Number(h.epss ?? 0) * 100).toFixed(1)}%</Badge>
                    {h.kev ? <Badge variant="destructive">KEV</Badge> : null}
                  </div>
                  <p className="text-muted-foreground">{String(h.summary ?? h.reason ?? JSON.stringify(h))}</p>
                </div>
              ))}
            </div>
          ) : null}
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
