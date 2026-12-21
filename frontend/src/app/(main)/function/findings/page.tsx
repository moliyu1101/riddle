"use client";

import * as React from "react";
import Link from "next/link";
import {
  BookOpen,
  Bug,
  Check,
  CheckCircle2,
  Download,
  ExternalLink,
  FileText,
  Flame,
  FlaskConical,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import {
  EmptyCanvas,
  FilterBar,
  MetricStrip,
  SplitPane,
  WorkspacePage,
} from "@/components/riddle-ui";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  riddleApi,
  type RiddleFinding,
  type RiddleTask,
  type RiddleVulnStats,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { KillsweepLaunchDialog } from "./_components/killsweep-launch-dialog";

const SEVERITIES = ["严重", "高危", "中危", "低危"];
type ReviewBucket = "all" | "pending_human" | "passed" | "submitted" | "deepen" | "rejected";

function extractFindingsArray(res: { items?: RiddleFinding[] } | RiddleFinding[]): RiddleFinding[] {
  return Array.isArray(res) ? res : res.items ?? [];
}

function getEffectiveSeverity(f: RiddleFinding): string {
  return f.review?.effective_severity || f.review?.user_severity || f.review?.severity_final || f.severity_claimed || "中危";
}

function isPendingHuman(f: RiddleFinding): boolean {
  return f.review?.verdict === "accepted" && f.review?.user_status === "pending" && f.status !== "superseded";
}

export default function FindingsPage() {
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [vulnStats, setVulnStats] = React.useState<RiddleVulnStats | null>(null);
  const [findings, setFindings] = React.useState<RiddleFinding[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [selectedTaskId, setSelectedTaskId] = React.useState("all");
  const [bucket, setBucket] = React.useState<ReviewBucket>("all");
  const [sevFilter, setSevFilter] = React.useState("all");
  const [search, setSearch] = React.useState("");

  const [activeId, setActiveId] = React.useState<string | null>(null);
  const [detail, setDetail] = React.useState<RiddleFinding | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [retests, setRetests] = React.useState<Array<Record<string, unknown>>>([]);
  const [editSeverity, setEditSeverity] = React.useState("高危");
  const [editNotes, setEditNotes] = React.useState("");
  const [deepenDirective, setDeepenDirective] = React.useState("");
  const [retestUrl, setRetestUrl] = React.useState("");
  const [retestMatch, setRetestMatch] = React.useState("");
  const [retestNotes, setRetestNotes] = React.useState("");
  const [actionBusy, setActionBusy] = React.useState(false);
  const [killsweepFindingId, setKillsweepFindingId] = React.useState<string | null>(null);

  const loadData = React.useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true);
      try {
        const [taskList, vStats] = await Promise.all([riddleApi.listTasks(), riddleApi.getVulnStats()]);
        setTasks(taskList);
        setVulnStats(vStats);

        const targetTaskIds =
          selectedTaskId === "all" ? taskList.slice(0, 15).map((t) => t.id) : [selectedTaskId];
        const perTask = await Promise.allSettled(
          targetTaskIds.map((tid) => riddleApi.listTaskFindings(tid, { limit: 200 })),
        );
        const merged: RiddleFinding[] = [];
        for (const r of perTask) {
          if (r.status === "fulfilled") merged.push(...extractFindingsArray(r.value));
        }
        merged.sort((a, b) => (b.created_at || "").localeCompare(a.created_at || ""));
        setFindings(merged);
      } catch (err) {
        toast.error(`加载漏洞列表失败：${err instanceof Error ? err.message : String(err)}`);
      } finally {
        setLoading(false);
      }
    },
    [selectedTaskId],
  );

  React.useEffect(() => {
    void loadData(false);
  }, [loadData]);

  const taskNameMap = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const t of tasks) map[t.id] = t.name;
    return map;
  }, [tasks]);

  const pendingHumanCount = React.useMemo(() => findings.filter(isPendingHuman).length, [findings]);
  const critHighCount = React.useMemo(
    () =>
      (vulnStats?.by_severity?.["严重"] ?? 0) +
      (vulnStats?.by_severity?.["高危"] ?? 0) +
      (vulnStats?.by_severity?.critical ?? 0) +
      (vulnStats?.by_severity?.high ?? 0),
    [vulnStats],
  );

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (bucket === "pending_human" && !isPendingHuman(f)) return false;
      if (bucket === "passed" && f.review?.user_status !== "passed") return false;
      if (bucket === "submitted" && !f.review?.submitted) return false;
      if (bucket === "deepen" && f.review?.verdict !== "needs_deepen" && f.review?.user_status !== "deepening") return false;
      if (bucket === "rejected" && f.review?.user_status !== "rejected" && f.review?.verdict !== "rejected") return false;
      if (sevFilter !== "all" && getEffectiveSeverity(f) !== sevFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.vuln_type.toLowerCase().includes(q) ||
        f.target_url.toLowerCase().includes(q) ||
        (f.owner || "").toLowerCase().includes(q) ||
        (f.edu_school || "").toLowerCase().includes(q)
      );
    });
  }, [findings, bucket, sevFilter, search]);

  const openDetail = React.useCallback(async (id: string) => {
    setActiveId(id);
    setDetailLoading(true);
    try {
      const [fRes, rRes] = await Promise.allSettled([riddleApi.getFinding(id), riddleApi.listRetests(id)]);
      if (fRes.status === "fulfilled") {
        const d = fRes.value;
        setDetail(d);
        setEditSeverity(getEffectiveSeverity(d));
        setEditNotes(d.review?.user_notes ?? "");
        setRetestUrl(d.target_url ?? "");
      }
      if (rRes.status === "fulfilled") setRetests(rRes.value.retests ?? []);
    } catch (err) {
      toast.error(`读取详情失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!activeId && filtered.length > 0) {
      void openDetail(filtered[0].id);
    }
  }, [activeId, filtered, openDetail]);

  const handleReviewAction = async (status: "passed" | "rejected" | "pending") => {
    if (!detail) return;
    setActionBusy(true);
    try {
      const res = await riddleApi.reviewFinding(detail.id, {
        user_status: status,
        user_severity: editSeverity,
        user_notes: editNotes,
      });
      toast.success(
        status === "passed"
          ? res.killsweep_triggered
            ? "复审通过并触发通杀"
            : "复审通过"
          : status === "rejected"
            ? "已忽略该漏洞"
            : "已重置为待复审",
      );
      await Promise.all([openDetail(detail.id), loadData(true)]);
    } catch (err) {
      toast.error(`提交失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleToggleSubmitted = async () => {
    if (!detail) return;
    setActionBusy(true);
    try {
      const next = !detail.review?.submitted;
      await riddleApi.reviewFinding(detail.id, { submitted: next });
      toast.success(next ? "已标记为已提交" : "已取消提交标记");
      await Promise.all([openDetail(detail.id), loadData(true)]);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleDeepen = async () => {
    if (!detail || !deepenDirective.trim()) return;
    setActionBusy(true);
    try {
      const res = await riddleApi.deepenFinding(detail.id, deepenDirective.trim());
      toast.success(res.message || "已加入深挖队列");
      setDeepenDirective("");
      await loadData(true);
    } catch (err) {
      toast.error(`失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleRetest = async (mode: "http_probe" | "manual", status = "reproduced") => {
    if (!detail) return;
    setActionBusy(true);
    try {
      const res = await riddleApi.createRetest(detail.id, {
        mode,
        status,
        url: retestUrl || detail.target_url,
        match_text: retestMatch,
        notes: retestNotes,
      });
      setRetests(res.retests ?? []);
      toast.success(mode === "http_probe" ? "已执行 HTTP 探活复测" : "已登记复测结果");
      await openDetail(detail.id);
    } catch (err) {
      toast.error(`复测失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <WorkspacePage
      title="漏洞与报告"
      description="独立盲测复核、L1–L4 证据门禁分级、快速分诊与 Word / Markdown / SARIF 报告交付。"
      actions={
        <>
          {selectedTaskId !== "all" ? (
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void riddleApi.downloadTaskReportsExport(selectedTaskId, "md").catch((e) => toast.error(String(e)))}
              >
                <Download className="mr-1.5 size-3.5" /> Markdown 包
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void riddleApi.downloadTaskReportsExport(selectedTaskId, "edusrc").catch((e) => toast.error(String(e)))}
              >
                EduSRC JSON
              </Button>
            </>
          ) : null}
          <Button variant="outline" size="sm" onClick={() => void loadData(true)}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "已过审漏洞", value: vulnStats?.total ?? 0, icon: Bug, hint: `当前视图 ${filtered.length} 条` },
          {
            label: "待人工复审",
            value: pendingHumanCount,
            icon: ShieldAlert,
            accentClass: pendingHumanCount > 0 ? "text-amber-500" : undefined,
            hint: "点击即可快速拍板",
            onClick: () => setBucket("pending_human"),
          },
          {
            label: "严重 / 高危",
            value: critHighCount,
            icon: Flame,
            accentClass: critHighCount > 0 ? "text-rose-500" : undefined,
            hint: "优先核验与交付",
          },
          {
            label: "已提交 SRC",
            value: vulnStats?.submitted ?? 0,
            icon: Send,
            accentClass: "text-emerald-500",
            hint: `待提交 ${vulnStats?.ready ?? 0}`,
          },
        ]}
      />

      <FilterBar
        tabs={[
          { value: "all", label: "全部", count: findings.length },
          { value: "pending_human", label: "待复审", count: pendingHumanCount },
          { value: "passed", label: "已采纳" },
          { value: "submitted", label: "已提交" },
          { value: "deepen", label: "待深挖" },
          { value: "rejected", label: "已忽略" },
        ]}
        activeTab={bucket}
        onTabChange={(v) => setBucket(v as ReviewBucket)}
        search={search}
        onSearchChange={setSearch}
        searchPlaceholder="搜索漏洞标题、URL、归属…"
        rightSlot={
          <div className="flex flex-wrap items-center gap-2">
            <Select value={selectedTaskId} onValueChange={setSelectedTaskId}>
              <SelectTrigger className="h-8 w-[180px] bg-background text-xs">
                <SelectValue placeholder="所属任务" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部近期任务</SelectItem>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {t.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={sevFilter} onValueChange={setSevFilter}>
              <SelectTrigger className="h-8 w-[108px] bg-background text-xs">
                <SelectValue placeholder="等级" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部等级</SelectItem>
                {SEVERITIES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        }
      />

      <SplitPane
        className="min-h-[540px] lg:grid-cols-[minmax(330px,420px)_minmax(0,1fr)]"
        left={
          <div className="min-h-0 flex-1 divide-y divide-border/60 overflow-y-auto">
            {loading ? (
              <div className="py-16 text-center text-xs text-muted-foreground">加载漏洞列表…</div>
            ) : filtered.length === 0 ? (
              <div className="p-6">
                <EmptyCanvas icon={Bug} title="暂无匹配漏洞" description="调整筛选条件或等待任务产出经复现核验的发现。" />
              </div>
            ) : (
              filtered.map((f) => {
                const sev = getEffectiveSeverity(f);
                const selected = activeId === f.id;
                const tierLabel = f.fusion_evidence?.tier_label || f.fusion_evidence?.tier || "";
                return (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => void openDetail(f.id)}
                    className={cn(
                      "flex w-full flex-col gap-1.5 px-3.5 py-3 text-left transition-colors",
                      selected ? "bg-primary/8" : "hover:bg-muted/40",
                    )}
                  >
                    <div className="flex items-center gap-1.5">
                      <StatusBadge domain="severity" value={sev} />
                      <Badge variant="secondary" className="h-4.5 px-1.5 text-[10px]">
                        {f.vuln_type}
                      </Badge>
                      {tierLabel ? (
                        <Badge variant={f.fusion_evidence?.passed ? "outline" : "destructive"} className="h-4.5 px-1 text-[10px]">
                          {tierLabel}
                        </Badge>
                      ) : null}
                      {f.review?.submitted ? (
                        <Badge className="ml-auto h-4.5 px-1.5 text-[10px]">已提交</Badge>
                      ) : null}
                    </div>
                    <div className="line-clamp-1 font-medium text-xs text-foreground">{f.title}</div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="truncate font-mono">{f.target_url}</span>
                      <span className="shrink-0 truncate">{taskNameMap[f.task_id] || ""}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        }
        right={
          !activeId ? (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
              选择左侧漏洞查看证据、执行快速复审或导出交付报告。
            </div>
          ) : detailLoading && !detail ? (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">加载漏洞详情…</div>
          ) : detail ? (
            <div className="flex min-h-0 flex-1 flex-col">
              {/* Instant Preview Header */}
              <div className="shrink-0 space-y-3 border-b border-border/70 bg-muted/10 p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge domain="severity" value={getEffectiveSeverity(detail)} />
                      <StatusBadge
                        domain="finding"
                        value={detail.review?.user_status || detail.review?.verdict || detail.status || "pending"}
                        dot
                      />
                      <Badge variant="outline" className="text-[10px]">
                        AI: {detail.review?.verdict ?? "-"} ({detail.review?.score ?? 0})
                      </Badge>
                    </div>
                    <h2 className="font-semibold text-base leading-snug">{detail.title}</h2>
                    <div className="truncate font-mono text-xs text-muted-foreground">{detail.target_url}</div>
                  </div>
                  <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" asChild>
                    <Link href={`/function/findings/detail?id=${encodeURIComponent(detail.id)}`}>
                      取证档案 <ExternalLink className="size-3" />
                    </Link>
                  </Button>
                </div>

                {/* One-click triage action row */}
                <div className="flex flex-wrap items-center gap-2">
                  <Select value={editSeverity} onValueChange={setEditSeverity}>
                    <SelectTrigger className="h-7 w-24 bg-background text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {SEVERITIES.map((s) => (
                        <SelectItem key={s} value={s}>
                          {s}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button size="sm" className="h-7 gap-1 text-xs" disabled={actionBusy} onClick={() => void handleReviewAction("passed")}>
                    <Check className="size-3" /> 采纳
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-destructive text-xs"
                    disabled={actionBusy}
                    onClick={() => void handleReviewAction("rejected")}
                  >
                    <X className="size-3" /> 忽略
                  </Button>
                  <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" disabled={actionBusy} onClick={() => void handleToggleSubmitted()}>
                    <Send className="size-3" /> {detail.review?.submitted ? "取消提交" : "已提交"}
                  </Button>
                  <Button size="sm" variant="secondary" className="h-7 gap-1 text-xs" onClick={() => setKillsweepFindingId(detail.id)}>
                    <Zap className="size-3 text-amber-500" /> 通杀
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-xs"
                    onClick={() => void riddleApi.downloadDocxReport(detail.id, detail.title)}
                  >
                    <FileText className="size-3" /> Word
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 text-xs"
                    onClick={() => void riddleApi.distillFindingToKb(detail.id).then(() => toast.success("已蒸馏入知识库"))}
                  >
                    <BookOpen className="mr-1 size-3" /> 蒸馏
                  </Button>
                </div>
              </div>

              <Tabs defaultValue="evidence" className="flex min-h-0 flex-1 flex-col">
                <TabsList className="h-9 w-full shrink-0 justify-start gap-1 rounded-none border-b border-border/60 bg-muted/20 px-4">
                  <TabsTrigger value="evidence" className="h-6 px-2.5 text-xs">
                    描述与 PoC
                  </TabsTrigger>
                  <TabsTrigger value="deepen" className="h-6 px-2.5 text-xs">
                    定向深挖
                  </TabsTrigger>
                  <TabsTrigger value="retest" className="h-6 px-2.5 text-xs">
                    复测 ({retests.length})
                  </TabsTrigger>
                </TabsList>

                <div className="min-h-0 flex-1 overflow-y-auto p-5 text-xs">
                  <TabsContent value="evidence" className="mt-0 space-y-4">
                    {detail.description ? (
                      <div className="space-y-1">
                        <div className="font-medium text-muted-foreground">漏洞概述</div>
                        <div className="whitespace-pre-wrap rounded-xl border bg-muted/20 p-3.5 leading-relaxed">
                          {detail.description}
                        </div>
                      </div>
                    ) : null}
                    {detail.poc || detail.raw_request ? (
                      <div className="space-y-1">
                        <div className="font-medium text-muted-foreground">PoC / 原始请求</div>
                        <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-xl border bg-muted/25 p-3.5 font-mono text-[11px]">
                          {detail.poc || detail.raw_request}
                        </pre>
                      </div>
                    ) : null}
                    {detail.raw_response ? (
                      <div className="space-y-1">
                        <div className="font-medium text-muted-foreground">响应证据</div>
                        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-xl border bg-muted/25 p-3.5 font-mono text-[11px]">
                          {detail.raw_response}
                        </pre>
                      </div>
                    ) : null}
                  </TabsContent>

                  <TabsContent value="deepen" className="mt-0 space-y-3">
                    <Textarea
                      rows={4}
                      placeholder="填写定向深挖指令，将目标携指令重新入队…"
                      value={deepenDirective}
                      onChange={(e) => setDeepenDirective(e.target.value)}
                    />
                    <Button size="sm" disabled={actionBusy || !deepenDirective.trim()} onClick={() => void handleDeepen()}>
                      <FlaskConical className="mr-1.5 size-3.5" /> 派发定向深挖
                    </Button>
                  </TabsContent>

                  <TabsContent value="retest" className="mt-0 space-y-3">
                    <div className="space-y-2 rounded-xl border bg-muted/15 p-3.5">
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <Input placeholder="复测 URL" value={retestUrl} onChange={(e) => setRetestUrl(e.target.value)} className="h-8 text-xs" />
                        <Input placeholder="断言文本（可选）" value={retestMatch} onChange={(e) => setRetestMatch(e.target.value)} className="h-8 text-xs" />
                      </div>
                      <Input placeholder="复测说明…" value={retestNotes} onChange={(e) => setRetestNotes(e.target.value)} className="h-8 text-xs" />
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" className="h-7 text-xs" disabled={actionBusy} onClick={() => void handleRetest("http_probe")}>
                          <ShieldCheck className="mr-1 size-3" /> HTTP 探活复测
                        </Button>
                        <Button size="sm" variant="outline" className="h-7 text-xs" disabled={actionBusy} onClick={() => void handleRetest("manual", "fixed")}>
                          <CheckCircle2 className="mr-1 size-3" /> 登记已修复
                        </Button>
                        <Button size="sm" variant="outline" className="h-7 text-xs" disabled={actionBusy} onClick={() => void handleRetest("manual", "reproduced")}>
                          仍可复现
                        </Button>
                      </div>
                    </div>
                    {retests.map((r, idx) => (
                      <div key={String(r.id ?? idx)} className="rounded-lg border p-2.5">
                        <div className="flex items-center justify-between font-medium">
                          <span>
                            [{String(r.mode ?? "manual")}] {String(r.status ?? "")}
                          </span>
                          <span className="font-mono text-[10px] text-muted-foreground">{String(r.created_at ?? "")}</span>
                        </div>
                        {r.notes ? <p className="mt-1 text-muted-foreground">{String(r.notes)}</p> : null}
                      </div>
                    ))}
                  </TabsContent>
                </div>
              </Tabs>
            </div>
          ) : null
        }
      />

      <KillsweepLaunchDialog
        findingId={killsweepFindingId}
        open={Boolean(killsweepFindingId)}
        onOpenChange={(open) => !open && setKillsweepFindingId(null)}
      />
    </WorkspacePage>
  );
}
