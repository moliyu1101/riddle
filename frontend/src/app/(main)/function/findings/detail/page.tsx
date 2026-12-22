"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileText,
  FlaskConical,
  GitBranch,
  Globe,
  History,
  Loader2,
  Pencil,
  Play,
  RotateCcw,
  Save,
  Send,
  ShieldCheck,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type FindingLineageResponse, type RiddleFinding, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { KillsweepLaunchDialog } from "../_components/killsweep-launch-dialog";

const SEVERITIES = ["严重", "高危", "中危", "低危"];

function formatStepsList(steps: unknown): string[] {
  if (Array.isArray(steps)) return steps.map((s) => (typeof s === "string" ? s : JSON.stringify(s))).filter(Boolean);
  if (typeof steps === "string") return steps.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  return [];
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const findingId = searchParams.get("id") ?? "";
  const initialTab = searchParams.get("tab") || "overview";

  const [activeTab, setActiveTab] = React.useState(initialTab);
  const [finding, setFinding] = React.useState<RiddleFinding | null>(null);
  const [lineage, setLineage] = React.useState<FindingLineageResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [replaying, setReplaying] = React.useState(false);

  const [editDrawerOpen, setEditDrawerOpen] = React.useState(false);
  const [editTitle, setEditTitle] = React.useState("");
  const [editScope, setEditScope] = React.useState("");
  const [editDesc, setEditDesc] = React.useState("");
  const [editSteps, setEditSteps] = React.useState("");
  const [editPoc, setEditPoc] = React.useState("");

  const [severity, setSeverity] = React.useState("高危");
  const [notesDialogOpen, setNotesDialogOpen] = React.useState(false);
  const [notes, setNotes] = React.useState("");
  const [deepenDialogOpen, setDeepenDialogOpen] = React.useState(false);
  const [deepenDirective, setDeepenDirective] = React.useState("");

  const [versions, setVersions] = React.useState<
    Array<{ version: number; source: string; note: string; created_at: string; snapshot: Record<string, unknown> }>
  >([]);
  const [messages, setMessages] = React.useState<Array<{ role: string; content: string }>>([]);
  const [assistantInput, setAssistantInput] = React.useState("");
  const [assistantBusy, setAssistantBusy] = React.useState(false);
  const [killsweepOpen, setKillsweepOpen] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    if (!findingId) return;
    setLoading(true);
    try {
      const [fRes, lRes, vRes] = await Promise.allSettled([
        riddleApi.getFinding(findingId),
        riddleApi.getFindingLineage(findingId),
        riddleApi.listFindingVersions(findingId),
      ]);
      if (fRes.status === "fulfilled") {
        const d = fRes.value;
        setFinding(d);
        const edits = (d.review?.user_edits || {}) as Record<string, unknown>;
        setEditTitle(String(edits.title ?? d.title ?? ""));
        setEditScope(String(edits.affected_scope ?? d.affected_scope ?? ""));
        setEditDesc(String(edits.description ?? d.description ?? ""));
        setEditSteps(formatStepsList(edits.steps ?? d.steps).join("\n"));
        setEditPoc(String(edits.poc ?? d.poc ?? ""));
        setSeverity(
          d.review?.effective_severity ||
            d.review?.user_severity ||
            d.review?.severity_final ||
            d.severity_claimed ||
            "高危",
        );
        setNotes(d.review?.user_notes ?? "");
        setMessages(d.assistant_messages ?? []);
      }
      if (lRes.status === "fulfilled") setLineage(lRes.value);
      if (vRes.status === "fulfilled") setVersions(vRes.value);
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveReportEdits = async () => {
    if (!finding) return;
    setBusy(true);
    try {
      await riddleApi.reviewFinding(finding.id, {
        user_severity: severity,
        user_notes: notes,
        user_edits: {
          title: editTitle.trim(),
          affected_scope: editScope.trim(),
          description: editDesc,
          steps: editSteps.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
          poc: editPoc,
        },
      });
      toast.success("已保存修订并生成快照");
      setEditDrawerOpen(false);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleReviewDecision = async (status: "passed" | "rejected") => {
    if (!finding) return;
    setBusy(true);
    try {
      const res = await riddleApi.reviewFinding(finding.id, {
        user_status: status,
        user_severity: severity,
        user_notes: notes,
      });
      toast.success(status === "passed" ? (res.killsweep_triggered ? "已采纳并触发通杀" : "已采纳") : "已忽略");
      await loadAll();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeterministicReplay = async () => {
    if (!finding) return;
    setReplaying(true);
    try {
      const res = await riddleApi.replayFindingLineage(finding.id);
      const lbl = String(res.replay.status_label ?? res.replay.status ?? "");
      toast.success(`确定性重放结果：${lbl}`);
      await loadAll();
    } catch (err) {
      toast.error(`重放失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setReplaying(false);
    }
  };

  const handleAskAssistant = async () => {
    if (!finding || !assistantInput.trim()) return;
    const q = assistantInput.trim();
    setAssistantBusy(true);
    setAssistantInput("");
    try {
      const res = await riddleApi.askFindingAssistant(finding.id, q);
      setMessages(res.messages ?? []);
    } catch (err) {
      toast.error(`请求失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAssistantBusy(false);
    }
  };

  if (!findingId) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-12 text-sm text-muted-foreground">
        <span>缺少漏洞 ID 参数</span>
        <Button variant="outline" size="sm" asChild>
          <Link href="/function/findings">返回漏洞列表</Link>
        </Button>
      </div>
    );
  }

  if (loading && !finding) {
    return <div className="flex flex-1 items-center justify-center p-12 text-xs text-muted-foreground">加载取证档案…</div>;
  }

  if (!finding) {
    return <div className="flex flex-1 items-center justify-center p-12 text-xs text-muted-foreground">未找到该漏洞记录</div>;
  }

  const displaySteps = formatStepsList((finding.review?.user_edits as Record<string, unknown> | undefined)?.steps ?? finding.steps);
  const reg = lineage?.regression;
  const proofPkt = lineage?.traffic?.proof;
  const basePkt = lineage?.traffic?.baseline;

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      {/* Compact Sticky Forensic Bar */}
      <header className="flex h-13 shrink-0 items-center justify-between gap-2 border-b border-border/75 bg-background/90 px-4 backdrop-blur-md">
        <div className="flex min-w-0 items-center gap-2">
          <Button variant="ghost" size="icon" className="size-8 shrink-0" asChild>
            <Link href="/function/findings" title="返回列表">
              <ArrowLeft className="size-4" />
            </Link>
          </Button>
          <h1 className="truncate font-semibold text-sm md:text-base">{editTitle || finding.title}</h1>
          <Badge variant="secondary" className="hidden font-mono text-[10px] sm:inline-flex">
            #{finding.id.slice(0, 8)}
          </Badge>
          <StatusBadge domain="severity" value={severity} />
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button size="sm" variant="outline" className="h-8 gap-1 text-xs" onClick={() => void riddleApi.downloadDocxReport(finding.id, editTitle || finding.title)}>
            <FileText className="size-3.5" /> Word
          </Button>
          <Button size="sm" variant="outline" className="h-8 text-xs" onClick={() => void riddleApi.downloadFindingExport(finding.id, "md")}>
            MD
          </Button>
          <Button size="sm" variant="outline" className="h-8 gap-1 text-xs" onClick={() => setEditDrawerOpen(true)}>
            <Pencil className="size-3.5" /> 修订
          </Button>
          <Button size="sm" className="h-8 gap-1 text-xs" onClick={() => setKillsweepOpen(true)}>
            <Zap className="size-3.5 text-amber-300" /> 通杀
          </Button>
        </div>
      </header>

      {/* Scrollable 2-Column Forensic Workbench */}
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-5 md:px-6">
        <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
          <div className="min-w-0">
            <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
              <TabsList className="bg-muted/45 p-1">
                <TabsTrigger value="overview" className="h-7 px-3 text-xs">
                  报告正文
                </TabsTrigger>
                <TabsTrigger value="lineage" className="h-7 gap-1 px-3 text-xs">
                  <GitBranch className="size-3.5" /> 四级血缘
                </TabsTrigger>
                <TabsTrigger value="versions" className="h-7 gap-1 px-3 text-xs">
                  <History className="size-3.5" /> 版本 ({versions.length})
                </TabsTrigger>
                <TabsTrigger value="assistant" className="h-7 gap-1 px-3 text-xs">
                  <Bot className="size-3.5" /> 润色助手
                </TabsTrigger>
              </TabsList>

              <TabsContent value="overview" className="space-y-4">
                <section className="space-y-2 rounded-xl border border-border/80 bg-card p-5">
                  <div className="flex items-center justify-between">
                    <h2 className="font-semibold text-sm">影响范围与概述</h2>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 gap-1 text-xs"
                      onClick={() => {
                        const md = `# ${editTitle || finding.title}\n\n## 概述\n${editDesc || finding.description}\n\n## 步骤\n${displaySteps.map((s, i) => `${i + 1}. ${s}`).join("\n")}\n\n## PoC\n\`\`\`\n${editPoc || finding.poc}\n\`\`\``;
                        void navigator.clipboard.writeText(md);
                        toast.success("已复制 Markdown");
                      }}
                    >
                      <Copy className="size-3" /> 复制全文
                    </Button>
                  </div>
                  <div className="font-mono text-xs text-muted-foreground">{editScope || finding.affected_scope || finding.target_url}</div>
                  <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground/90">
                    {editDesc || finding.description || "（暂无概述）"}
                  </p>
                </section>

                <section className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="font-semibold text-sm">复现步骤与 PoC（完整 HTTP 数据包 + Burp Repeater 浅色主题截图）</h2>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      纯标准库导出 · 服务端渲染
                    </Badge>
                  </div>
                  {displaySteps.length > 0 ? (
                    <div className="space-y-4">
                      {displaySteps.map((st, idx) => {
                        const stepNum = idx + 1;
                        const repPngUrl = `/api/findings/${encodeURIComponent(finding.id)}/steps/${stepNum}/repeater?format=png`;
                        const repHtmlUrl = `/api/findings/${encodeURIComponent(finding.id)}/steps/${stepNum}/repeater?format=html`;
                        return (
                          <div key={idx} className="space-y-2.5 rounded-lg border border-border/75 bg-muted/15 p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="text-xs font-medium text-foreground">
                                <span className="mr-1.5 rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                                  步骤 {stepNum}
                                </span>
                                {st}
                              </div>
                              <a
                                href={repHtmlUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="text-[11px] text-primary hover:underline"
                              >
                                打开 Repeater 浅色视图 ↗
                              </a>
                            </div>
                            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                              <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-background p-2.5 font-mono text-[10.5px] leading-relaxed">
                                {finding.raw_request || finding.poc_http || proofPkt?.request_head || "（无请求包）"}
                              </pre>
                              <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-background p-2.5 font-mono text-[10.5px] leading-relaxed">
                                {finding.raw_response || proofPkt?.body_excerpt || "（无响应包）"}
                              </pre>
                            </div>
                            <div className="overflow-hidden rounded-md border border-border/70 bg-white">
                              {/* eslint-disable-next-line @next/next/no-img-element */}
                              <img
                                src={repPngUrl}
                                alt={`Burp Suite Repeater 截图 · 步骤 ${stepNum}`}
                                loading="lazy"
                                className="w-full object-contain"
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                  <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-3.5 font-mono text-[11px] leading-relaxed">
                    {editPoc || finding.poc || finding.poc_http || finding.target_url}
                  </pre>
                </section>

                <section className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h2 className="font-semibold text-sm">HTTP 证据对照</h2>
                      {reg ? (
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {reg.assertion_strategy} · {reg.last_status_label}
                        </Badge>
                      ) : null}
                    </div>
                    <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" disabled={replaying} onClick={() => void handleDeterministicReplay()}>
                      {replaying ? <Loader2 className="size-3 animate-spin" /> : <Play className="size-3 text-emerald-600" />}
                      确定性重放
                    </Button>
                  </div>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-3 font-mono text-[11px]">
                      {finding.raw_request || proofPkt?.request_head || "（无原始请求）"}
                    </pre>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-3 font-mono text-[11px]">
                      {finding.raw_response || proofPkt?.body_excerpt || "（无响应体摘要）"}
                    </pre>
                  </div>
                </section>
              </TabsContent>

              <TabsContent value="lineage" className="space-y-4">
                {!lineage ? (
                  <div className="rounded-xl border p-12 text-center text-xs text-muted-foreground">构建四级血缘中…</div>
                ) : (
                  <>
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
                      {[
                        { icon: Globe, label: "1. 资产", title: lineage.asset.host || lineage.asset.url || "-", sub: lineage.asset.org || lineage.asset.ip || "" },
                        { icon: Bot, label: "2. 意图", title: lineage.intent_session.dimension, sub: lineage.intent_session.llm_model || "" },
                        { icon: Wrench, label: "3. 工具", title: `${lineage.tool_calls.length} 步调用`, sub: "防伪台账核验" },
                        { icon: ShieldCheck, label: "4. 断言", title: reg ? reg.last_status_label : "已固化", sub: `重放 ${reg?.replay_count ?? 0} 次` },
                      ].map((stage, i) => (
                        <div key={stage.label} className="rounded-xl border border-border/80 bg-card p-3 text-xs">
                          <div className="flex items-center justify-between text-muted-foreground">
                            <span className="flex items-center gap-1 font-medium">
                              <stage.icon className="size-3.5 text-primary" /> {stage.label}
                            </span>
                            {i < 3 ? <ArrowRight className="hidden size-3 sm:inline" /> : null}
                          </div>
                          <div className="mt-1.5 truncate font-semibold">{stage.title}</div>
                          <div className="truncate text-[11px] text-muted-foreground">{stage.sub || "—"}</div>
                        </div>
                      ))}
                    </div>

                    <div className="space-y-2 rounded-xl border border-border/80 bg-card p-4 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold">工具调用序列</span>
                        {lineage.intent_session.task_id ? (
                          <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" asChild>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(lineage.intent_session.task_id)}&tab=sessions&session=${encodeURIComponent(lineage.intent_session.session_key)}`}
                            >
                              回看取证会话 <ExternalLink className="size-3" />
                            </Link>
                          </Button>
                        ) : null}
                      </div>
                      {lineage.tool_calls.length === 0 ? (
                        <p className="text-muted-foreground">无细粒度步骤记录</p>
                      ) : (
                        lineage.tool_calls.map((tc, idx) => (
                          <div key={idx} className="flex items-center gap-2 rounded-lg border bg-muted/15 px-3 py-2">
                            <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                              {tc.tool_name}
                            </Badge>
                            <code className="min-w-0 flex-1 truncate font-mono text-[11px]">
                              {tc.command_or_url || tc.summary}
                            </code>
                          </div>
                        ))
                      )}
                    </div>

                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      <div className="rounded-xl border border-border/80 bg-card p-4 text-xs">
                        <div className="mb-1.5 font-semibold">Baseline 对照</div>
                        <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground">
                          {basePkt ? `${basePkt.request_head}\n\n${basePkt.body_excerpt}` : "（单包特征断言）"}
                        </pre>
                      </div>
                      <div className="rounded-xl border border-primary/35 bg-card p-4 text-xs">
                        <div className="mb-1.5 font-semibold">Proof 实证</div>
                        <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground">
                          {proofPkt ? `${proofPkt.request_head}\n\n${proofPkt.body_excerpt}` : "（无报文记录）"}
                        </pre>
                      </div>
                    </div>
                  </>
                )}
              </TabsContent>

              <TabsContent value="versions" className="space-y-2">
                {versions.length === 0 ? (
                  <div className="rounded-xl border p-10 text-center text-xs text-muted-foreground">暂无历史快照</div>
                ) : (
                  versions.map((v) => (
                    <div key={v.version} className="flex items-center justify-between gap-3 rounded-xl border bg-card p-3.5 text-xs">
                      <div>
                        <div className="flex items-center gap-2 font-medium">
                          <Badge variant="outline">v{v.version}</Badge>
                          <span>{v.note || v.source}</span>
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">{v.created_at}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        disabled={busy}
                        onClick={async () => {
                          await riddleApi.restoreFindingVersion(finding.id, v.version);
                          toast.success(`已恢复到 v${v.version}`);
                          await loadAll();
                        }}
                      >
                        <RotateCcw className="mr-1 size-3" /> 恢复
                      </Button>
                    </div>
                  ))
                )}
              </TabsContent>

              <TabsContent value="assistant">
                <div className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
                  <div className="max-h-96 space-y-2 overflow-y-auto rounded-lg border bg-muted/15 p-3 text-xs">
                    {messages.map((m, idx) => (
                      <div
                        key={idx}
                        className={cn(
                          "whitespace-pre-wrap rounded-lg p-2.5 leading-relaxed",
                          m.role === "user" ? "ml-10 bg-primary text-primary-foreground" : "mr-10 border bg-background",
                        )}
                      >
                        {m.content}
                      </div>
                    ))}
                  </div>
                  <div className="flex gap-2">
                    <Input
                      placeholder="追问成因、润色报告或补充修复方案…"
                      value={assistantInput}
                      onChange={(e) => setAssistantInput(e.target.value)}
                      onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && void handleAskAssistant()}
                    />
                    <Button disabled={assistantBusy} onClick={() => void handleAskAssistant()}>
                      {assistantBusy ? <Loader2 className="size-4 animate-spin" /> : <Send className="size-4" />}
                    </Button>
                  </div>
                </div>
              </TabsContent>
            </Tabs>
          </div>

          {/* Right Sticky Triage Rail */}
          <aside className="space-y-4">
            <div className="sticky top-0 space-y-3 rounded-xl border border-border/80 bg-card p-4 text-xs">
              <div className="font-semibold text-sm">复审与状态</div>
              <dl className="divide-y divide-border/60">
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">状态</dt>
                  <dd>
                    <StatusBadge domain="finding" value={finding.review?.user_status || finding.review?.verdict || finding.status} dot />
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">严重等级</dt>
                  <dd>
                    <Select
                      value={severity}
                      onValueChange={async (v) => {
                        setSeverity(v);
                        await riddleApi.reviewFinding(finding.id, { user_severity: v });
                        toast.success(`已调整为 ${v}`);
                        await loadAll();
                      }}
                    >
                      <SelectTrigger className="h-7 w-24 text-xs">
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
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">类型</dt>
                  <dd>
                    <Badge variant="outline" className="text-[10px]">
                      {finding.vuln_type || "通用漏洞"}
                    </Badge>
                  </dd>
                </div>
                {finding.task_id ? (
                  <div className="flex items-center justify-between py-2">
                    <dt className="text-muted-foreground">任务</dt>
                    <dd>
                      <Link href={`/function/tasks/detail?id=${encodeURIComponent(finding.task_id)}`} className="font-medium hover:text-primary hover:underline">
                        {lineage?.intent_session?.task_name || finding.task_id.slice(0, 8)} ↗
                      </Link>
                    </dd>
                  </div>
                ) : null}
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">发现时间</dt>
                  <dd className="font-mono text-[11px]">{finding.created_at?.replace("T", " ").slice(0, 19)}</dd>
                </div>
              </dl>

              <div className="grid grid-cols-2 gap-2 pt-1">
                <Button size="sm" disabled={busy} onClick={() => void handleReviewDecision("passed")}>
                  <Check className="mr-1 size-3.5" /> 采纳
                </Button>
                <Button size="sm" variant="outline" className="text-destructive" disabled={busy} onClick={() => void handleReviewDecision("rejected")}>
                  <X className="mr-1 size-3.5" /> 忽略
                </Button>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="w-full"
                disabled={busy}
                onClick={async () => {
                  const next = !finding.review?.submitted;
                  await riddleApi.reviewFinding(finding.id, { submitted: next });
                  toast.success(next ? "已标记提交 SRC" : "已取消提交");
                  await loadAll();
                }}
              >
                <CheckCircle2 className="mr-1.5 size-3.5" />
                {finding.review?.submitted ? "已提交 SRC（取消）" : "标记已提交 SRC"}
              </Button>
              <div className="grid grid-cols-2 gap-2">
                <Button size="sm" variant="outline" onClick={() => setNotesDialogOpen(true)}>
                  备注
                </Button>
                <Button size="sm" variant="outline" onClick={() => setDeepenDialogOpen(true)}>
                  <FlaskConical className="mr-1 size-3.5" /> 深挖
                </Button>
              </div>
              <Button
                size="sm"
                variant="ghost"
                className="w-full text-xs"
                onClick={async () => {
                  await riddleApi.distillFindingToKb(finding.id);
                  toast.success("已蒸馏入知识库");
                }}
              >
                <BookOpen className="mr-1.5 size-3.5" /> 蒸馏入知识库
              </Button>
            </div>
          </aside>
        </div>
      </div>

      {/* Edit Report Sheet */}
      <Sheet open={editDrawerOpen} onOpenChange={setEditDrawerOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>修订报告内容</SheetTitle>
            <SheetDescription>保存后生成快照并同步至 Word / Markdown 导出。</SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto px-5 py-4">
            <div className="space-y-1">
              <Label className="text-xs">标题</Label>
              <Input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">影响范围</Label>
              <Input value={editScope} onChange={(e) => setEditScope(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">漏洞概述</Label>
              <Textarea rows={4} value={editDesc} onChange={(e) => setEditDesc(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">复现步骤（每行一步）</Label>
              <Textarea rows={5} value={editSteps} onChange={(e) => setEditSteps(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">证据 / PoC</Label>
              <Textarea rows={5} className="font-mono text-xs" value={editPoc} onChange={(e) => setEditPoc(e.target.value)} />
            </div>
          </div>
          <div className="flex justify-end gap-2 border-t p-4">
            <Button variant="outline" onClick={() => setEditDrawerOpen(false)}>
              取消
            </Button>
            <Button disabled={busy} onClick={() => void handleSaveReportEdits()}>
              <Save className="mr-1.5 size-3.5" /> 保存修订
            </Button>
          </div>
        </SheetContent>
      </Sheet>

      {/* Notes Dialog */}
      <Dialog open={notesDialogOpen} onOpenChange={setNotesDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>复审备注</DialogTitle>
            <DialogDescription>记录核验结论或交付说明。</DialogDescription>
          </DialogHeader>
          <Textarea rows={4} value={notes} onChange={(e) => setNotes(e.target.value)} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setNotesDialogOpen(false)}>
              取消
            </Button>
            <Button
              disabled={busy}
              onClick={async () => {
                await riddleApi.reviewFinding(finding.id, { user_notes: notes });
                toast.success("已保存备注");
                setNotesDialogOpen(false);
                await loadAll();
              }}
            >
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Deepen Dialog */}
      <Dialog open={deepenDialogOpen} onOpenChange={setDeepenDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>定向深挖指令</DialogTitle>
            <DialogDescription>指示引擎继续验证更高危害证明。</DialogDescription>
          </DialogHeader>
          <Textarea rows={4} value={deepenDirective} onChange={(e) => setDeepenDirective(e.target.value)} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeepenDialogOpen(false)}>
              取消
            </Button>
            <Button
              disabled={busy || !deepenDirective.trim()}
              onClick={async () => {
                const res = await riddleApi.deepenFinding(finding.id, deepenDirective.trim());
                toast.success(res.message || "已派发深挖");
                setDeepenDirective("");
                setDeepenDialogOpen(false);
                await loadAll();
              }}
            >
              派发
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <KillsweepLaunchDialog findingId={finding.id} open={killsweepOpen} onOpenChange={setKillsweepOpen} />
    </div>
  );
}

export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={<div className="p-8 text-center text-xs text-muted-foreground">加载漏洞档案…</div>}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
