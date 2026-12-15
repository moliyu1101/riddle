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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type FindingLineageResponse, type RiddleFinding, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { KillsweepLaunchDialog } from "../_components/killsweep-launch-dialog";

const SEVERITIES = ["严重", "高危", "中危", "低危"];

function formatStepsList(steps: unknown): string[] {
  if (Array.isArray(steps)) {
    return steps.map((s) => (typeof s === "string" ? s : JSON.stringify(s))).filter(Boolean);
  }
  if (typeof steps === "string") {
    return steps
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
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

  // Report Edit Sheet State (Drawer — Zero Raw Inputs on Main Page!)
  const [editDrawerOpen, setEditDrawerOpen] = React.useState(false);
  const [editTitle, setEditTitle] = React.useState("");
  const [editScope, setEditScope] = React.useState("");
  const [editDesc, setEditDesc] = React.useState("");
  const [editSteps, setEditSteps] = React.useState("");
  const [editPoc, setEditPoc] = React.useState("");

  // Review & Dialogs State
  const [severity, setSeverity] = React.useState("高危");
  const [notesDialogOpen, setNotesDialogOpen] = React.useState(false);
  const [notes, setNotes] = React.useState("");
  const [deepenDialogOpen, setDeepenDialogOpen] = React.useState(false);
  const [deepenDirective, setDeepenDirective] = React.useState("");

  // Versions & Assistant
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
          steps: editSteps
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean),
          poc: editPoc,
        },
      });
      toast.success("已保存报告修订并生成版本快照");
      setEditDrawerOpen(false);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleReviewDecision = async (status: "passed" | "rejected", nextSeverity?: string) => {
    if (!finding) return;
    setBusy(true);
    try {
      const res = await riddleApi.reviewFinding(finding.id, {
        user_status: status,
        user_severity: nextSeverity || severity,
        user_notes: notes,
      });
      toast.success(
        status === "passed"
          ? res.killsweep_triggered
            ? "复审通过 · 已触发同款通杀扩面"
            : "复审通过"
          : "已驳回该漏洞",
      );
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
      const st = String(res.replay.status ?? "");
      const lbl = String(res.replay.status_label ?? st);
      if (st === "reproduced") {
        toast.success(`确定性重放完成：${lbl}（${String(res.replay.notes ?? "")}）`);
      } else if (st === "fixed") {
        toast.info(`确定性重放判定：${lbl}（${String(res.replay.notes ?? "")}）`);
      } else {
        toast.warning(`重放结果：${lbl}（${String(res.replay.notes ?? "")}）`);
      }
      await loadAll();
    } catch (err) {
      toast.error(`确定性重放失败：${err instanceof Error ? err.message : String(err)}`);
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
      <div className="py-16 text-center text-muted-foreground text-sm">
        缺少漏洞 ID，<Link href="/function/findings" className="text-primary underline">返回发现列表</Link>
      </div>
    );
  }

  if (loading && !finding) {
    return <div className="py-16 text-center text-muted-foreground text-sm">正在加载漏洞详情与血缘证据…</div>;
  }

  if (!finding) {
    return <div className="py-16 text-center text-muted-foreground text-sm">未找到该漏洞记录</div>;
  }

  const displaySteps = formatStepsList((finding.review?.user_edits as Record<string, unknown> | undefined)?.steps ?? finding.steps);
  const reg = lineage?.regression;
  const proofPkt = lineage?.traffic?.proof;
  const basePkt = lineage?.traffic?.baseline;

  return (
    <div className="flex flex-1 flex-col gap-4">
      {/* Clean Reference-Style Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Button variant="ghost" size="icon" className="size-8" asChild>
            <Link href="/function/findings" title="返回发现列表">
              <ArrowLeft className="size-4" />
            </Link>
          </Button>
          <h1 className="truncate font-semibold text-lg tracking-tight">{editTitle || finding.title}</h1>
          <Badge variant="secondary" className="font-mono text-xs">
            #{finding.id.slice(0, 8)}
          </Badge>
          <StatusBadge domain="severity" value={severity} />
          <StatusBadge
            domain="finding"
            value={finding.review?.user_status || finding.review?.verdict || finding.status}
            dot
          />
          {finding.fusion_evidence?.tier_label ? (
            <Badge variant="outline" className="text-xs">
              {finding.fusion_evidence.tier_label}
            </Badge>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => void riddleApi.downloadDocxReport(finding.id, editTitle || finding.title)}
          >
            <FileText className="mr-1.5 size-3.5" /> 导出 Word
          </Button>
          <Button size="sm" variant="outline" onClick={() => void riddleApi.downloadFindingExport(finding.id, "md")}>
            Markdown
          </Button>
          <Button size="sm" variant="outline" onClick={() => setEditDrawerOpen(true)}>
            <Pencil className="mr-1.5 size-3.5" /> 编辑报告
          </Button>
          <Button size="sm" onClick={() => setKillsweepOpen(true)}>
            <Zap className="mr-1.5 size-3.5 text-amber-300" /> 一键通杀
          </Button>
        </div>
      </div>

      {/* Main 2-Column Layout */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {/* Left 2/3: Clean Read-Only Overview, Lineage Graph, Versions & AI Assistant */}
        <div className="lg:col-span-2">
          <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
            <TabsList>
              <TabsTrigger value="overview">概览</TabsTrigger>
              <TabsTrigger value="lineage">
                <GitBranch className="mr-1.5 size-3.5" /> 链路图（血缘溯源）
              </TabsTrigger>
              <TabsTrigger value="versions">
                <History className="mr-1.5 size-3.5" /> 版本（{versions.length}）
              </TabsTrigger>
              <TabsTrigger value="assistant">
                <Bot className="mr-1.5 size-3.5" /> 报告助手
              </TabsTrigger>
            </TabsList>

            {/* ── TAB 1: CLEAN READ-ONLY OVERVIEW (ZERO INLINE FORM CLUTTER) ── */}
            <TabsContent value="overview" className="space-y-4">
              {/* Summary Card */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">摘要与影响面</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2 text-sm">
                  <p>{editScope || finding.affected_scope || finding.target_url}</p>
                  {lineage?.intent_session?.task_id ? (
                    <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                      <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => setActiveTab("lineage")}>
                        <GitBranch className="mr-1.5 size-3.5" /> 查看四级发现血缘链
                      </Button>
                      <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                        <Link
                          href={`/function/tasks/detail?id=${encodeURIComponent(lineage.intent_session.task_id)}&tab=sessions&session=${encodeURIComponent(lineage.intent_session.session_key)}`}
                        >
                          回看智能体取证会话 <ExternalLink className="ml-1 size-3" />
                        </Link>
                      </Button>
                    </div>
                  ) : null}
                </CardContent>
              </Card>

              {/* Evidence / PoC Card */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">证据 / PoC</CardTitle>
                </CardHeader>
                <CardContent>
                  <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                    {editPoc || finding.poc || finding.poc_http || finding.target_url}
                  </pre>
                </CardContent>
              </Card>

              {/* Detailed Report Card */}
              <Card>
                <CardHeader className="flex flex-row items-center justify-between pb-2">
                  <CardTitle className="text-sm">详细报告</CardTitle>
                  <div className="flex gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 px-2.5 text-xs"
                      onClick={() => {
                        const md = `# ${editTitle || finding.title}\n\n## 漏洞概述\n${editDesc || finding.description}\n\n## 复现步骤\n${displaySteps.map((s, i) => `${i + 1}. ${s}`).join("\n")}\n\n## PoC\n\`\`\`\n${editPoc || finding.poc}\n\`\`\``;
                        void navigator.clipboard.writeText(md);
                        toast.success("已复制 Markdown 报告全文");
                      }}
                    >
                      <Copy className="mr-1 size-3" /> 复制
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2.5 text-xs"
                      onClick={() => setEditDrawerOpen(true)}
                    >
                      <Pencil className="mr-1 size-3" /> 修订
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4 text-xs leading-relaxed">
                  <div>
                    <div className="mb-1 font-semibold text-foreground">漏洞概述</div>
                    <p className="whitespace-pre-wrap text-muted-foreground">
                      {editDesc || finding.description || "（暂无概述）"}
                    </p>
                  </div>

                  {displaySteps.length > 0 ? (
                    <div>
                      <div className="mb-1.5 font-semibold text-foreground">复现步骤</div>
                      <ol className="list-decimal space-y-1.5 pl-4 text-muted-foreground">
                        {displaySteps.map((st, idx) => (
                          <li key={idx} className="whitespace-pre-wrap">
                            {st}
                          </li>
                        ))}
                      </ol>
                    </div>
                  ) : null}
                </CardContent>
              </Card>

              {/* Linked Traffic & Zero-LLM Deterministic Regression Card */}
              <Card>
                <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
                  <div>
                    <CardTitle className="text-sm">
                      关联实证流量与确定性回归
                      {reg ? (
                        <Badge variant="outline" className="ml-2 font-mono text-[10px]">
                          断言: {reg.assertion_strategy} · {reg.last_status_label}
                        </Badge>
                      ) : null}
                    </CardTitle>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    disabled={replaying}
                    onClick={() => void handleDeterministicReplay()}
                  >
                    {replaying ? (
                      <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                    ) : (
                      <Play className="mr-1.5 size-3.5 text-emerald-600" />
                    )}
                    一键确定性回归重放
                  </Button>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  {finding.raw_request || proofPkt?.request_head ? (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      <div>
                        <div className="mb-1 font-medium text-muted-foreground">原始请求报文</div>
                        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-2.5 font-mono text-[11px]">
                          {finding.raw_request || proofPkt?.request_head}
                        </pre>
                      </div>
                      <div>
                        <div className="mb-1 font-medium text-muted-foreground">原始响应证据</div>
                        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-2.5 font-mono text-[11px]">
                          {finding.raw_response || proofPkt?.body_excerpt || "（无响应体摘要）"}
                        </pre>
                      </div>
                    </div>
                  ) : (
                    <p className="text-muted-foreground">点击右上角「一键确定性回归重放」即可零 LLM 消耗实时发包核验。</p>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── TAB 2: 4-STAGE FULL LINEAGE CHAIN + DETERMINISTIC REPLAY ── */}
            <TabsContent value="lineage" className="space-y-4">
              {!lineage ? (
                <Card>
                  <CardContent className="py-12 text-center text-muted-foreground text-xs">
                    正在构建资产 → 意图 → 工具 → 流量四级血缘链路…
                  </CardContent>
                </Card>
              ) : (
                <>
                  {/* Stage Pipeline Visual Strip */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
                    <div className="rounded-xl border bg-card p-3 text-xs">
                      <div className="flex items-center justify-between text-muted-foreground">
                        <span className="flex items-center gap-1 font-medium">
                          <Globe className="size-3.5 text-sky-500" /> 1. 目标资产
                        </span>
                        <ArrowRight className="hidden size-3.5 md:inline" />
                      </div>
                      <div className="mt-1.5 truncate font-mono font-semibold">
                        {lineage.asset.host || lineage.asset.url || "未知主机"}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                        {lineage.asset.org || lineage.asset.ip || lineage.asset.root_domain || "已纳入双图资产"}
                      </div>
                    </div>

                    <div className="rounded-xl border bg-card p-3 text-xs">
                      <div className="flex items-center justify-between text-muted-foreground">
                        <span className="flex items-center gap-1 font-medium">
                          <Bot className="size-3.5 text-violet-500" /> 2. 探索意图与会话
                        </span>
                        <ArrowRight className="hidden size-3.5 md:inline" />
                      </div>
                      <div className="mt-1.5 truncate font-semibold">{lineage.intent_session.dimension}</div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                        {lineage.intent_session.llm_model || "Worker 会话"}
                      </div>
                    </div>

                    <div className="rounded-xl border bg-card p-3 text-xs">
                      <div className="flex items-center justify-between text-muted-foreground">
                        <span className="flex items-center gap-1 font-medium">
                          <Wrench className="size-3.5 text-amber-500" /> 3. 工具调用链
                        </span>
                        <ArrowRight className="hidden size-3.5 md:inline" />
                      </div>
                      <div className="mt-1.5 font-semibold">{lineage.tool_calls.length} 步关键调用</div>
                      <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                        经工具输出台账防伪核验
                      </div>
                    </div>

                    <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 p-3 text-xs">
                      <div className="flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                        <ShieldCheck className="size-3.5" /> 4. 流量与回归断言
                      </div>
                      <div className="mt-1.5 font-semibold">
                        {reg ? `${reg.assertion_strategy.toUpperCase()} · ${reg.last_status_label}` : "实证报文已固化"}
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground">
                        累计重放 {reg?.replay_count ?? 0} 次
                      </div>
                    </div>
                  </div>

                  {/* Stage 1 & 2 Detail Card */}
                  <Card>
                    <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
                      <div>
                        <CardTitle className="text-sm">资产归属与触发意图</CardTitle>
                        <CardDescription className="text-xs">{lineage.intent_session.intent_title}</CardDescription>
                      </div>
                      <div className="flex gap-2">
                        <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                          <Link href="/function/assets">资产双图 ↗</Link>
                        </Button>
                        {lineage.intent_session.task_id ? (
                          <Button size="sm" className="h-7 text-xs" asChild>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(lineage.intent_session.task_id)}&tab=sessions&session=${encodeURIComponent(lineage.intent_session.session_key)}`}
                            >
                              穿透回看 Worker 会话 ↗
                            </Link>
                          </Button>
                        ) : null}
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-2 text-xs">
                      {lineage.intent_session.hypothesis ? (
                        <div className="rounded-lg border bg-muted/20 p-2.5">
                          <span className="font-medium">攻击假设：</span>
                          <span className="text-muted-foreground">{lineage.intent_session.hypothesis}</span>
                        </div>
                      ) : null}
                      {lineage.intent_session.thought_summary ? (
                        <div className="rounded-lg border bg-muted/20 p-2.5">
                          <span className="font-medium">智能体推理摘要：</span>
                          <span className="text-muted-foreground">{lineage.intent_session.thought_summary}</span>
                        </div>
                      ) : null}
                      {lineage.asset.fingerprints.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {lineage.asset.fingerprints.map((fp) => (
                            <Badge key={fp} variant="secondary" className="font-mono text-[10px]">
                              {fp}
                            </Badge>
                          ))}
                        </div>
                      ) : null}
                    </CardContent>
                  </Card>

                  {/* Stage 3: Key Tool Execution Timeline */}
                  <Card>
                    <CardHeader className="pb-2">
                      <CardTitle className="text-sm">触发该漏洞的工具执行序列</CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-1.5 text-xs">
                      {lineage.tool_calls.length === 0 ? (
                        <p className="text-muted-foreground">该记录由快速流水线或历史导入生成，无细粒度工具步骤。</p>
                      ) : (
                        lineage.tool_calls.map((tc, idx) => (
                          <div key={idx} className="flex items-center gap-2.5 rounded-lg border px-3 py-2">
                            <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                              {tc.tool_name}
                            </Badge>
                            <code className="min-w-0 flex-1 truncate font-mono text-xs">
                              {tc.command_or_url || tc.summary}
                            </code>
                            <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                              {tc.ts?.slice(11, 19)}
                            </span>
                          </div>
                        ))
                      )}
                    </CardContent>
                  </Card>

                  {/* Stage 4: Baseline vs Proof Traffic & Zero-LLM Replay */}
                  <Card>
                    <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
                      <div>
                        <CardTitle className="text-sm">实证流量对照与确定性回归重放</CardTitle>
                        <CardDescription className="text-xs">
                          无需消耗大模型 Token，直接按固化断言（token &gt; diff &gt; status）重放验证修复状态
                        </CardDescription>
                      </div>
                      <Button size="sm" disabled={replaying} onClick={() => void handleDeterministicReplay()}>
                        {replaying ? (
                          <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                        ) : (
                          <Play className="mr-1.5 size-3.5" />
                        )}
                        立即执行回归重放
                      </Button>
                    </CardHeader>
                    <CardContent className="space-y-3 text-xs">
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        <div className="rounded-lg border p-3">
                          <div className="mb-1.5 flex items-center justify-between font-medium">
                            <span>Baseline 对照报文</span>
                            {basePkt ? (
                              <Badge variant="secondary" className="font-mono text-[10px]">
                                HTTP {basePkt.status_code}
                              </Badge>
                            ) : null}
                          </div>
                          <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground">
                            {basePkt
                              ? `${basePkt.request_head}\n\n${basePkt.body_excerpt}`
                              : reg?.baseline_request?.url
                                ? JSON.stringify(reg.baseline_request, null, 2)
                                : "（单包特征断言模式，无需额外基线包）"}
                          </pre>
                        </div>

                        <div className="rounded-lg border border-primary/30 p-3">
                          <div className="mb-1.5 flex items-center justify-between font-medium">
                            <span>Proof 实证触发报文</span>
                            {proofPkt ? (
                              <Badge variant="default" className="font-mono text-[10px]">
                                HTTP {proofPkt.status_code}
                              </Badge>
                            ) : null}
                          </div>
                          <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground">
                            {proofPkt
                              ? `${proofPkt.request_head}\n\n${proofPkt.body_excerpt}`
                              : reg?.proof_request
                                ? JSON.stringify(reg.proof_request, null, 2)
                                : "（无报文记录）"}
                          </pre>
                        </div>
                      </div>

                      {reg?.history && reg.history.length > 0 ? (
                        <div className="divide-y rounded-lg border">
                          {reg.history
                            .slice()
                            .reverse()
                            .slice(0, 6)
                            .map((h, i) => (
                              <div key={i} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                                <div className="flex items-center gap-2">
                                  <Badge
                                    variant={
                                      h.status === "reproduced"
                                        ? "destructive"
                                        : h.status === "fixed"
                                          ? "default"
                                          : "secondary"
                                    }
                                  >
                                    {String(h.status_label ?? h.status ?? "")}
                                  </Badge>
                                  <span className="text-muted-foreground">{String(h.notes ?? "")}</span>
                                </div>
                                <span className="font-mono text-[11px] text-muted-foreground">
                                  {String(h.created_at ?? "")}
                                </span>
                              </div>
                            ))}
                        </div>
                      ) : null}
                    </CardContent>
                  </Card>
                </>
              )}
            </TabsContent>

            {/* ── TAB 3: VERSION SNAPSHOTS ── */}
            <TabsContent value="versions" className="space-y-2.5">
              {versions.length === 0 ? (
                <Card>
                  <CardContent className="py-10 text-center text-muted-foreground text-xs">
                    暂无历史修订快照；在右侧抽屉修订报告保存后自动留存。
                  </CardContent>
                </Card>
              ) : (
                versions.map((v) => (
                  <Card key={v.version}>
                    <CardContent className="flex items-center justify-between gap-3 p-3.5 text-xs">
                      <div>
                        <div className="flex items-center gap-2 font-medium">
                          <Badge variant="outline">v{v.version}</Badge>
                          <span>{v.note || v.source}</span>
                        </div>
                        <div className="mt-0.5 text-muted-foreground">{v.created_at}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        onClick={async () => {
                          await riddleApi.restoreFindingVersion(finding.id, v.version);
                          toast.success(`已恢复到 v${v.version}`);
                          await loadAll();
                        }}
                      >
                        <RotateCcw className="mr-1 size-3.5" /> 恢复
                      </Button>
                    </CardContent>
                  </Card>
                ))
              )}
            </TabsContent>

            {/* ── TAB 4: AI REPORT ASSISTANT ── */}
            <TabsContent value="assistant">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">AI 漏洞报告润色与答疑助手</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="max-h-96 space-y-2.5 overflow-y-auto rounded-lg border bg-muted/20 p-3 text-xs">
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
                      placeholder="追问漏洞成因、润色提交表述或补充修复方案…"
                      value={assistantInput}
                      onChange={(e) => setAssistantInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !e.shiftKey) void handleAskAssistant();
                      }}
                    />
                    <Button disabled={assistantBusy} onClick={() => void handleAskAssistant()}>
                      {assistantBusy ? <Loader2 className="size-4 animate-spin" /> : <Send className="size-4" />}
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        {/* Right 1/3: Clean Metadata & Action Card (Zero Sprawling Textareas) */}
        <div className="space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">状态</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="divide-y">
                <div className="flex items-center justify-between py-2">
                  <span className="text-muted-foreground">漏洞 ID</span>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono">#{finding.id.slice(0, 8)}</code>
                </div>

                <div className="flex items-center justify-between py-2">
                  <span className="text-muted-foreground">严重等级</span>
                  <Select
                    value={severity}
                    onValueChange={async (v) => {
                      setSeverity(v);
                      await riddleApi.reviewFinding(finding.id, { user_severity: v });
                      toast.success(`已调整等级为：${v}`);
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
                </div>

                <div className="flex items-center justify-between py-2">
                  <span className="text-muted-foreground">漏洞类型</span>
                  <Badge variant="outline">{finding.vuln_type || "通用漏洞"}</Badge>
                </div>

                <div className="flex items-center justify-between gap-3 py-2">
                  <span className="shrink-0 text-muted-foreground">涉及资产</span>
                  <code className="truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                    {finding.target_url}
                  </code>
                </div>

                {finding.task_id ? (
                  <div className="flex items-center justify-between py-2">
                    <span className="text-muted-foreground">所属任务</span>
                    <Link
                      href={`/function/tasks/detail?id=${encodeURIComponent(finding.task_id)}`}
                      className="font-medium hover:text-primary hover:underline"
                    >
                      {lineage?.intent_session?.task_name || finding.task_id.slice(0, 8)} ↗
                    </Link>
                  </div>
                ) : null}

                <div className="flex items-center justify-between py-2">
                  <span className="text-muted-foreground">发现时间</span>
                  <span className="tabular-nums">{finding.created_at?.replace("T", " ").slice(0, 19)}</span>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-2">
                <Button size="sm" disabled={busy} onClick={() => void handleReviewDecision("passed")}>
                  <Check className="mr-1 size-3.5" /> 复审通过
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="text-destructive"
                  disabled={busy}
                  onClick={() => void handleReviewDecision("rejected")}
                >
                  <X className="mr-1 size-3.5" /> 驳回
                </Button>
              </div>

              <div className="grid gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  className="w-full"
                  disabled={busy}
                  onClick={async () => {
                    const next = !finding.review?.submitted;
                    await riddleApi.reviewFinding(finding.id, { submitted: next });
                    toast.success(next ? "已标记提交 SRC" : "已取消提交标记");
                    await loadAll();
                  }}
                >
                  <CheckCircle2 className="mr-1.5 size-3.5" />
                  {finding.review?.submitted ? "已提交 SRC（点击取消）" : "标记为已提交 SRC"}
                </Button>

                <div className="grid grid-cols-2 gap-2">
                  <Button size="sm" variant="outline" onClick={() => setNotesDialogOpen(true)}>
                    复审备注
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => setDeepenDialogOpen(true)}>
                    <FlaskConical className="mr-1 size-3.5" /> 退回深挖
                  </Button>
                </div>

                <Button
                  size="sm"
                  variant="ghost"
                  className="w-full text-xs"
                  onClick={async () => {
                    await riddleApi.distillFindingToKb(finding.id);
                    toast.success("已蒸馏沉淀至实战知识库");
                  }}
                >
                  <BookOpen className="mr-1.5 size-3.5" /> 蒸馏入知识库
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Sheet Drawer: Edit Report Content */}
      <Sheet open={editDrawerOpen} onOpenChange={setEditDrawerOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>编辑漏洞报告内容</SheetTitle>
            <SheetDescription>保存后自动生成版本快照，并同步应用于 Word 与 Markdown 导出。</SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            <div className="grid gap-1.5">
              <Label className="text-xs">漏洞标题</Label>
              <Input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">影响范围</Label>
              <Input value={editScope} onChange={(e) => setEditScope(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">漏洞概述与危害</Label>
              <Textarea rows={4} value={editDesc} onChange={(e) => setEditDesc(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">复现步骤（每行一步）</Label>
              <Textarea rows={5} value={editSteps} onChange={(e) => setEditSteps(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">证据 / PoC</Label>
              <Textarea rows={5} className="font-mono text-xs" value={editPoc} onChange={(e) => setEditPoc(e.target.value)} />
            </div>
          </div>
          <Separator />
          <div className="flex justify-end gap-2 p-4">
            <Button variant="outline" onClick={() => setEditDrawerOpen(false)}>
              取消
            </Button>
            <Button disabled={busy} onClick={() => void handleSaveReportEdits()}>
              <Save className="mr-1.5 size-3.5" /> 保存修订
            </Button>
          </div>
        </SheetContent>
      </Sheet>

      {/* Dialog 1: Review Notes */}
      <Dialog open={notesDialogOpen} onOpenChange={setNotesDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>人工复审备注</DialogTitle>
            <DialogDescription>记录人工核验结论、奖金状态或补充说明。</DialogDescription>
          </DialogHeader>
          <Textarea rows={4} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="输入备注…" />
          <DialogFooter>
            <Button variant="outline" onClick={() => setNotesDialogOpen(false)}>
              取消
            </Button>
            <Button
              disabled={busy}
              onClick={async () => {
                await riddleApi.reviewFinding(finding.id, { user_notes: notes });
                toast.success("已保存复审备注");
                setNotesDialogOpen(false);
                await loadAll();
              }}
            >
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog 2: Deepen Directive */}
      <Dialog open={deepenDialogOpen} onOpenChange={setDeepenDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>携带定向指令退回深挖</DialogTitle>
            <DialogDescription>指示 Worker 在此线索基础上继续验证更高危害证明。</DialogDescription>
          </DialogHeader>
          <Textarea
            rows={4}
            placeholder="如：尝试结合获取到的接口凭证验证管理端敏感数据读取权限…"
            value={deepenDirective}
            onChange={(e) => setDeepenDirective(e.target.value)}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeepenDialogOpen(false)}>
              取消
            </Button>
            <Button
              disabled={busy || !deepenDirective.trim()}
              onClick={async () => {
                const res = await riddleApi.deepenFinding(finding.id, deepenDirective.trim());
                toast.success(res.message || "已派发定向深挖任务");
                setDeepenDirective("");
                setDeepenDialogOpen(false);
                await loadAll();
              }}
            >
              派发深挖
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
    <React.Suspense fallback={<div className="p-8 text-center text-muted-foreground text-sm">正在加载漏洞档案…</div>}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
