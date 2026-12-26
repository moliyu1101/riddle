"use client";

import * as React from "react";
import Link from "next/link";
import {
  AlertCircle,
  ArrowUp,
  Bot,
  Brain,
  Bug,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Compass,
  ExternalLink,
  HelpCircle,
  History,
  Loader2,
  Radio,
  Search,
  Sparkles,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { ChatTranscript, RichMarkdown } from "@/app/(main)/chat/_components/chat-transcript";
import { InlineInterceptBar } from "@/components/inline-intercept-bar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Textarea } from "@/components/ui/textarea";
import { fmtTokens } from "@/lib/chat-utils";
import {
  type ChatActivityItem,
  type TaskSessionDetailResponse,
  type TaskSessionNavItem,
  type TaskSessionsOverviewResponse,
  type TaskSessionStepItem,
  riddleApi,
} from "@/lib/riddle-api";
import { type AssistantConversationTurn, groupStepsIntoTurns } from "@/lib/session-turns";
import { cn } from "@/lib/utils";

function SessionStatusIcon({ status }: { status: string }) {
  if (status === "running") {
    return <Loader2 className="size-3.5 shrink-0 animate-spin text-sky-500" />;
  }
  if (status === "done") {
    return <CheckCircle2 className="size-3.5 shrink-0 text-emerald-500" />;
  }
  if (status === "blocked") {
    return <AlertCircle className="size-3.5 shrink-0 text-amber-500" />;
  }
  return <Clock className="size-3.5 shrink-0 text-muted-foreground/70" />;
}

function ProcessStepDetailRow({ step }: { step: TaskSessionStepItem }) {
  const [open, setOpen] = React.useState(step.step_type === "error");
  const hasDetail = Boolean(step.detail && step.detail.trim() && step.detail.trim() !== step.title.trim());

  return (
    <div
      className={cn(
        "rounded-lg border text-xs",
        step.step_type === "error" ? "border-destructive/35 bg-destructive/5" : "border-border/60 bg-background/70",
      )}
    >
      <button
        type="button"
        onClick={() => hasDetail && setOpen((v) => !v)}
        className={cn(
          "flex w-full items-center gap-2 px-2.5 py-1.5 text-left",
          hasDetail && "hover:bg-muted/40",
        )}
      >
        {hasDetail ? (
          open ? (
            <ChevronDown className="size-3 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRight className="size-3 shrink-0 text-muted-foreground" />
          )
        ) : (
          <span className="w-3 shrink-0" />
        )}
        {step.step_type === "thought" ? (
          <Brain className="size-3 shrink-0 text-violet-500" />
        ) : step.step_type === "tool_use" ? (
          <Wrench className="size-3 shrink-0 text-sky-500" />
        ) : step.step_type === "error" ? (
          <AlertCircle className="size-3 shrink-0 text-destructive" />
        ) : (
          <Sparkles className="size-3 shrink-0 text-muted-foreground" />
        )}
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground/85">
          {step.title}
        </span>
        {step.round ? (
          <span className="shrink-0 rounded bg-muted px-1 font-mono text-[10px] text-muted-foreground">
            R{step.round}
          </span>
        ) : null}
        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{step.ts?.slice(11, 19)}</span>
      </button>
      {open && hasDetail ? (
        <div className="border-t border-border/50 bg-muted/25 px-2.5 py-2">
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground leading-5">
            {step.detail}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

function AssistantTurnView({
  turn,
  agentLabel,
}: {
  turn: AssistantConversationTurn<TaskSessionStepItem>;
  agentLabel: string;
}) {
  const [stepsOpen, setStepsOpen] = React.useState(turn.errors.length > 0 && !turn.replyText);

  return (
    <div className="flex items-start gap-3">
      <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full border border-border/80 bg-muted/50 text-foreground">
        <Bot className="size-3.5" />
      </div>

      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
          <span className="font-medium text-foreground">{agentLabel}</span>
          {turn.ts ? <span className="font-mono">{turn.ts.slice(11, 19)}</span> : null}
          {turn.isActive ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-sky-500/10 px-2 py-0.5 text-[10px] text-sky-600 dark:text-sky-400">
              <Loader2 className="size-2.5 animate-spin" /> 执行中
            </span>
          ) : null}
        </div>

        {/* Collapsible Thinking & Tool Execution Drawer (Pojun style) */}
        {turn.processSteps.length > 0 ? (
          <div className="overflow-hidden rounded-xl border border-border/70 bg-muted/20">
            <button
              type="button"
              onClick={() => setStepsOpen((v) => !v)}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-muted-foreground transition-colors hover:bg-muted/40 hover:text-foreground"
            >
              {stepsOpen ? (
                <ChevronDown className="size-3.5 shrink-0" />
              ) : (
                <ChevronRight className="size-3.5 shrink-0" />
              )}
              <Sparkles className="size-3.5 shrink-0 text-sky-500" />
              <span className="min-w-0 flex-1 truncate font-medium">
                {turn.summaryText || `思考与工具调用（${turn.processSteps.length} 步）`}
              </span>
              {turn.errors.length > 0 ? (
                <Badge variant="outline" className="border-destructive/40 px-1.5 py-0 text-[10px] text-destructive">
                  {turn.errors.length} 异常
                </Badge>
              ) : null}
              <span className="shrink-0 text-[11px] opacity-70">{stepsOpen ? "收起" : "展开"}</span>
            </button>
            {stepsOpen ? (
              <div className="space-y-1.5 border-t border-border/60 p-2.5">
                {turn.processSteps.map((st) => (
                  <ProcessStepDetailRow key={st.id} step={st} />
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Natural-Language Conversational Reply */}
        {turn.replyText ? (
          <div className="rounded-2xl border border-border/70 bg-card px-4 py-3 text-sm shadow-2xs">
            <RichMarkdown content={turn.replyText} />
          </div>
        ) : null}

        {/* Embedded Verified/Submitted Finding Cards */}
        {turn.findings.map((f) => (
          <div
            key={f.id}
            className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 px-4 py-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-medium text-sm text-foreground">
                <Bug className="size-4 text-emerald-600 dark:text-emerald-400" />
                <span>{f.title}</span>
              </div>
              {f.finding_id ? (
                <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" asChild>
                  <Link href={`/function/findings/detail?id=${encodeURIComponent(f.finding_id)}`}>
                    查看血缘与报告 <ExternalLink className="ml-1 size-3" />
                  </Link>
                </Button>
              ) : null}
            </div>
            {f.summary ? <p className="mt-1 font-mono text-[11px] text-muted-foreground">{f.summary}</p> : null}
            {f.detail ? (
              <p className="mt-1.5 line-clamp-3 whitespace-pre-wrap text-muted-foreground leading-relaxed">{f.detail}</p>
            ) : null}
          </div>
        ))}
      </div>
    </div>
  );
}

const QUICK_PROMPTS_WORKER = [
  "怎么样了？汇报当前进展",
  "优先验证越权与未授权接口",
  "汇总目前已探测到的敏感路径",
];

const QUICK_PROMPTS_GLOBAL = [
  "汇总当前任务的整体进展与重点突破",
  "优先排查高危越权与未授权漏洞",
  "梳理已发现的漏洞线索与待补齐证据",
];

export function TaskSessionsTab({
  taskId,
  initialSessionKey,
  onOverviewLoaded,
}: {
  taskId: string;
  initialSessionKey?: string;
  onOverviewLoaded?: (ov: TaskSessionsOverviewResponse) => void;
}) {
  const [overview, setOverview] = React.useState<TaskSessionsOverviewResponse | null>(null);
  const [selectedKey, setSelectedKey] = React.useState<string>(initialSessionKey || "lead");
  const [detail, setDetail] = React.useState<TaskSessionDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);

  // Left-rail filter controls for fast navigation with 50-500+ assets
  const [workerSearch, setWorkerSearch] = React.useState("");
  const [workerFilter, setWorkerFilter] = React.useState<"all" | "running" | "findings" | "done">("all");

  // Lead Chat Session State
  const [leadActivities, setLeadActivities] = React.useState<ChatActivityItem[]>([]);
  const [leadRunning, setLeadRunning] = React.useState(false);

  // Composer & Side Question
  const [composerText, setComposerText] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [sideQ, setSideQ] = React.useState("");
  const [sideAns, setSideAns] = React.useState("");
  const [sideLoading, setSideLoading] = React.useState(false);

  // Smart auto-scroll
  const scrollContainerRef = React.useRef<HTMLDivElement | null>(null);
  const stickToBottomRef = React.useRef(true);

  React.useEffect(() => {
    if (initialSessionKey) setSelectedKey(initialSessionKey);
  }, [initialSessionKey]);

  const loadOverview = React.useCallback(async () => {
    try {
      const ov = await riddleApi.listTaskSessions(taskId);
      setOverview(ov);
      onOverviewLoaded?.(ov);
    } catch {}
  }, [taskId, onOverviewLoaded]);

  const isTaskRunning = overview?.task_status === "running";

  React.useEffect(() => {
    void loadOverview();
    const intervalMs = isTaskRunning ? 8000 : 20000;
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void loadOverview();
    }, intervalMs);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void loadOverview();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [loadOverview, isTaskRunning]);

  const loadDetail = React.useCallback(
    async (quiet = false) => {
      if (!taskId || !selectedKey) return;
      if (!quiet) setLoadingDetail(true);
      try {
        const d = await riddleApi.getTaskSessionDetail(taskId, selectedKey, 200);
        setDetail(d);
        if (d.mode === "chat" && d.conversation_id) {
          const msgRes = await riddleApi.listChatMessages(d.conversation_id, { limit: 120 });
          setLeadActivities(msgRes.items ?? []);
          setLeadRunning(Boolean(msgRes.running));
        }
      } catch {
      } finally {
        if (!quiet) setLoadingDetail(false);
      }
    },
    [taskId, selectedKey],
  );

  const selectedSessionStatus = React.useMemo(() => {
    const all = [...(overview?.sessions ?? []), ...(overview?.workers ?? [])];
    return all.find((s) => s.key === selectedKey)?.status ?? (isTaskRunning ? "running" : "idle");
  }, [overview, selectedKey, isTaskRunning]);

  const selectedIsRunning = selectedSessionStatus === "running" || (selectedKey === "lead" && leadRunning);

  React.useEffect(() => {
    stickToBottomRef.current = true;
    void loadDetail(false);
    const intervalMs = selectedIsRunning ? 4000 : 12000;
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void loadDetail(true);
    }, intervalMs);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void loadDetail(true);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [loadDetail, selectedIsRunning]);

  const turns = React.useMemo(
    () => groupStepsIntoTurns(detail?.steps ?? [], selectedIsRunning),
    [detail?.steps, selectedIsRunning],
  );

  React.useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el || !stickToBottomRef.current) return;
    el.scrollTop = el.scrollHeight;
  }, [turns.length, leadActivities.length, selectedKey, sending]);

  const handleScroll = () => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
    stickToBottomRef.current = dist < 120;
  };

  const handleSend = async (presetText?: string) => {
    const msg = (presetText ?? composerText).trim();
    if (!msg || sending) return;
    setSending(true);
    stickToBottomRef.current = true;
    try {
      if (selectedKey === "lead" && detail?.conversation_id) {
        const taskCtxPrefix = overview
          ? `[关联任务 #${taskId.slice(0, 8)}「${overview.task_name}」状态:${overview.task_status}] `
          : "";
        await riddleApi.sendChatMessage(detail.conversation_id, {
          message: presetText ? `${taskCtxPrefix}${msg}` : msg,
        });
        setComposerText("");
        setLeadRunning(true);
        await loadDetail(true);
      } else {
        const res = await riddleApi.steerTaskSession(taskId, {
          session_key: selectedKey,
          message: msg,
        });
        setComposerText("");
        // Instant optimistic append so user sees both their message and the reply immediately!
        if (res.user_step || res.reply_step) {
          setDetail((prev) => {
            if (!prev) return prev;
            const nextSteps = [...(prev.steps ?? [])];
            const existingIds = new Set(nextSteps.map((s) => s.id));
            if (res.user_step && !existingIds.has(res.user_step.id)) {
              nextSteps.push(res.user_step);
            }
            if (res.reply_step && !existingIds.has(res.reply_step.id)) {
              nextSteps.push(res.reply_step);
            }
            return { ...prev, steps: nextSteps };
          });
        }
        toast.success(res.message);
        void loadOverview();
      }
    } catch (err) {
      toast.error(`发送失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSending(false);
    }
  };

  const handleAskSideQuestion = async () => {
    if (!sideQ.trim() || !overview?.lead_conversation_id) return;
    setSideLoading(true);
    setSideAns("");
    try {
      const res = await riddleApi.askChatSideQuestion(overview.lead_conversation_id, sideQ.trim());
      setSideAns(res.answer || "（无返回内容）");
    } catch (err) {
      setSideAns(`查询失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSideLoading(false);
    }
  };

  const leadSessions = (overview?.sessions ?? []).filter((s) => s.group === "lead");
  const plannerSessions = (overview?.sessions ?? []).filter((s) => s.group === "planner");
  const auditSessions = (overview?.sessions ?? []).filter((s) => s.group === "audit");
  const allWorkers = overview?.workers ?? [];
  const filteredWorkers = React.useMemo(() => {
    const q = workerSearch.trim().toLowerCase();
    return allWorkers.filter((w) => {
      if (workerFilter === "running" && w.status !== "running") return false;
      if (workerFilter === "findings" && !(w.findings_count && w.findings_count > 0)) return false;
      if (workerFilter === "done" && w.status !== "done") return false;
      if (!q) return true;
      return (
        w.title.toLowerCase().includes(q) ||
        (w.subtitle || "").toLowerCase().includes(q) ||
        `#${w.index ?? ""}`.includes(q)
      );
    });
  }, [allWorkers, workerSearch, workerFilter]);

  const tok = overview?.token_usage;
  const activeAgentLabel =
    selectedKey === "planner"
      ? "规划 Planner"
      : selectedKey === "reverse"
        ? "逆向测绘流水线"
        : selectedKey === "audit"
          ? "系统审计"
          : detail?.title || "目标 Worker";

  const renderNavRow = (item: TaskSessionNavItem) => {
    const active = selectedKey === item.key;
    return (
      <button
        key={item.key}
        type="button"
        onClick={() => setSelectedKey(item.key)}
        className={cn(
          "flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition-colors",
          active ? "bg-accent font-medium text-accent-foreground" : "hover:bg-muted/60",
        )}
      >
        <SessionStatusIcon status={item.status} />
        {item.index ? <span className="font-mono text-[10px] text-muted-foreground">#{item.index}</span> : null}
        <span className="min-w-0 flex-1 truncate" title={item.subtitle || item.title}>
          {item.title}
        </span>
        {item.status === "running" && item.group === "workers" ? (
          <Badge variant="outline" className="border-sky-500/40 bg-sky-500/10 px-1.5 py-0 text-[10px] text-sky-600">
            实时
          </Badge>
        ) : item.findings_count ? (
          <Badge variant="secondary" className="px-1.5 py-0 text-[10px] text-emerald-600">
            {item.findings_count} 洞
          </Badge>
        ) : null}
      </button>
    );
  };

  const quickPrompts = selectedKey.startsWith("worker:") ? QUICK_PROMPTS_WORKER : QUICK_PROMPTS_GLOBAL;

  return (
    <div className="grid min-h-[640px] grid-cols-1 gap-4 lg:grid-cols-[280px_1fr]">
      {/* Left Rail: Multi-Agent Session Directory with Search & Status Filters */}
      <Card className="flex flex-col gap-0 overflow-hidden py-0">
        <div className="space-y-2 border-b px-3.5 py-3">
          <div className="flex items-center justify-between">
            <span className="font-medium text-xs">会话列表</span>
            <span className="font-mono text-[10px] text-muted-foreground">
              {overview?.total_workers ?? allWorkers.length} 资产
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
              入 {fmtTokens(tok?.prompt_tokens ?? 0)}
            </span>
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
              缓 {fmtTokens(tok?.cache_hit_tokens ?? 0)}
            </span>
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
              出 {fmtTokens(tok?.completion_tokens ?? 0)}
            </span>
          </div>
        </div>

        <ScrollArea className="h-[560px] flex-1">
          <div className="space-y-3 p-2.5">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 px-2 text-[11px] text-muted-foreground">
                <Bot className="size-3" /> 主 Agent
              </div>
              {leadSessions.map(renderNavRow)}
            </div>

            <div className="space-y-1">
              <div className="flex items-center gap-1.5 px-2 text-[11px] text-muted-foreground">
                <Compass className="size-3" /> 规划与前置流水线
              </div>
              {plannerSessions.map(renderNavRow)}
            </div>

            <div className="space-y-1">
              <div className="flex items-center gap-1.5 px-2 text-[11px] text-muted-foreground">
                <History className="size-3" /> 系统审计
              </div>
              {auditSessions.map(renderNavRow)}
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between px-2 text-[11px] text-muted-foreground">
                <span className="flex items-center gap-1.5">
                  <Radio className="size-3" /> Workers
                </span>
                <span className="font-mono">
                  {filteredWorkers.length}/{allWorkers.length}
                </span>
              </div>

              {allWorkers.length > 0 ? (
                <div className="space-y-1.5 px-1">
                  <div className="relative">
                    <Search className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      className="h-7 bg-muted/25 pl-6 text-[11px]"
                      placeholder="搜域名 / URL / #编号"
                      value={workerSearch}
                      onChange={(e) => setWorkerSearch(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {(
                      [
                        ["all", "全部"],
                        ["running", "运行"],
                        ["findings", "有洞"],
                        ["done", "完成"],
                      ] as const
                    ).map(([k, lbl]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setWorkerFilter(k)}
                        className={cn(
                          "rounded-md px-1.5 py-0.5 text-[10px] transition-colors",
                          workerFilter === k
                            ? "bg-foreground text-background"
                            : "bg-muted/60 text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}

              {filteredWorkers.length === 0 ? (
                <p className="px-2 py-3 text-[11px] text-muted-foreground">
                  {allWorkers.length === 0 ? "等待分配目标 Worker…" : "无匹配目标"}
                </p>
              ) : (
                filteredWorkers.map(renderNavRow)
              )}
            </div>
          </div>
        </ScrollArea>
      </Card>

      {/* Right Pane: Pojun-Style Conversational Chat Workspace */}
      <Card className="flex min-h-[640px] flex-col gap-0 overflow-hidden py-0">
        {/* Session Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <SessionStatusIcon status={selectedSessionStatus} />
            <div className="min-w-0">
              <div className="truncate font-semibold text-sm">{detail?.title || "加载会话…"}</div>
              {detail?.subtitle ? (
                <div className="truncate font-mono text-[11px] text-muted-foreground">{detail.subtitle}</div>
              ) : null}
            </div>
            <Popover>
              <PopoverTrigger asChild>
                <Button size="sm" variant="outline" className="ml-1 h-7 px-2 text-xs">
                  <HelpCircle className="mr-1 size-3.5" /> 旁路提问
                </Button>
              </PopoverTrigger>
              <PopoverContent align="start" className="w-96 space-y-2.5 p-3.5">
                <div className="font-medium text-xs">不中断当前执行，旁路快速提问</div>
                <div className="flex gap-1.5">
                  <Input
                    className="h-8 text-xs"
                    placeholder="如：这个目标目前扫出了哪些敏感路径？"
                    value={sideQ}
                    onChange={(e) => setSideQ(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleAskSideQuestion();
                    }}
                  />
                  <Button size="sm" className="h-8" disabled={sideLoading} onClick={() => void handleAskSideQuestion()}>
                    提问
                  </Button>
                </div>
                {sideLoading ? (
                  <p className="text-muted-foreground text-xs">正在研判回答…</p>
                ) : sideAns ? (
                  <div className="max-h-56 overflow-y-auto rounded border bg-muted/20 p-2.5 text-xs">
                    <RichMarkdown content={sideAns} />
                  </div>
                ) : null}
              </PopoverContent>
            </Popover>

            {overview?.model_info?.current_model ? (
              <Badge variant="secondary" className="font-mono font-normal text-[11px]">
                {overview.model_info.current_model}
              </Badge>
            ) : null}
          </div>

          <div className="flex items-center gap-2 text-muted-foreground text-xs">
            {selectedKey === "planner" ? (
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                onClick={async () => {
                  try {
                    const r = await riddleApi.triggerTaskPlanner(taskId);
                    toast.success(`已触发重规划（新派 ${r.added} 条意图）`);
                    await Promise.all([loadOverview(), loadDetail(true)]);
                  } catch (err) {
                    toast.error(`触发失败：${err instanceof Error ? err.message : String(err)}`);
                  }
                }}
              >
                触发重规划
              </Button>
            ) : null}
          </div>
        </div>

        {/* Inline High-Risk Command Intercept Approval Banner */}
        {overview?.pending_intercepts && overview.pending_intercepts.length > 0 ? (
          <div className="border-b px-4 py-2.5">
            <InlineInterceptBar items={overview.pending_intercepts} onDecided={loadOverview} />
          </div>
        ) : null}

        {/* Pojun-Style Conversational Transcript Body */}
        <div
          ref={scrollContainerRef}
          onScroll={handleScroll}
          className="min-h-0 flex-1 overflow-y-auto px-4 py-5 md:px-6"
        >
          {loadingDetail && !detail ? (
            <div className="flex h-full items-center justify-center gap-2 text-muted-foreground text-xs">
              <Loader2 className="size-4 animate-spin" /> 正在加载对话…
            </div>
          ) : selectedKey === "lead" ? (
            leadActivities.length === 0 ? (
              <div className="mx-auto flex h-full max-w-xl flex-col items-center justify-center gap-3 text-center">
                <div className="flex size-11 items-center justify-center rounded-2xl border bg-muted/40">
                  <Bot className="size-5 text-foreground" />
                </div>
                <div className="space-y-1">
                  <p className="font-semibold text-sm">主 Agent 任务协同工作台</p>
                  <p className="text-muted-foreground text-xs">
                    像聊天一样与主控对话，实时询问进度、复盘资产发现，或下达高优战术指令。
                  </p>
                </div>
                <div className="flex flex-wrap justify-center gap-2 pt-1">
                  {QUICK_PROMPTS_GLOBAL.map((prompt) => (
                    <Button
                      key={prompt}
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => void handleSend(prompt)}
                    >
                      {prompt}
                    </Button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="mx-auto max-w-4xl">
                <ChatTranscript convId={detail?.conversation_id || ""} items={leadActivities} running={leadRunning} />
              </div>
            )
          ) : turns.length === 0 ? (
            <div className="mx-auto flex h-full max-w-lg flex-col items-center justify-center gap-3 text-center">
              <div className="flex size-10 items-center justify-center rounded-2xl border bg-muted/40">
                <Bot className="size-5 text-muted-foreground" />
              </div>
              <div className="space-y-1">
                <p className="font-medium text-sm">暂无对话记录</p>
                <p className="text-muted-foreground text-xs">
                  启动任务或在下方直接提问/下达指令，系统将立即回复并把执行步骤折叠归档。
                </p>
              </div>
              <div className="flex flex-wrap justify-center gap-2 pt-1">
                {quickPrompts.map((prompt) => (
                  <Button
                    key={prompt}
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    onClick={() => void handleSend(prompt)}
                  >
                    {prompt}
                  </Button>
                ))}
              </div>
            </div>
          ) : (
            <div className="mx-auto max-w-4xl space-y-5">
              {turns.map((turn) =>
                turn.kind === "user" ? (
                  <div key={turn.id} className="flex justify-end">
                    <div className="max-w-[78%] rounded-2xl rounded-tr-sm bg-foreground px-4 py-2.5 text-background text-sm leading-relaxed shadow-xs">
                      <div className="whitespace-pre-wrap">{turn.text}</div>
                      {turn.ts ? (
                        <div className="mt-1 text-right font-mono text-[10px] opacity-65">
                          {turn.ts.slice(11, 19)}
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : (
                  <AssistantTurnView key={turn.id} turn={turn} agentLabel={activeAgentLabel} />
                ),
              )}

              {sending ? (
                <div className="flex items-center gap-2.5 pl-1 text-muted-foreground text-xs">
                  <Loader2 className="size-3.5 animate-spin text-sky-500" />
                  <span>正在研判并生成实时回复…</span>
                </div>
              ) : selectedIsRunning ? (
                <div className="flex items-center gap-2.5 pl-1 text-muted-foreground text-xs">
                  <span className="size-2 animate-pulse rounded-full bg-sky-500" />
                  <span>智能体执行中，新步骤将自动折叠汇总到这里…</span>
                </div>
              ) : null}
            </div>
          )}
        </div>

        {/* Clean Sticky Bottom Composer */}
        <div className="space-y-2 border-t bg-background/95 p-3">
          {selectedKey !== "lead" && turns.length > 0 ? (
            <div className="mx-auto flex max-w-4xl flex-wrap gap-1.5">
              {quickPrompts.map((p) => (
                <button
                  key={p}
                  type="button"
                  disabled={sending}
                  onClick={() => void handleSend(p)}
                  className="rounded-full border border-border/70 bg-muted/30 px-2.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:opacity-50"
                >
                  {p}
                </button>
              ))}
            </div>
          ) : null}

          <div className="mx-auto flex max-w-4xl items-end gap-2 rounded-2xl border bg-muted/20 px-3.5 py-2.5 focus-within:border-foreground/30">
            <Textarea
              rows={2}
              className="min-h-[42px] flex-1 resize-none border-0 bg-transparent p-0 text-sm shadow-none focus-visible:ring-0"
              placeholder={
                selectedKey === "lead"
                  ? "给主 Agent 发消息，询问进度或下达战术指令（Enter 发送）…"
                  : selectedKey.startsWith("worker:")
                    ? "向该 Worker 提问进展或注入实时指令（立即回复，Enter 发送）…"
                    : "询问全局态势或注入高优探索意图（立即回复，Enter 发送）…"
              }
              value={composerText}
              onChange={(e) => setComposerText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void handleSend();
                }
              }}
            />
            <Button
              size="icon"
              className="size-8 shrink-0 rounded-xl"
              disabled={sending || !composerText.trim()}
              onClick={() => void handleSend()}
              title="发送"
            >
              {sending ? <Loader2 className="size-4 animate-spin" /> : <ArrowUp className="size-4" />}
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
