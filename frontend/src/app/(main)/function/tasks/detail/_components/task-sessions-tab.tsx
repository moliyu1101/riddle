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
  return <Clock className="size-3.5 shrink-0 text-muted-foreground" />;
}

function StepRow({ step }: { step: TaskSessionStepItem }) {
  const defaultOpen = step.step_type === "finding" || step.step_type === "directive" || step.step_type === "error";
  const [open, setOpen] = React.useState(defaultOpen);
  const hasDetail = Boolean(step.detail && step.detail.trim() && step.detail.trim() !== step.title.trim());

  if (step.step_type === "directive") {
    return (
      <div className="flex justify-end py-1">
        <div className="max-w-[78%] rounded-2xl bg-foreground px-3.5 py-2 text-background text-xs leading-relaxed">
          <div>{step.detail || step.summary}</div>
          <div className="mt-1 text-right text-[10px] opacity-70">{step.ts?.slice(11, 19)}</div>
        </div>
      </div>
    );
  }

  if (step.step_type === "finding") {
    return (
      <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-medium text-sm">
            <Bug className="size-4 text-emerald-600 dark:text-emerald-400" />
            <span>{step.title}</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] text-muted-foreground">{step.ts?.slice(11, 19)}</span>
            {step.finding_id ? (
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" asChild>
                <Link href={`/function/findings/detail?id=${encodeURIComponent(step.finding_id)}`}>
                  查看血缘与报告 <ExternalLink className="ml-1 size-3" />
                </Link>
              </Button>
            ) : null}
          </div>
        </div>
        {step.summary ? <p className="mt-1 font-mono text-muted-foreground">{step.summary}</p> : null}
        {step.detail ? (
          <p className="mt-2 line-clamp-4 whitespace-pre-wrap text-muted-foreground leading-relaxed">{step.detail}</p>
        ) : null}
      </div>
    );
  }

  if (step.step_type === "thought") {
    return (
      <div className="rounded-xl border bg-muted/25 px-3.5 py-2.5 text-xs">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="flex w-full items-center gap-2 text-left"
        >
          {open ? (
            <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
          )}
          <Brain className="size-3.5 shrink-0 text-violet-500" />
          <span className="font-medium text-muted-foreground">{step.title}</span>
          {step.round ? (
            <Badge variant="outline" className="px-1.5 py-0 font-mono text-[10px]">
              R{step.round}
            </Badge>
          ) : null}
          <span className="ml-auto font-mono text-[10px] text-muted-foreground">{step.ts?.slice(11, 19)}</span>
        </button>
        <div className={cn("mt-1.5 pl-5 text-foreground leading-relaxed", !open && "line-clamp-2")}>
          {step.detail || step.summary}
        </div>
      </div>
    );
  }

  // Tool Use / Milestone / Error
  return (
    <div
      className={cn(
        "rounded-lg border text-xs transition-colors",
        step.step_type === "error" ? "border-destructive/40 bg-destructive/5" : "bg-card",
      )}
    >
      <button
        type="button"
        onClick={() => hasDetail && setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-muted/40"
      >
        {hasDetail ? (
          open ? (
            <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
          )
        ) : (
          <span className="w-3.5 shrink-0" />
        )}
        {step.step_type === "tool_use" ? (
          <Wrench className="size-3.5 shrink-0 text-sky-500" />
        ) : step.step_type === "error" ? (
          <AlertCircle className="size-3.5 shrink-0 text-destructive" />
        ) : (
          <Sparkles className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        <Badge variant="secondary" className="shrink-0 px-1.5 py-0 font-mono text-[10px]">
          {step.agent}
        </Badge>
        <code className="min-w-0 flex-1 truncate font-mono text-xs">{step.title}</code>
        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{step.ts?.slice(11, 19)}</span>
      </button>
      {open && hasDetail ? (
        <div className="border-t bg-muted/20 px-3 py-2.5">
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted-foreground leading-5">
            {step.detail}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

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

  // Lead Chat Session State
  const [leadActivities, setLeadActivities] = React.useState<ChatActivityItem[]>([]);
  const [leadRunning, setLeadRunning] = React.useState(false);
  const leadCursorRef = React.useRef(0);

  // Composer & Side Question
  const [composerText, setComposerText] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [sideQ, setSideQ] = React.useState("");
  const [sideAns, setSideAns] = React.useState("");
  const [sideLoading, setSideLoading] = React.useState(false);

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

  React.useEffect(() => {
    void loadOverview();
    const timer = setInterval(() => void loadOverview(), 5000);
    return () => clearInterval(timer);
  }, [loadOverview]);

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
          leadCursorRef.current = msgRes.cursor ?? 0;
          setLeadRunning(Boolean(msgRes.running));
        }
      } catch {
      } finally {
        if (!quiet) setLoadingDetail(false);
      }
    },
    [taskId, selectedKey],
  );

  React.useEffect(() => {
    void loadDetail(false);
    const timer = setInterval(() => void loadDetail(true), 3500);
    return () => clearInterval(timer);
  }, [loadDetail]);

  const handleSend = async (presetText?: string) => {
    const msg = (presetText ?? composerText).trim();
    if (!msg || sending) return;
    setSending(true);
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
        toast.success(res.message);
        setComposerText("");
        await Promise.all([loadOverview(), loadDetail(true)]);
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
  const workerSessions = overview?.workers ?? [];
  const tok = overview?.token_usage;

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
            ● 实时
          </Badge>
        ) : item.findings_count ? (
          <Badge variant="secondary" className="px-1.5 py-0 text-[10px] text-emerald-600">
            {item.findings_count} 洞
          </Badge>
        ) : null}
      </button>
    );
  };

  return (
    <div className="grid min-h-[620px] grid-cols-1 gap-4 lg:grid-cols-[272px_1fr]">
      {/* Left Rail: Multi-Agent Session Directory */}
      <Card className="flex flex-col gap-0 overflow-hidden py-0">
        <div className="border-b px-3.5 py-3">
          <div className="font-medium text-xs">会话列表</div>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
            <span>任务总计</span>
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

        <ScrollArea className="h-[550px] flex-1">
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

            <div className="space-y-1">
              <div className="flex items-center justify-between px-2 text-[11px] text-muted-foreground">
                <span className="flex items-center gap-1.5">
                  <Radio className="size-3" /> Workers
                </span>
                <span className="font-mono">{workerSessions.length}</span>
              </div>
              {workerSessions.length === 0 ? (
                <p className="px-2 py-3 text-[11px] text-muted-foreground">等待分配目标 Worker…</p>
              ) : (
                workerSessions.map(renderNavRow)
              )}
            </div>
          </div>
        </ScrollArea>
      </Card>

      {/* Right Pane: Selected Session Stream + Inline Approval + Steer Composer */}
      <Card className="flex min-h-[620px] flex-col gap-0 overflow-hidden py-0">
        {/* Session Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate font-semibold text-sm">{detail?.title || "加载会话…"}</span>
            <Popover>
              <PopoverTrigger asChild>
                <Button size="sm" variant="outline" className="h-7 px-2 text-xs">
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
            <span>可交互</span>
          </div>
        </div>

        {/* Inline High-Risk Command Intercept Approval Banner */}
        {overview?.pending_intercepts && overview.pending_intercepts.length > 0 ? (
          <div className="border-b px-4 py-2.5">
            <InlineInterceptBar items={overview.pending_intercepts} onDecided={loadOverview} />
          </div>
        ) : null}

        {/* Main Transcript Body */}
        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {loadingDetail && !detail ? (
            <div className="flex h-full items-center justify-center text-muted-foreground text-xs">
              正在加载会话轨迹…
            </div>
          ) : selectedKey === "lead" ? (
            leadActivities.length === 0 ? (
              <div className="mx-auto flex h-full max-w-xl flex-col items-center justify-center gap-3 text-center">
                <Bot className="size-8 text-muted-foreground" />
                <div className="space-y-1">
                  <p className="font-medium text-sm">主 Agent 任务协同工作台</p>
                  <p className="text-muted-foreground text-xs">
                    直接与任务主控对话，复盘当前任务发现、查询资产覆盖缺口，或下达高优战术提示。
                  </p>
                </div>
                <div className="flex flex-wrap justify-center gap-2 pt-1">
                  {[
                    "总结当前任务的资产进展与重点突破方向",
                    "梳理本任务已发现的漏洞线索与待补齐证据",
                    "优先针对后台登录与鉴权接口派发越权测试",
                  ].map((prompt) => (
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
              <ChatTranscript convId={detail?.conversation_id || ""} items={leadActivities} running={leadRunning} />
            )
          ) : !detail?.steps?.length ? (
            <div className="flex h-full items-center justify-center text-muted-foreground text-xs">
              当前会话暂无执行步骤记录；启动任务或在下方发送引导指令后实时刷新。
            </div>
          ) : (
            <div className="space-y-2.5">
              {detail.steps.map((st) => (
                <StepRow key={st.id} step={st} />
              ))}
            </div>
          )}
        </div>

        {/* Clean Bottom Composer */}
        <div className="border-t p-3">
          <div className="flex items-end gap-2 rounded-xl border bg-muted/20 px-3 py-2">
            <Textarea
              rows={2}
              className="min-h-[44px] flex-1 resize-none border-0 bg-transparent p-0 text-xs shadow-none focus-visible:ring-0"
              placeholder={
                selectedKey === "lead"
                  ? "给主 Agent 发消息，复盘进展或注入战术指令（Enter 发送）…"
                  : selectedKey.startsWith("worker:")
                    ? "向该 Worker 注入实时纠偏指令（在跑即时生效 / 已完结自动派生高优复探意图）…"
                    : "注入全局高优探索意图（Enter 发送）…"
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
              className="size-8 shrink-0 rounded-lg"
              disabled={sending || !composerText.trim()}
              onClick={() => void handleSend()}
            >
              {sending ? <Loader2 className="size-4 animate-spin" /> : <ArrowUp className="size-4" />}
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
