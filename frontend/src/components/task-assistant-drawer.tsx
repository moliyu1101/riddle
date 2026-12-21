"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUp, Bot, ExternalLink, Loader2, Sparkles, Square } from "lucide-react";
import { toast } from "sonner";

import { RichMarkdown } from "@/app/(main)/chat/_components/chat-transcript";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type ChatActivityItem } from "@/lib/riddle-api";

const QUICK_INTERVENTIONS = [
  "总结当前任务的进展、在跑 Worker 与卡点",
  "检查当前是否有待人工审批的高危命令或内网侦察",
  "给全部在跑 Worker 注入指令：优先核验越权与高危暴露面",
  "注入一条高优探索意图：复核未授权敏感接口与配置泄露",
];

export function TaskAssistantDrawer({
  taskId,
  taskName,
  taskStatus,
  onTaskMutated,
}: {
  taskId: string;
  taskName?: string;
  taskStatus?: string;
  onTaskMutated?: () => void | Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [convId, setConvId] = React.useState<string>("");
  const [messages, setMessages] = React.useState<ChatActivityItem[]>([]);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const scrollEndRef = React.useRef<HTMLDivElement | null>(null);
  const prevRunningRef = React.useRef(false);

  const convTitle = React.useMemo(() => `[任务介入] ${(taskName || taskId).slice(0, 26)} [${taskId.slice(0, 6)}]`, [taskId, taskName]);

  const ensureConversation = React.useCallback(async (): Promise<string> => {
    if (convId) return convId;
    const list = await riddleApi.listChatConversations();
    const existing = (list.conversations ?? []).find(
      (c) => (c.agent_key === "superagent" || c.agent_key === "commander") && c.title.includes(taskId.slice(0, 6)),
    );
    if (existing) {
      setConvId(existing.id);
      return existing.id;
    }
    const created = await riddleApi.createChatConversation({
      agent_key: "superagent",
      title: convTitle,
    });
    setConvId(created.id);
    return created.id;
  }, [convId, convTitle, taskId]);

  const loadMessages = React.useCallback(async (cid: string) => {
    try {
      const res = await riddleApi.listChatMessages(cid, { limit: 100 });
      setMessages(res.items ?? []);
      const isNowRunning = Boolean(res.running);
      setRunning(isNowRunning);
      if (prevRunningRef.current && !isNowRunning) {
        void onTaskMutated?.();
      }
      prevRunningRef.current = isNowRunning;
    } catch {
      // Ignore transient polling errors
    }
  }, [onTaskMutated]);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void (async () => {
      try {
        const cid = await ensureConversation();
        if (!cancelled) await loadMessages(cid);
      } catch (e) {
        toast.error(`初始化 AI 介入助手失败：${e instanceof Error ? e.message : String(e)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, ensureConversation, loadMessages]);

  React.useEffect(() => {
    if (!open || !convId || !running) return;
    const timer = setInterval(() => void loadMessages(convId), 1500);
    return () => clearInterval(timer);
  }, [open, convId, running, loadMessages]);

  React.useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, running]);

  const handleSend = async (preset?: string) => {
    const text = (preset ?? input).trim();
    if (!text || sending || running) return;
    setSending(true);
    try {
      const cid = await ensureConversation();
      await riddleApi.sendChatMessage(cid, { message: text, task_id: taskId });
      if (!preset) setInput("");
      setRunning(true);
      prevRunningRef.current = true;
      await loadMessages(cid);
    } catch (e) {
      toast.error(`发送失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSending(false);
    }
  };

  const handleStop = async () => {
    if (!convId) return;
    try {
      await riddleApi.stopChatConversation(convId);
      setRunning(false);
    } catch {
      // noop
    }
  };

  const visibleMessages = messages.filter((m) => m.kind === "user" || m.kind === "assistant" || m.kind === "tool" || m.kind === "error" || m.kind === "stopped");

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button
          size="sm"
          className="h-8 gap-1.5 bg-primary/90 text-primary-foreground shadow-sm hover:bg-primary"
        >
          <Sparkles className="size-3.5" />
          <span>AI 随时介入</span>
          {taskStatus === "running" && (
            <span className="ops-pulse-dot text-emerald-300" aria-hidden />
          )}
        </Button>
      </SheetTrigger>
      <SheetContent className="ops-surface flex w-full flex-col gap-0 p-0 sm:max-w-[520px]">
        <SheetHeader className="border-b border-border/70 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 pr-6">
            <SheetTitle className="flex items-center gap-2 text-base">
              <Bot className="size-4 text-primary" />
              <span>Riddle 1.0 Super-Agent · 实时介入</span>
            </SheetTitle>
            <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" asChild>
              <Link href="/chat">
                独立指挥台 <ExternalLink className="ml-1 size-3" />
              </Link>
            </Button>
          </div>
          <SheetDescription className="flex flex-wrap items-center gap-1.5 text-xs">
            <Badge variant="outline" className="font-mono text-[10px]">task:{taskId.slice(0, 8)}</Badge>
            <span className="truncate">{taskName || "当前任务"}</span>
            {taskStatus && <Badge variant="secondary" className="text-[10px]">{taskStatus}</Badge>}
          </SheetDescription>
        </SheetHeader>

        {/* Quick intervention chips */}
        <div className="flex flex-wrap gap-1.5 border-b border-border/60 bg-muted/25 px-4 py-2.5">
          {QUICK_INTERVENTIONS.map((prompt) => (
            <button
              key={prompt}
              type="button"
              disabled={running || sending}
              onClick={() => void handleSend(prompt)}
              className="rounded-full border border-border/80 bg-background/80 px-2.5 py-1 text-[11px] text-muted-foreground transition-colors hover:border-primary/50 hover:text-foreground disabled:opacity-50"
            >
              {prompt}
            </button>
          ))}
        </div>

        <ScrollArea className="min-h-0 flex-1 px-4 py-3">
          <div className="space-y-3">
            {visibleMessages.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2 py-14 text-center text-muted-foreground text-xs">
                <Sparkles className="size-7 text-primary/60" />
                <p>可直接对当前任务下达自然语言指令：查进展、注入 Worker 指令、追加高优意图、修改并发/护栏或批复审批。</p>
              </div>
            ) : (
              visibleMessages.map((m) => {
                if (m.kind === "user") {
                  return (
                    <div key={m.id} className="flex justify-end">
                      <div className="max-w-[85%] rounded-2xl rounded-tr-sm bg-primary px-3.5 py-2 text-primary-foreground text-xs leading-relaxed">
                        {m.text}
                      </div>
                    </div>
                  );
                }
                if (m.kind === "tool") {
                  return (
                    <div key={m.id} className="rounded-lg border border-border/70 bg-muted/40 px-2.5 py-1.5 font-mono text-[10px] text-muted-foreground">
                      <span className="font-semibold text-primary">工具执行</span> · {m.tool_name || "tool"}：{m.text.slice(0, 120)}
                    </div>
                  );
                }
                if (m.kind === "error" || m.kind === "stopped") {
                  return (
                    <div key={m.id} className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs">
                      {m.text}
                    </div>
                  );
                }
                return (
                  <div key={m.id} className="rounded-2xl rounded-tl-sm border border-border/70 bg-card px-3.5 py-2.5 text-xs leading-relaxed shadow-xs">
                    <RichMarkdown content={m.text} />
                  </div>
                );
              })
            )}
            {running && (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Loader2 className="size-3.5 animate-spin text-primary" />
                <span>作战指挥官正在分析与执行真实操作…</span>
              </div>
            )}
            <div ref={scrollEndRef} />
          </div>
        </ScrollArea>

        <div className="border-t border-border/70 bg-background/80 p-3">
          <div className="flex items-end gap-2">
            <Textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void handleSend();
                }
              }}
              placeholder="输入实时介入指令（Enter 发送，Shift+Enter 换行）…"
              className="min-h-[42px] max-h-28 resize-none text-xs"
            />
            {running ? (
              <Button size="icon" variant="destructive" className="h-9 w-9 shrink-0" onClick={() => void handleStop()}>
                <Square className="size-3.5" />
              </Button>
            ) : (
              <Button size="icon" className="h-9 w-9 shrink-0" disabled={!input.trim() || sending} onClick={() => void handleSend()}>
                {sending ? <Loader2 className="size-3.5 animate-spin" /> : <ArrowUp className="size-4" />}
              </Button>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
