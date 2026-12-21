"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUp, ExternalLink, Loader2, Sparkles, Square } from "lucide-react";
import { toast } from "sonner";

import { RichMarkdown } from "@/app/(main)/chat/_components/chat-transcript";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type ChatActivityItem } from "@/lib/riddle-api";

const QUICK_PROMPTS = [
  "概括当前所有运行中任务的进度、异常与待处理审批",
  "列出最近已复核的高危/严重漏洞并建议下一步处理",
  "帮我配置一个评估任务（告诉我目标即可开始）",
];

interface GlobalAiDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function GlobalAiDrawer({ open, onOpenChange }: GlobalAiDrawerProps) {
  const [convId, setConvId] = React.useState("");
  const [messages, setMessages] = React.useState<ChatActivityItem[]>([]);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const endRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "i") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onOpenChange]);

  const ensureConversation = React.useCallback(async () => {
    if (convId) return convId;
    const list = await riddleApi.listChatConversations();
    const existing = (list.conversations ?? []).find((c) => c.title === "[全局快问] Riddle 1.0");
    if (existing) {
      setConvId(existing.id);
      return existing.id;
    }
    const created = await riddleApi.createChatConversation({
      agent_key: "superagent",
      title: "[全局快问] Riddle 1.0",
    });
    setConvId(created.id);
    return created.id;
  }, [convId]);

  const loadMessages = React.useCallback(async (cid: string) => {
    try {
      const res = await riddleApi.listChatMessages(cid, { limit: 80 });
      setMessages(res.items ?? []);
      setRunning(Boolean(res.running));
    } catch {
      // ignore transient error
    }
  }, []);

  React.useEffect(() => {
    if (!open) return;
    let alive = true;
    void (async () => {
      try {
        const cid = await ensureConversation();
        if (alive) await loadMessages(cid);
      } catch (e) {
        toast.error(`AI 助手初始化失败：${e instanceof Error ? e.message : String(e)}`);
      }
    })();
    return () => {
      alive = false;
    };
  }, [open, ensureConversation, loadMessages]);

  React.useEffect(() => {
    if (!open || !convId || !running) return;
    const t = setInterval(() => void loadMessages(convId), 1400);
    return () => clearInterval(t);
  }, [open, convId, running, loadMessages]);

  React.useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, running]);

  const send = async (preset?: string) => {
    const text = (preset ?? input).trim();
    if (!text || sending || running) return;
    setSending(true);
    try {
      const cid = await ensureConversation();
      await riddleApi.sendChatMessage(cid, { message: text });
      if (!preset) setInput("");
      setRunning(true);
      await loadMessages(cid);
    } catch (e) {
      toast.error(`发送失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSending(false);
    }
  };

  const stop = async () => {
    if (!convId) return;
    try {
      await riddleApi.stopChatConversation(convId);
      setRunning(false);
    } catch {
      // noop
    }
  };

  const visible = messages.filter((m) =>
    ["user", "assistant", "error", "stopped"].includes(m.kind),
  );

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="flex w-full flex-col gap-0 p-0 sm:max-w-[460px]">
        <SheetHeader className="border-b border-border/70 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 pr-6">
            <SheetTitle className="flex items-center gap-2 text-sm font-semibold">
              <span className="flex size-6 items-center justify-center rounded-md bg-primary/12 text-primary">
                <Sparkles className="size-3.5" />
              </span>
              Riddle 1.0 AI 指挥官
              <kbd className="rounded border border-border/70 bg-muted px-1 py-0 font-mono font-normal text-[10px] text-muted-foreground">
                ⌘I
              </kbd>
            </SheetTitle>
            <Button variant="ghost" size="sm" className="h-7 gap-1 px-2 text-xs" asChild>
              <Link href="/chat" onClick={() => onOpenChange(false)}>
                完整窗口 <ExternalLink className="size-3" />
              </Link>
            </Button>
          </div>
          <SheetDescription className="text-xs">随时唤起：查询态势、干预任务或自然语言编排操作。</SheetDescription>
        </SheetHeader>

        <ScrollArea className="min-h-0 flex-1 px-4 py-3">
          {visible.length === 0 ? (
            <div className="space-y-2 py-4">
              <p className="text-muted-foreground text-xs">快捷指令：</p>
              {QUICK_PROMPTS.map((q) => (
                <button
                  key={q}
                  type="button"
                  onClick={() => void send(q)}
                  className="block w-full rounded-lg border border-border/70 bg-muted/20 px-3 py-2 text-left text-xs transition-colors hover:border-primary/40 hover:bg-muted/50"
                >
                  {q}
                </button>
              ))}
            </div>
          ) : (
            <div className="space-y-3">
              {visible.map((m) => (
                <div
                  key={m.id}
                  className={
                    m.kind === "user"
                      ? "ml-auto max-w-[85%] rounded-2xl rounded-tr-sm bg-primary px-3.5 py-2 text-primary-foreground text-xs leading-relaxed"
                      : m.kind === "error"
                        ? "rounded-xl border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs"
                        : "rounded-xl border border-border/60 bg-muted/30 px-3 py-2.5 text-xs leading-relaxed"
                  }
                >
                  {m.kind === "assistant" ? <RichMarkdown content={m.text || m.detail || ""} /> : m.text}
                </div>
              ))}
              {running ? (
                <div className="flex items-center gap-2 text-muted-foreground text-xs">
                  <Loader2 className="size-3.5 animate-spin" />
                  正在执行与分析…
                </div>
              ) : null}
              <div ref={endRef} />
            </div>
          )}
        </ScrollArea>

        <div className="border-t border-border/70 p-3">
          <div className="relative rounded-xl border border-border bg-background p-2 focus-within:border-primary/50">
            <Textarea
              rows={2}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="输入指令或问题（Enter 发送，Shift+Enter 换行）…"
              className="min-h-[44px] resize-none border-0 bg-transparent p-1 pr-10 text-xs shadow-none focus-visible:ring-0"
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void send();
                }
              }}
            />
            {running ? (
              <Button
                type="button"
                size="icon"
                variant="destructive"
                className="absolute right-2 bottom-2 size-7 rounded-lg"
                onClick={() => void stop()}
                title="停止生成"
              >
                <Square className="size-3" />
              </Button>
            ) : (
              <Button
                type="button"
                size="icon"
                className="absolute right-2 bottom-2 size-7 rounded-lg"
                disabled={sending || !input.trim()}
                onClick={() => void send()}
                title="发送"
              >
                {sending ? <Loader2 className="size-3.5 animate-spin" /> : <ArrowUp className="size-3.5" />}
              </Button>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
