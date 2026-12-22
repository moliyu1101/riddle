"use client";

import * as React from "react";
import Link from "next/link";
import {
  ArrowUp,
  Bot,
  ChevronDown,
  ChevronRight,
  ListChecks,
  Loader2,
  MessageSquare,
  MoreHorizontal,
  PanelLeftClose,
  PanelLeftOpen,
  Paperclip,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Search,
  Settings2,
  Sparkles,
  Square,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { useCreateTaskModal } from "@/components/create-task-provider";
import { InlineInterceptBar } from "@/components/inline-intercept-bar";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { InlineInputRequestCards } from "@/components/riddle/inline-input-request-cards";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  activeMention,
  CHAT_MENTION_KINDS,
  fmtBytes,
  fmtDuration,
  fmtTokens,
  loadChatSendMode,
  mentionSearch,
  mentionToken,
  parseBtwCommand,
  saveChatSendMode,
  shouldSubmitChatKey,
  type ActiveMentionSpan,
  type ChatSendMode,
} from "@/lib/chat-utils";
import {
  riddleApi,
  type ChatActivityItem,
  type ChatAgentInfo,
  type ChatAttachment,
  type ChatConversationItem,
  type ChatMentionItem,
  type ChatModelOption,
  type InterceptItem,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { ChatTranscript, RichMarkdown } from "./_components/chat-transcript";

const HISTORY_PAGE_SIZE = 150;

const STARTER_CARDS = [
  {
    title: "发起自主评估任务",
    prompt: "创建并启动评估任务：目标 https://app.example.com，禁止删库与暴力爆破",
  },
  {
    title: "总览进度与待办",
    prompt: "总结当前运行中的任务进度、待批审批项与已复核漏洞",
  },
  {
    title: "实时介入运行任务",
    prompt: "向当前正在运行的任务下发指令：优先核验越权与敏感接口暴露",
  },
  {
    title: "源码与动态联动审计",
    prompt: "审计我上传的源码并结合目标自动生成动态验证计划",
  },
];

interface SideQuestionEntry {
  id: string;
  question: string;
  answer: string;
  model: string;
  durationMs: number;
  loading?: boolean;
  error?: string;
}

export default function ChatPage() {
  const { openCreateTask } = useCreateTaskModal();
  const [agents, setAgents] = React.useState<ChatAgentInfo[]>([]);
  const [models, setModels] = React.useState<ChatModelOption[]>([]);
  const [llmReady, setLlmReady] = React.useState(true);
  const [convs, setConvs] = React.useState<ChatConversationItem[]>([]);
  const [loadingConvs, setLoadingConvs] = React.useState(true);

  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [draftAgentKey] = React.useState("superagent");
  const [draftModel, setDraftModel] = React.useState("");

  // Left rail UI state
  const [railOpen, setRailOpen] = React.useState(true);
  const [convSearch, setConvSearch] = React.useState("");
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [renamingId, setRenamingId] = React.useState<string | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [pinnedOpen, setPinnedOpen] = React.useState(true);

  // Active thread state
  const [activities, setActivities] = React.useState<ChatActivityItem[]>([]);
  const [taskInputRequests, setTaskInputRequests] = React.useState<import("@/lib/riddle-api").TaskInputRequestItem[]>([]);
  const [cursor, setCursor] = React.useState(0);
  const [hasMore, setHasMore] = React.useState(false);
  const [loadingMessages, setLoadingMessages] = React.useState(false);
  const [loadingEarlier, setLoadingEarlier] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [tokenUsage, setTokenUsage] = React.useState({ input_tokens: 0, output_tokens: 0 });

  // Composer state
  const [input, setInput] = React.useState("");
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const [sendMode, setSendMode] = React.useState<ChatSendMode>("enter");

  // @ Mention state
  const [mentionSpan, setMentionSpan] = React.useState<ActiveMentionSpan | null>(null);
  const [mentionResults, setMentionResults] = React.useState<ChatMentionItem[]>([]);
  const [mentionLoading, setMentionLoading] = React.useState(false);
  const [mentionIdx, setMentionIdx] = React.useState(0);

  // Side question (/btw) state
  const [sideOpen, setSideOpen] = React.useState(false);
  const [sideInput, setSideInput] = React.useState("");
  const [sideBusy, setSideBusy] = React.useState(false);
  const [sideHistoryByConv, setSideHistoryByConv] = React.useState<Record<string, SideQuestionEntry[]>>({});
  const [pendingIntercepts, setPendingIntercepts] = React.useState<InterceptItem[]>([]);

  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const transcriptEndRef = React.useRef<HTMLDivElement | null>(null);
  const cursorRef = React.useRef(0);
  cursorRef.current = cursor;

  const reloadPendingIntercepts = React.useCallback(async () => {
    try {
      const res = await riddleApi.listIntercepts({ status: "pending" });
      setPendingIntercepts(res.items ?? []);
    } catch {}
  }, []);

  React.useEffect(() => {
    void reloadPendingIntercepts();
    const t = setInterval(() => void reloadPendingIntercepts(), 4000);
    return () => clearInterval(t);
  }, [reloadPendingIntercepts]);

  React.useEffect(() => {
    setSendMode(loadChatSendMode());
    const params = new URLSearchParams(window.location.search);
    const cid = params.get("c");
    if (cid) setSelectedId(cid);
  }, []);

  React.useEffect(() => {
    const url = new URL(window.location.href);
    if (selectedId) url.searchParams.set("c", selectedId);
    else url.searchParams.delete("c");
    window.history.replaceState(null, "", url);
  }, [selectedId]);

  const loadMeta = React.useCallback(async () => {
    try {
      const res = await riddleApi.listChatAgents();
      setAgents(res.agents ?? []);
      setModels(res.models ?? []);
      setLlmReady(res.llm_ready !== false);
    } catch {}
  }, []);

  const reloadConvs = React.useCallback(async () => {
    try {
      const res = await riddleApi.listChatConversations();
      setConvs(res.conversations ?? []);
    } catch {} finally {
      setLoadingConvs(false);
    }
  }, []);

  React.useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await reloadConvs();
      if (!disposed) timer = setTimeout(() => void poll(), 3000);
    }
    void poll();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(convs.map((c) => c.id));
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [convs]);

  const selectedConv = React.useMemo(
    () => convs.find((c) => c.id === selectedId) ?? null,
    [convs, selectedId],
  );

  const reloadTaskInputRequests = React.useCallback(async (tid: string) => {
    if (!tid) {
      setTaskInputRequests([]);
      return;
    }
    try {
      const res = await riddleApi.listTaskInputRequests(tid);
      setTaskInputRequests(res.items ?? []);
    } catch {
      setTaskInputRequests([]);
    }
  }, []);

  React.useEffect(() => {
    const tid = selectedConv?.task_id ?? "";
    void reloadTaskInputRequests(tid);
  }, [selectedConv?.task_id, selectedConv?.pending_input_count, reloadTaskInputRequests]);

  // Pull background messages even when running === false if latest_activity_id advanced
  React.useEffect(() => {
    const latestId = Number(selectedConv?.latest_activity_id ?? 0);
    if (!selectedId || running || latestId <= cursorRef.current) return;
    let cancelled = false;
    riddleApi
      .listChatMessages(selectedId, { since: cursorRef.current })
      .then((res) => {
        if (cancelled) return;
        if (res.items && res.items.length > 0) {
          setActivities((prev) => {
            const seen = new Set(prev.map((p) => p.id));
            const merged = [...prev];
            for (const item of res.items) {
              if (!seen.has(item.id)) merged.push(item);
            }
            return merged;
          });
          setCursor(res.cursor);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedId, running, selectedConv?.latest_activity_id]);

  React.useEffect(() => {
    if (!selectedId) {
      setActivities([]);
      setCursor(0);
      setHasMore(false);
      setRunning(false);
      setTokenUsage({ input_tokens: 0, output_tokens: 0 });
      return;
    }
    let cancelled = false;
    setLoadingMessages(true);
    riddleApi
      .listChatMessages(selectedId, { limit: HISTORY_PAGE_SIZE })
      .then((res) => {
        if (cancelled) return;
        setActivities(res.items ?? []);
        setCursor(res.cursor ?? 0);
        setHasMore(Boolean(res.has_more));
        setRunning(Boolean(res.running));
        setTokenUsage(res.token_usage ?? { input_tokens: 0, output_tokens: 0 });
      })
      .catch((err) => {
        if (cancelled) return;
        toast.error(`加载对话记录失败：${err instanceof Error ? err.message : String(err)}`);
      })
      .finally(() => {
        if (!cancelled) setLoadingMessages(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  React.useEffect(() => {
    if (!selectedId || !running) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    async function pollIncremental() {
      if (!selectedId || cancelled) return;
      try {
        const res = await riddleApi.listChatMessages(selectedId, { since: cursorRef.current });
        if (cancelled) return;
        if (res.items && res.items.length > 0) {
          setActivities((prev) => {
            const seen = new Set(prev.map((p) => p.id));
            const merged = [...prev];
            for (const item of res.items) {
              if (!seen.has(item.id)) merged.push(item);
            }
            return merged;
          });
          setCursor(res.cursor);
        }
        setTokenUsage(res.token_usage ?? { input_tokens: 0, output_tokens: 0 });
        setRunning(Boolean(res.running));
        if (!res.running) {
          void reloadConvs();
          return;
        }
      } catch {}
      if (!cancelled) timer = setTimeout(() => void pollIncremental(), 900);
    }
    timer = setTimeout(() => void pollIncremental(), 750);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [selectedId, running, reloadConvs]);

  React.useEffect(() => {
    transcriptEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [activities.length, running]);

  React.useEffect(() => {
    if (!mentionSpan) {
      setMentionResults([]);
      return;
    }
    const parsed = mentionSearch(mentionSpan.query);
    let cancelled = false;
    const timer = window.setTimeout(() => {
      setMentionLoading(true);
      riddleApi
        .searchChatMentions({ kind: parsed.kind || undefined, q: parsed.query, limit: 12 })
        .then((res) => {
          if (!cancelled) {
            setMentionResults(res.items ?? []);
            setMentionIdx(0);
          }
        })
        .catch(() => {
          if (!cancelled) setMentionResults([]);
        })
        .finally(() => {
          if (!cancelled) setMentionLoading(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mentionSpan]);

  const filteredConvs = React.useMemo(() => {
    const q = convSearch.trim().toLowerCase();
    if (!q) return convs;
    return convs.filter((c) => c.title.toLowerCase().includes(q));
  }, [convs, convSearch]);

  const pinnedConvs = React.useMemo(() => filteredConvs.filter((c) => c.pinned), [filteredConvs]);
  const regularConvs = React.useMemo(() => filteredConvs.filter((c) => !c.pinned), [filteredConvs]);

  const ensureConversation = React.useCallback(async (): Promise<string> => {
    if (selectedId) return selectedId;
    const created = await riddleApi.createChatConversation({
      agent_key: draftAgentKey,
      model_override: draftModel,
    });
    setConvs((prev) => [created, ...prev]);
    setSelectedId(created.id);
    return created.id;
  }, [selectedId, draftAgentKey, draftModel]);

  const handleLoadEarlier = async () => {
    if (!selectedId || activities.length === 0 || loadingEarlier) return;
    setLoadingEarlier(true);
    try {
      const oldestId = activities[0].id;
      const res = await riddleApi.listChatMessages(selectedId, {
        before: oldestId,
        limit: HISTORY_PAGE_SIZE,
      });
      setActivities((prev) => [...(res.items ?? []), ...prev]);
      setHasMore(Boolean(res.has_more));
    } catch (err) {
      toast.error(`加载历史消息失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingEarlier(false);
    }
  };

  const handlePickFiles = async (files: File[]) => {
    if (files.length === 0) return;
    setUploading(true);
    try {
      const cid = await ensureConversation();
      const uploaded: ChatAttachment[] = [];
      for (const f of files) {
        uploaded.push(await riddleApi.uploadChatFile(cid, f));
      }
      setAttachments((prev) => [...prev, ...uploaded]);
      toast.success(`已上传 ${uploaded.length} 个附件`);
    } catch (err) {
      toast.error(`上传附件失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploading(false);
    }
  };

  const handleAskSideQuestion = async (questionText: string) => {
    const q = questionText.trim();
    if (!q) return;
    if (!selectedId) {
      toast.info("请先打开或发送一条对话后再使用旁路提问（/btw）");
      return;
    }
    const entryId = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setSideOpen(true);
    setSideBusy(true);
    setSideHistoryByConv((prev) => ({
      ...prev,
      [selectedId]: [
        ...(prev[selectedId] ?? []),
        { id: entryId, question: q, answer: "", model: "", durationMs: 0, loading: true },
      ],
    }));
    try {
      const res = await riddleApi.askChatSideQuestion(selectedId, q);
      setSideHistoryByConv((prev) => ({
        ...prev,
        [selectedId]: (prev[selectedId] ?? []).map((item) =>
          item.id === entryId
            ? { ...item, answer: res.answer, model: res.model, durationMs: res.duration_ms, loading: false }
            : item,
        ),
      }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setSideHistoryByConv((prev) => ({
        ...prev,
        [selectedId]: (prev[selectedId] ?? []).map((item) =>
          item.id === entryId ? { ...item, loading: false, error: msg } : item,
        ),
      }));
      toast.error(`旁路提问失败：${msg}`);
    } finally {
      setSideBusy(false);
    }
  };

  const handleSend = async (overrideMessage?: string) => {
    const text = (overrideMessage ?? input).trim();
    const curAttachments = overrideMessage ? [] : attachments;
    if (!text && curAttachments.length === 0) return;

    const btwQuestion = parseBtwCommand(text);
    if (btwQuestion !== null) {
      if (!btwQuestion) {
        setSideOpen(true);
        return;
      }
      if (!overrideMessage) setInput("");
      await handleAskSideQuestion(btwQuestion);
      return;
    }

    setSending(true);
    setMentionSpan(null);
    try {
      const cid = await ensureConversation();
      const res = await riddleApi.sendChatMessage(cid, {
        message: text,
        attachments: curAttachments,
      });
      if (!overrideMessage) {
        setInput("");
        setAttachments([]);
      }
      setActivities((prev) =>
        prev.some((a) => a.id === res.user_activity.id) ? prev : [...prev, res.user_activity],
      );
      setCursor((prev) => Math.max(prev, res.user_activity.id));
      setRunning(true);
      void reloadConvs();
    } catch (err) {
      toast.error(`发送失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSending(false);
    }
  };

  const handleStop = async () => {
    if (!selectedId) return;
    try {
      await riddleApi.stopChatConversation(selectedId);
      toast.info("已发送停止信号");
    } catch (err) {
      toast.error(`停止失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleTogglePin = async (conv: ChatConversationItem) => {
    try {
      await riddleApi.updateChatConversation(conv.id, { pinned: !conv.pinned });
      void reloadConvs();
    } catch (err) {
      toast.error(`置顶更新失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCommitRename = async (convId: string, nextTitle: string) => {
    const clean = nextTitle.trim();
    setRenamingId(null);
    if (!clean) return;
    try {
      await riddleApi.updateChatConversation(convId, { title: clean });
      void reloadConvs();
    } catch (err) {
      toast.error(`重命名失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleDeleteOne = async (convId: string) => {
    try {
      await riddleApi.deleteChatConversation(convId);
      if (selectedId === convId) setSelectedId(null);
      void reloadConvs();
      toast.success("对话已删除");
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleBulkDelete = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setBulkDeleting(true);
    try {
      const res = await riddleApi.batchDeleteChatConversations(ids);
      const okIds = new Set(res.items.filter((i) => i.ok).map((i) => i.id));
      if (selectedId && okIds.has(selectedId)) setSelectedId(null);
      setSelectedIds(new Set());
      setSelectionMode(false);
      setBulkDeleteOpen(false);
      toast.success(`已批量删除 ${okIds.size} 个对话`);
      void reloadConvs();
    } catch (err) {
      toast.error(`批量删除失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBulkDeleting(false);
    }
  };

  const handleChangeModelOverride = async (val: string) => {
    const nextModel = val === "__default__" ? "" : val;
    if (!selectedId) {
      setDraftModel(nextModel);
      return;
    }
    try {
      await riddleApi.updateChatConversation(selectedId, { model_override: nextModel });
      void reloadConvs();
      toast.success(nextModel ? `已切换当前对话模型为 ${nextModel}` : "已恢复跟随全局默认模型");
    } catch (err) {
      toast.error(`切换模型失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const insertMentionItem = (item: ChatMentionItem) => {
    if (!mentionSpan) return;
    const token = mentionToken(item) + " ";
    const next = input.slice(0, mentionSpan.start) + token + input.slice(mentionSpan.end);
    setInput(next);
    setMentionSpan(null);
    window.requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (el) {
        const pos = mentionSpan.start + token.length;
        el.focus();
        el.setSelectionRange(pos, pos);
      }
    });
  };

  const insertMentionCategory = (label: string) => {
    if (!mentionSpan) return;
    const token = `@${label} `;
    const next = input.slice(0, mentionSpan.start) + token + input.slice(mentionSpan.end);
    setInput(next);
    const nextCaret = mentionSpan.start + token.length;
    setMentionSpan(activeMention(next, nextCaret));
    window.requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (el) {
        el.focus();
        el.setSelectionRange(nextCaret, nextCaret);
      }
    });
  };

  const handleTextareaChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const val = e.target.value;
    setInput(val);
    setMentionSpan(activeMention(val, e.target.selectionStart ?? val.length));
  };

  const handleTextareaKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (mentionSpan && mentionResults.length > 0) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setMentionIdx((prev) => (prev + 1) % mentionResults.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setMentionIdx((prev) => (prev - 1 + mentionResults.length) % mentionResults.length);
        return;
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault();
        insertMentionItem(mentionResults[mentionIdx]);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        setMentionSpan(null);
        return;
      }
    }
    if (shouldSubmitChatKey(e, sendMode)) {
      e.preventDefault();
      if (!running && !sending) void handleSend();
    }
  };

  const renderConvRow = (conv: ChatConversationItem) => {
    const active = conv.id === selectedId;
    const checked = selectedIds.has(conv.id);
    const isRenaming = renamingId === conv.id;

    return (
      <div
        key={conv.id}
        className={cn(
          "group flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs transition-colors",
          active
            ? "bg-primary/10 font-medium text-foreground"
            : "text-muted-foreground hover:bg-muted/60 hover:text-foreground",
        )}
      >
        {selectionMode ? (
          <Checkbox
            checked={checked}
            onCheckedChange={(v) => {
              setSelectedIds((prev) => {
                const next = new Set(prev);
                if (v === true) next.add(conv.id);
                else next.delete(conv.id);
                return next;
              });
            }}
          />
        ) : null}

        {isRenaming ? (
          <Input
            autoFocus
            className="h-6 flex-1 px-1.5 text-xs"
            value={renameText}
            onChange={(e) => setRenameText(e.target.value)}
            onBlur={() => void handleCommitRename(conv.id, renameText)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void handleCommitRename(conv.id, renameText);
              if (e.key === "Escape") setRenamingId(null);
            }}
          />
        ) : (
          <button
            type="button"
            className="flex min-w-0 flex-1 items-center gap-2 text-left"
            onClick={() => {
              setSelectedId(conv.id);
              setSideOpen(false);
            }}
          >
            {conv.running ? (
              <Loader2 className="size-3 shrink-0 animate-spin text-primary" />
            ) : conv.pinned ? (
              <Pin className="size-3 shrink-0 text-amber-500" />
            ) : (
              <MessageSquare className="size-3 shrink-0 opacity-55" />
            )}
            <span className="truncate">{conv.title}</span>
            {(conv.pending_input_count ?? 0) > 0 ? (
              <Badge
                variant="outline"
                className="ml-auto h-4 shrink-0 border-amber-500/45 bg-amber-500/10 px-1.5 text-[10px] font-medium text-amber-700 dark:text-amber-300"
              >
                待补充 {conv.pending_input_count}
              </Badge>
            ) : conv.purpose === "task_input" ? (
              <Badge variant="secondary" className="ml-auto h-4 shrink-0 px-1 text-[9px]">
                任务协作
              </Badge>
            ) : null}
          </button>
        )}

        {!selectionMode && !isRenaming ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-6 shrink-0 opacity-0 group-hover:opacity-100 focus:opacity-100"
              >
                <MoreHorizontal className="size-3.5" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-36 text-xs">
              <DropdownMenuItem onClick={() => void handleTogglePin(conv)}>
                {conv.pinned ? <PinOff className="mr-2 size-3.5" /> : <Pin className="mr-2 size-3.5" />}
                {conv.pinned ? "取消置顶" : "置顶对话"}
              </DropdownMenuItem>
              <DropdownMenuItem
                onClick={() => {
                  setRenamingId(conv.id);
                  setRenameText(conv.title);
                }}
              >
                <Pencil className="mr-2 size-3.5" /> 重命名
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem className="text-destructive focus:text-destructive" onClick={() => void handleDeleteOne(conv.id)}>
                <Trash2 className="mr-2 size-3.5" /> 删除
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null}
      </div>
    );
  };

  const activeAgent = agents[0];
  const activeModel = selectedConv ? selectedConv.model_override || "__default__" : draftModel || "__default__";
  const sideEntries = selectedId ? sideHistoryByConv[selectedId] ?? [] : [];
  const allFilteredSelected =
    filteredConvs.length > 0 && filteredConvs.every((c) => selectedIds.has(c.id));

  return (
    <div className="flex h-full min-h-0 flex-1 overflow-hidden bg-background">
      {/* Collapsible Left Session Rail */}
      {railOpen ? (
        <aside className="hidden h-full w-[252px] shrink-0 flex-col border-r border-border/75 bg-card/40 md:flex">
          <div className="shrink-0 space-y-2.5 border-b border-border/60 p-3">
            <div className="flex items-center gap-1.5">
              <Button
                size="sm"
                className="h-8 flex-1 justify-start gap-1.5 text-xs"
                onClick={() => {
                  setSelectedId(null);
                  setAttachments([]);
                  setSideOpen(false);
                }}
              >
                <Plus className="size-3.5" />
                新建对话
              </Button>
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="size-8 shrink-0 text-muted-foreground"
                title="收起会话栏"
                onClick={() => setRailOpen(false)}
              >
                <PanelLeftClose className="size-4" />
              </Button>
            </div>

            <div className="flex items-center gap-1.5">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute top-2 left-2 size-3.5 text-muted-foreground" />
                <Input
                  value={convSearch}
                  onChange={(e) => setConvSearch(e.target.value)}
                  placeholder="搜索会话…"
                  className="h-7 bg-background pl-7 text-xs"
                />
              </div>
              {convs.length > 0 ? (
                <Button
                  type="button"
                  size="icon"
                  variant={selectionMode ? "secondary" : "ghost"}
                  className="size-7 shrink-0"
                  title={selectionMode ? "退出批量管理" : "批量管理"}
                  onClick={() => {
                    setSelectionMode((v) => !v);
                    setSelectedIds(new Set());
                  }}
                >
                  <ListChecks className="size-3.5" />
                </Button>
              ) : null}
            </div>

            {selectionMode ? (
              <div className="flex items-center justify-between gap-2 rounded-lg bg-muted/50 px-2 py-1 text-xs">
                <label className="flex cursor-pointer items-center gap-1.5">
                  <Checkbox
                    checked={allFilteredSelected}
                    onCheckedChange={(checked) => {
                      if (checked === true) setSelectedIds(new Set(filteredConvs.map((c) => c.id)));
                      else setSelectedIds(new Set());
                    }}
                  />
                  <span>已选 {selectedIds.size}</span>
                </label>
                <Button
                  size="sm"
                  variant="destructive"
                  className="h-6 px-2 text-xs"
                  disabled={selectedIds.size === 0 || bulkDeleting}
                  onClick={() => setBulkDeleteOpen(true)}
                >
                  删除
                </Button>
              </div>
            ) : null}
          </div>

          <ScrollArea className="min-h-0 flex-1">
            <div className="space-y-3 p-2">
              {loadingConvs ? (
                <div className="py-10 text-center text-xs text-muted-foreground">加载中…</div>
              ) : filteredConvs.length === 0 ? (
                <div className="px-3 py-10 text-center text-xs text-muted-foreground">
                  {convSearch.trim() ? "无匹配会话" : "暂无历史对话"}
                </div>
              ) : (
                <>
                  {pinnedConvs.length > 0 ? (
                    <div className="space-y-0.5">
                      <button
                        type="button"
                        onClick={() => setPinnedOpen((v) => !v)}
                        className="flex w-full items-center gap-1 px-2 py-1 text-[11px] font-medium text-muted-foreground hover:text-foreground"
                      >
                        {pinnedOpen ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
                        置顶 ({pinnedConvs.length})
                      </button>
                      {pinnedOpen ? pinnedConvs.map(renderConvRow) : null}
                    </div>
                  ) : null}

                  <div className="space-y-0.5">
                    {regularConvs.length > 0 ? (
                      <div className="px-2 py-1 text-[11px] font-medium text-muted-foreground">
                        全部会话 ({regularConvs.length})
                      </div>
                    ) : null}
                    {regularConvs.map(renderConvRow)}
                  </div>
                </>
              )}
            </div>
          </ScrollArea>
        </aside>
      ) : null}

      {/* Main Chat Workspace */}
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {/* Compact Header */}
        <header className="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-border/70 bg-background/80 px-4 backdrop-blur-sm">
          <div className="flex min-w-0 items-center gap-2">
            {!railOpen ? (
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="hidden size-8 shrink-0 md:inline-flex"
                title="展开会话栏"
                onClick={() => setRailOpen(true)}
              >
                <PanelLeftOpen className="size-4" />
              </Button>
            ) : null}
            <div className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Bot className="size-3.5" />
            </div>
            <div className="min-w-0">
              <div className="truncate font-semibold text-sm leading-tight">
                {selectedConv ? selectedConv.title : "新对话"}
              </div>
              <div className="truncate text-[11px] text-muted-foreground leading-tight">
                {activeAgent?.name || "Riddle 1.0 Super-Agent"} · 任务发起、实时介入与证据分析
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {!llmReady ? (
              <Button
                variant="outline"
                size="sm"
                className="h-7 gap-1 border-amber-500/45 bg-amber-500/10 px-2 text-amber-700 text-[11px] hover:bg-amber-500/20 dark:text-amber-300"
                asChild
              >
                <Link href="/system/llm">
                  <Settings2 className="size-3" />
                  <span>配置模型</span>
                </Link>
              </Button>
            ) : null}

            {tokenUsage.input_tokens > 0 || tokenUsage.output_tokens > 0 ? (
              <Badge variant="outline" className="hidden font-mono text-[10px] sm:inline-flex">
                {fmtTokens(tokenUsage.input_tokens)}↑ / {fmtTokens(tokenUsage.output_tokens)}↓
              </Badge>
            ) : null}

            <Select value={activeModel} onValueChange={(v) => void handleChangeModelOverride(v)}>
              <SelectTrigger className="h-7 w-[150px] text-xs">
                <SelectValue placeholder="全局默认模型" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__default__">跟随全局默认</SelectItem>
                {models.map((m) => (
                  <SelectItem key={m.model} value={m.model}>
                    {m.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            {selectedId ? (
              <Button
                type="button"
                size="sm"
                variant={sideOpen ? "secondary" : "outline"}
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => setSideOpen((v) => !v)}
                title="旁路快答（/btw）"
              >
                <Zap className="size-3 text-amber-500" />
                <span className="hidden sm:inline">旁路</span>
                {sideEntries.length > 0 ? (
                  <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                    {sideEntries.length}
                  </Badge>
                ) : null}
              </Button>
            ) : null}
          </div>
        </header>

        {/* Side Question (/btw) Drawer */}
        {sideOpen && selectedId ? (
          <div className="shrink-0 space-y-2 border-b bg-muted/25 px-4 py-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-medium">
                <Zap className="size-3.5 text-amber-500" />
                旁路快答（/btw）
                <span className="hidden font-normal text-muted-foreground sm:inline">
                  读取主会话摘要快答，不写入主对话记录
                </span>
              </div>
              <Button type="button" variant="ghost" size="icon" className="size-6" onClick={() => setSideOpen(false)}>
                <X className="size-3.5" />
              </Button>
            </div>
            {sideEntries.length > 0 ? (
              <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
                {sideEntries.map((entry) => (
                  <div key={entry.id} className="space-y-1 rounded-lg border bg-background p-2.5 text-xs">
                    <div className="font-medium text-primary">问：{entry.question}</div>
                    {entry.loading ? (
                      <div className="flex items-center gap-1.5 text-muted-foreground">
                        <Loader2 className="size-3 animate-spin" /> 思考中…
                      </div>
                    ) : entry.error ? (
                      <div className="text-destructive">{entry.error}</div>
                    ) : (
                      <>
                        <RichMarkdown content={entry.answer} />
                        <div className="text-[10px] text-muted-foreground">
                          {fmtDuration(entry.durationMs)} {entry.model ? `· ${entry.model}` : ""}
                        </div>
                      </>
                    )}
                  </div>
                ))}
              </div>
            ) : null}
            <div className="flex items-center gap-2">
              <Input
                className="h-8 bg-background text-xs"
                placeholder="输入旁路问题…"
                value={sideInput}
                onChange={(e) => setSideInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !sideBusy && sideInput.trim()) {
                    e.preventDefault();
                    const q = sideInput;
                    setSideInput("");
                    void handleAskSideQuestion(q);
                  }
                }}
              />
              <Button
                type="button"
                size="sm"
                className="h-8 text-xs"
                disabled={sideBusy || !sideInput.trim()}
                onClick={() => {
                  const q = sideInput;
                  setSideInput("");
                  void handleAskSideQuestion(q);
                }}
              >
                {sideBusy ? <Loader2 className="size-3.5 animate-spin" /> : "快答"}
              </Button>
            </div>
          </div>
        ) : null}

        {/* Scrollable Transcript Area */}
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
          {loadingMessages ? (
            <div className="flex h-full items-center justify-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> 加载对话记录…
            </div>
          ) : !selectedId || activities.length === 0 ? (
            <div className="mx-auto flex h-full max-w-3xl flex-col items-center justify-center gap-5 py-4 text-center">
              <div className="flex size-11 items-center justify-center rounded-2xl border border-border/70 bg-primary/10 text-primary">
                <Sparkles className="size-5" />
              </div>
              <div className="space-y-1.5">
                <h1 className="font-semibold text-xl tracking-tight">Riddle AI 指挥台</h1>
                <p className="max-w-lg text-xs leading-relaxed text-muted-foreground">
                  用自然语言发起或实时介入评估任务，支持{" "}
                  <code className="rounded bg-muted px-1 font-mono">@任务 / @漏洞 / @目标 / @情报</code> 引用与附件分析。
                </p>
              </div>
              <div className="grid w-full grid-cols-1 gap-2.5 text-left sm:grid-cols-2">
                {STARTER_CARDS.map((card) => (
                  <button
                    key={card.title}
                    type="button"
                    disabled={sending}
                    onClick={() => {
                      if (!llmReady) {
                        setInput(card.prompt);
                        textareaRef.current?.focus();
                        return;
                      }
                      void handleSend(card.prompt);
                    }}
                    className="group rounded-xl border border-border/80 bg-card/70 p-3.5 text-left transition-all hover:border-primary/40 hover:bg-card hover:shadow-xs disabled:opacity-50"
                  >
                    <div className="mb-1 font-medium text-xs text-foreground group-hover:text-primary">
                      {card.title}
                    </div>
                    <div className="line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">
                      {card.prompt}
                    </div>
                  </button>
                ))}
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 gap-1.5 text-xs text-muted-foreground hover:text-foreground"
                onClick={() => openCreateTask()}
              >
                <Plus className="size-3.5" />
                或打开统一「新建任务」表单
              </Button>
            </div>
          ) : (
            <div className="mx-auto max-w-3xl space-y-4">
              {hasMore ? (
                <div className="flex justify-center">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                    disabled={loadingEarlier}
                    onClick={() => void handleLoadEarlier()}
                  >
                    {loadingEarlier ? <Loader2 className="mr-1.5 size-3 animate-spin" /> : null}
                    加载更早消息
                  </Button>
                </div>
              ) : null}
              <ChatTranscript convId={selectedId} items={activities} running={running} />
              {selectedConv?.task_id && taskInputRequests.some((x) => x.status === "pending") ? (
                <InlineInputRequestCards
                  items={taskInputRequests}
                  onResolved={async () => {
                    await reloadTaskInputRequests(selectedConv.task_id ?? "");
                    await reloadConvs();
                  }}
                />
              ) : null}
              <div ref={transcriptEndRef} />
            </div>
          )}
        </div>

        {/* Pinned Floating Composer (Always visible inside viewport!) */}
        <div className="shrink-0 px-4 pt-2 pb-3.5">
          <div className="relative mx-auto w-full max-w-3xl">
            {/* @ Mention Floating Picker */}
            {mentionSpan ? (
              <div className="absolute right-0 bottom-full left-0 z-20 mb-2 max-h-60 overflow-y-auto rounded-xl border bg-popover p-2 shadow-lg">
                <div className="mb-1.5 flex flex-wrap items-center gap-1 border-b pb-1.5">
                  <span className="text-[11px] text-muted-foreground">@ 引用：</span>
                  {CHAT_MENTION_KINDS.map((k) => (
                    <button
                      key={k.kind}
                      type="button"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        insertMentionCategory(k.label);
                      }}
                      className="rounded bg-muted px-1.5 py-0.5 text-[11px] hover:bg-primary/15 hover:text-primary"
                    >
                      @{k.label}
                    </button>
                  ))}
                </div>
                {mentionLoading ? (
                  <div className="py-3 text-center text-xs text-muted-foreground">检索中…</div>
                ) : mentionResults.length === 0 ? (
                  <div className="py-3 text-center text-xs text-muted-foreground">无匹配实体</div>
                ) : (
                  <div className="space-y-0.5">
                    {mentionResults.map((item, idx) => {
                      const kLabel = CHAT_MENTION_KINDS.find((k) => k.kind === item.kind)?.label ?? item.kind;
                      return (
                        <button
                          key={`${item.kind}-${item.id}`}
                          type="button"
                          onMouseDown={(e) => {
                            e.preventDefault();
                            insertMentionItem(item);
                          }}
                          className={cn(
                            "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs",
                            idx === mentionIdx ? "bg-primary/12 text-foreground" : "hover:bg-muted/60",
                          )}
                        >
                          <Badge variant="secondary" className="shrink-0 text-[10px]">
                            {kLabel}
                          </Badge>
                          <span className="min-w-0 flex-1 truncate font-medium">{item.label}</span>
                          <span className="max-w-[40%] truncate text-[11px] text-muted-foreground">
                            {item.description}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : null}

            {/* Pending Intercept Approval Bar */}
            {pendingIntercepts.length > 0 ? (
              <div className="mb-2">
                <InlineInterceptBar items={pendingIntercepts} onDecided={reloadPendingIntercepts} />
              </div>
            ) : null}

            {/* Floating Rounded-2xl Composer Card */}
            <div className="rounded-2xl border border-border/85 bg-card p-2.5 shadow-sm transition-colors focus-within:border-primary/50 focus-within:ring-2 focus-within:ring-primary/10">
              {attachments.length > 0 ? (
                <div className="mb-2 flex flex-wrap gap-1.5 px-1">
                  {attachments.map((att) => (
                    <div
                      key={att.path}
                      className="inline-flex items-center gap-1.5 rounded-lg border bg-muted/40 px-2 py-0.5 text-[11px]"
                    >
                      <Paperclip className="size-3 text-primary" />
                      <span className="max-w-[160px] truncate">{att.name}</span>
                      <span className="text-muted-foreground">{fmtBytes(att.size)}</span>
                      <button
                        type="button"
                        className="text-muted-foreground hover:text-foreground"
                        onClick={() => setAttachments((prev) => prev.filter((a) => a.path !== att.path))}
                      >
                        <X className="size-3" />
                      </button>
                    </div>
                  ))}
                </div>
              ) : null}

              <textarea
                ref={textareaRef}
                rows={2}
                value={input}
                onChange={handleTextareaChange}
                onKeyDown={handleTextareaKeyDown}
                disabled={sending}
                placeholder="发送指令或提问… 输入 @ 引用实体，/btw 旁路快答"
                className="max-h-36 min-h-[44px] w-full resize-none bg-transparent px-1.5 py-1 text-sm leading-relaxed outline-none placeholder:text-muted-foreground/70"
              />

              <div className="mt-1 flex items-center justify-between gap-2 pt-1">
                <div className="flex items-center gap-1">
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      const picked = Array.from(e.target.files ?? []);
                      e.target.value = "";
                      if (picked.length > 0) void handlePickFiles(picked);
                    }}
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 gap-1 rounded-lg px-2 text-xs text-muted-foreground hover:text-foreground"
                    disabled={uploading || sending}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    {uploading ? <Loader2 className="size-3.5 animate-spin" /> : <Paperclip className="size-3.5" />}
                    <span>附件</span>
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 rounded-lg px-2 text-xs text-muted-foreground hover:text-foreground"
                    onClick={() => {
                      const next = input ? `${input} @` : "@";
                      setInput(next);
                      setMentionSpan(activeMention(next, next.length));
                      textareaRef.current?.focus();
                    }}
                  >
                    @ 引用
                  </Button>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    className="hidden text-[11px] text-muted-foreground hover:text-foreground sm:inline"
                    onClick={() => {
                      const next: ChatSendMode = sendMode === "enter" ? "ctrl-enter" : "enter";
                      setSendMode(next);
                      saveChatSendMode(next);
                    }}
                  >
                    {sendMode === "enter" ? "Enter 发送" : "Ctrl+Enter 发送"}
                  </button>

                  {running ? (
                    <Button
                      type="button"
                      size="icon"
                      variant="destructive"
                      className="size-8 rounded-full"
                      onClick={() => void handleStop()}
                      title="停止执行"
                    >
                      <Square className="size-3.5 fill-current" />
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      size="icon"
                      className="size-8 rounded-full"
                      disabled={sending || (!input.trim() && attachments.length === 0)}
                      onClick={() => void handleSend()}
                      title="发送"
                    >
                      {sending ? <Loader2 className="size-3.5 animate-spin" /> : <ArrowUp className="size-4" />}
                    </Button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Batch Delete Confirmation */}
      <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认删除 {selectedIds.size} 个对话？</AlertDialogTitle>
            <AlertDialogDescription>
              删除后将同步移除全部历史消息与上传附件，且不可恢复。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={bulkDeleting}
              onClick={(e) => {
                e.preventDefault();
                void handleBulkDelete();
              }}
            >
              {bulkDeleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
