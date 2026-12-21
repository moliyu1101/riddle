"use client";

import * as React from "react";
import {
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Copy,
  Loader2,
  Search,
  Terminal,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { riddleApi, type RiddleTask } from "@/lib/riddle-api";
import type { CommandRecord, ToolStat } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function toolInput(raw: string): string {
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj.command === "string") return obj.command;
    return JSON.stringify(obj, null, 2);
  } catch {
    return raw;
  }
}

export default function CommandsPage() {
  const [page, setPage] = React.useState(0);
  const [size] = React.useState(50);
  const [query, setQuery] = React.useState("");
  const [queryQ, setQueryQ] = React.useState("");
  const [taskFilter, setTaskFilter] = React.useState("all");
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);

  const [commands, setCommands] = React.useState<CommandRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [selected, setSelected] = React.useState<CommandRecord | null>(null);

  const [statsOpen, setStatsOpen] = React.useState(false);
  const [stats, setStats] = React.useState<ToolStat[]>([]);
  const [statsLoading, setStatsLoading] = React.useState(false);

  React.useEffect(() => {
    riddleApi.listTasks().then(setTasks).catch(() => setTasks([]));
  }, []);

  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 280);
    return () => clearTimeout(t);
  }, [query]);

  React.useEffect(() => {
    setPage(0);
  }, [queryQ, taskFilter]);

  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .commands({
        task: taskFilter !== "all" ? taskFilter : undefined,
        q: queryQ || undefined,
        page,
        size,
      })
      .then((r) => {
        if (!alive) return;
        const rows = r.commands ?? [];
        setCommands(rows);
        setTotal(r.total ?? 0);
        if (rows.length > 0 && !selected) setSelected(rows[0]);
      })
      .catch(() => {
        if (!alive) return;
        setCommands([]);
        setTotal(0);
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [page, size, queryQ, taskFilter]); // eslint-disable-line react-hooks/exhaustive-deps

  React.useEffect(() => {
    if (!statsOpen) return;
    let alive = true;
    setStatsLoading(true);
    api
      .commandStats({ task: taskFilter !== "all" ? taskFilter : undefined, q: queryQ || undefined })
      .then((r) => alive && setStats(r.stats ?? []))
      .catch(() => alive && setStats([]))
      .finally(() => alive && setStatsLoading(false));
    return () => {
      alive = false;
    };
  }, [statsOpen, queryQ, taskFilter]);

  const totalPages = Math.max(1, Math.ceil(total / size));
  const statsTotal = stats.reduce((n, s) => n + s.total, 0);
  const statsErrors = stats.reduce((n, s) => n + s.errors, 0);
  const statsMax = stats.reduce((n, s) => Math.max(n, s.total), 0);

  return (
    <WorkspacePage
      fullBleed
      title="执行台"
      status={
        <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
          {total} 条记录
        </Badge>
      }
      actions={
        <>
          <Select value={taskFilter} onValueChange={setTaskFilter}>
            <SelectTrigger className="h-8 w-[200px] bg-background text-xs">
              <SelectValue placeholder="全部任务" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部任务</SelectItem>
              {tasks.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  {t.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => setStatsOpen(true)}>
            <BarChart3 className="size-3.5" />
            工具统计
          </Button>
        </>
      }
    >
      <SplitPane
        className="rounded-none border-0 lg:grid-cols-[minmax(360px,460px)_minmax(0,1fr)]"
        left={
          <>
            <div className="shrink-0 space-y-2 border-b border-border/70 bg-muted/15 p-3">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索工具名、命令或参数…"
                  className="h-8 bg-background pl-8 text-xs"
                />
              </div>
              <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                <span className="font-mono tabular-nums">
                  第 {page + 1} / {totalPages} 页
                </span>
                <div className="flex items-center gap-1">
                  <Button
                    variant="outline"
                    size="icon"
                    className="size-6"
                    disabled={page <= 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                  >
                    <ChevronLeft className="size-3.5" />
                  </Button>
                  <Button
                    variant="outline"
                    size="icon"
                    className="size-6"
                    disabled={page + 1 >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  >
                    <ChevronRight className="size-3.5" />
                  </Button>
                </div>
              </div>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-border/60">
              {loading && commands.length === 0 ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="size-4 animate-spin text-muted-foreground" />
                </div>
              ) : commands.length === 0 ? (
                <div className="p-6">
                  <EmptyCanvas icon={Terminal} title="暂无执行记录" description="任务运行后，工具调用与命令输出将在此实时回放。" />
                </div>
              ) : (
                commands.map((cmd) => {
                  const active = selected?.id === cmd.id;
                  const inputPreview = toolInput(cmd.command).split("\n")[0];
                  return (
                    <button
                      key={cmd.id}
                      type="button"
                      onClick={() => setSelected(cmd)}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        active ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-1.5 text-[11px]">
                        <Badge variant="secondary" className="h-4.5 px-1.5 font-mono text-[10px]">
                          {cmd.tool || "-"}
                        </Badge>
                        {cmd.is_error ? (
                          <Badge variant="destructive" className="h-4 px-1 text-[9px]">
                            失败
                          </Badge>
                        ) : (
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        )}
                        <span className="ml-auto font-mono text-[10px] text-muted-foreground tabular-nums">
                          {fmtTime(cmd.created_at)}
                        </span>
                      </div>
                      <code className="truncate font-mono text-xs text-foreground/90">{inputPreview}</code>
                      <div className="flex items-center gap-2 font-mono text-[10px] text-muted-foreground">
                        <span>#{cmd.exploration_id}</span>
                        <span>{cmd.worker || "-"}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </>
        }
        right={
          !selected ? (
            <div className="flex flex-1 items-center justify-center p-8 text-xs text-muted-foreground">
              选择左侧记录查看完整工具输入与终端输出。
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border/70 bg-muted/10 px-5 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary" className="font-mono text-xs">
                    {selected.tool || "-"}
                  </Badge>
                  <Badge variant="outline" className="font-mono text-xs">
                    #{selected.exploration_id} · {selected.worker || "-"}
                  </Badge>
                  {selected.is_error ? (
                    <Badge variant="destructive" className="text-[11px]">
                      执行失败
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="border-emerald-500/40 text-emerald-600 text-[11px] dark:text-emerald-400">
                      执行成功
                    </Badge>
                  )}
                </div>
                <span className="font-mono text-[11px] text-muted-foreground">{fmtTime(selected.created_at)}</span>
              </div>

              <div className="grid min-h-0 flex-1 grid-rows-2 divide-y divide-border/70">
                <div className="flex min-h-0 flex-col">
                  <div className="flex shrink-0 items-center justify-between bg-muted/20 px-5 py-1.5 text-xs font-medium text-muted-foreground">
                    <span>输入 Input</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 gap-1 px-2 text-[11px]"
                      onClick={() => {
                        void navigator.clipboard.writeText(toolInput(selected.command));
                        toast.success("已复制输入");
                      }}
                    >
                      <Copy className="size-3" /> 复制
                    </Button>
                  </div>
                  <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap break-all p-5 font-mono text-xs leading-relaxed">
                    {toolInput(selected.command)}
                  </pre>
                </div>

                <div className="flex min-h-0 flex-col">
                  <div className="flex shrink-0 items-center justify-between bg-muted/20 px-5 py-1.5 text-xs font-medium text-muted-foreground">
                    <span>输出 Output</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 gap-1 px-2 text-[11px]"
                      onClick={() => {
                        void navigator.clipboard.writeText(selected.output || "");
                        toast.success("已复制输出");
                      }}
                    >
                      <Copy className="size-3" /> 复制
                    </Button>
                  </div>
                  <pre
                    className={cn(
                      "min-h-0 flex-1 overflow-auto whitespace-pre-wrap break-all p-5 font-mono text-xs leading-relaxed",
                      selected.is_error && "text-rose-600 dark:text-rose-400",
                    )}
                  >
                    {selected.output || "（空）"}
                  </pre>
                </div>
              </div>
            </div>
          )
        }
      />

      <Dialog open={statsOpen} onOpenChange={setStatsOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>工具调用统计</DialogTitle>
            <DialogDescription>
              {stats.length} 个工具 · {statsTotal} 次调用
              {statsErrors > 0 ? ` · 失败 ${statsErrors}` : ""}
            </DialogDescription>
          </DialogHeader>
          {statsLoading && stats.length === 0 ? (
            <div className="py-10 text-center">
              <Loader2 className="mx-auto size-5 animate-spin text-muted-foreground" />
            </div>
          ) : stats.length === 0 ? (
            <div className="py-10 text-center text-xs text-muted-foreground">暂无统计数据</div>
          ) : (
            <div className="max-h-[55vh] space-y-2 overflow-auto pr-1">
              {stats.map((s) => (
                <div key={s.tool} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-lg p-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-mono font-medium text-xs">{s.tool}</span>
                      {s.errors > 0 ? (
                        <span className="text-[11px] text-rose-600 tabular-nums dark:text-rose-400">
                          失败 {s.errors}
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${statsMax > 0 ? (s.total / statsMax) * 100 : 0}%` }}
                      />
                    </div>
                  </div>
                  <div className="text-right font-mono">
                    <div className="font-semibold text-xs tabular-nums">{s.total}</div>
                    <div className="text-[10px] text-muted-foreground tabular-nums">
                      {statsTotal > 0 ? ((s.total / statsTotal) * 100).toFixed(1) : "0.0"}%
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
