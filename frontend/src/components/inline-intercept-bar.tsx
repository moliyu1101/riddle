"use client";

import * as React from "react";
import { Check, MessageSquarePlus, ShieldAlert, X } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { type InterceptItem, riddleApi } from "@/lib/riddle-api";

export function InlineInterceptBar({
  items,
  onDecided,
}: {
  items: InterceptItem[];
  onDecided: () => void | Promise<void>;
}) {
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const [noteByItem, setNoteByItem] = React.useState<Record<string, string>>({});

  if (!items || items.length === 0) return null;

  const handleDecision = async (item: InterceptItem, decision: "approved" | "rejected") => {
    setBusyId(item.id);
    try {
      const customNote = (noteByItem[item.id] || "").trim();
      await riddleApi.decideIntercept(
        item.id,
        decision,
        customNote || (decision === "approved" ? "会话内人工核准放行" : "会话内人工拒绝"),
      );
      toast.success(decision === "approved" ? "已当场批准放行命令" : "已拒绝该高危操作");
      await onDecided();
    } catch (err) {
      toast.error(`审批失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-2">
      {items.slice(0, 3).map((it) => (
        <div
          key={it.id}
          className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-amber-500/45 bg-amber-500/10 px-3.5 py-2.5 text-xs"
        >
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <ShieldAlert className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <Badge variant="outline" className="shrink-0 border-amber-500/50 text-amber-700 dark:text-amber-300">
              待审批命令
            </Badge>
            <code className="truncate font-mono text-xs" title={it.command}>
              {it.command}
            </code>
            {it.reason ? (
              <span className="hidden truncate text-muted-foreground xl:inline">· {it.reason}</span>
            ) : null}
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <Popover>
              <PopoverTrigger asChild>
                <Button size="sm" variant="ghost" className="h-7 px-2 text-xs">
                  <MessageSquarePlus className="mr-1 size-3.5" /> 纠偏附言
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" className="w-72 space-y-2 p-3">
                <div className="font-medium text-xs">附加审批或纠偏说明（可选）</div>
                <Input
                  className="h-8 text-xs"
                  placeholder="如：仅允许只读参数，禁止删改表数据"
                  value={noteByItem[it.id] ?? ""}
                  onChange={(e) => setNoteByItem((prev) => ({ ...prev, [it.id]: e.target.value }))}
                />
              </PopoverContent>
            </Popover>

            <Button
              size="sm"
              className="h-7 px-2.5 text-xs"
              disabled={busyId === it.id}
              onClick={() => void handleDecision(it, "approved")}
            >
              <Check className="mr-1 size-3.5" /> 批准放行
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2.5 text-destructive text-xs"
              disabled={busyId === it.id}
              onClick={() => void handleDecision(it, "rejected")}
            >
              <X className="mr-1 size-3.5" /> 拒绝
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}
