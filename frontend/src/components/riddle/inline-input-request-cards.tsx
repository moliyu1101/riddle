"use client";

import * as React from "react";
import { KeyRound, Loader2, MessageCircleQuestion, ShieldCheck, SkipForward } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { riddleApi, type TaskInputRequestItem } from "@/lib/riddle-api";

const REASON_LABELS: Record<string, string> = {
  missing_credential: "缺少凭据（加密通道）",
  missing_attachment: "缺少附件/材料",
  business_clarification: "需要业务口径确认",
  scope_confirm: "边界确认",
  other: "待补充信息",
};

export function InlineInputRequestCards({
  items,
  onResolved,
}: {
  items: TaskInputRequestItem[];
  onResolved: () => Promise<void> | void;
}) {
  const [drafts, setDrafts] = React.useState<Record<string, string>>({});
  const [busyId, setBusyId] = React.useState<string>("");

  const pending = React.useMemo(() => items.filter((it) => it.status === "pending"), [items]);
  if (pending.length === 0) return null;

  const submitAnswer = async (
    item: TaskInputRequestItem,
    payload: { answer_text?: string; selected_option?: string; secret_payload?: string },
  ) => {
    setBusyId(item.id);
    try {
      await riddleApi.answerInputRequest(item.id, payload);
      setDrafts((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      toast.success(
        item.is_secret
          ? "已通过加密通道写入保险库并恢复受影响工单（明文未进入对话历史）"
          : "已补充信息并恢复受影响工单",
      );
      await onResolved();
    } catch (err) {
      toast.error(`提交失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyId("");
    }
  };

  const submitSkip = async (item: TaskInputRequestItem) => {
    setBusyId(item.id);
    try {
      await riddleApi.skipInputRequest(item.id, "用户在智能对话中跳过");
      toast.success("已跳过此项，其他无依赖工单将继续执行");
      await onResolved();
    } catch (err) {
      toast.error(`跳过失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyId("");
    }
  };

  return (
    <div className="space-y-2.5">
      {pending.map((item) => {
        const isBusy = busyId === item.id;
        const val = drafts[item.id] ?? "";
        return (
          <div
            key={item.id}
            className="rounded-xl border border-amber-500/35 bg-amber-500/5 p-3.5 text-xs shadow-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                {item.is_secret ? (
                  <KeyRound className="size-3.5 text-amber-600 dark:text-amber-400" />
                ) : (
                  <MessageCircleQuestion className="size-3.5 text-amber-600 dark:text-amber-400" />
                )}
                <span>{REASON_LABELS[item.reason_kind] ?? "待补充信息"}</span>
                {item.work_item_ids.length > 0 ? (
                  <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                    关联 {item.work_item_ids.length} 项工单
                  </Badge>
                ) : null}
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 gap-1 px-2 text-[11px] text-muted-foreground hover:text-foreground"
                disabled={isBusy}
                onClick={() => void submitSkip(item)}
              >
                <SkipForward className="size-3" /> 跳过此项
              </Button>
            </div>

            <p className="mt-2 whitespace-pre-wrap text-[12px] leading-relaxed text-foreground/90">
              {item.prompt_text}
            </p>

            {item.options.length > 0 && !item.is_secret ? (
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {item.options.map((opt) => (
                  <Button
                    key={opt.id}
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 bg-background text-[11px]"
                    disabled={isBusy}
                    onClick={() => void submitAnswer(item, { selected_option: opt.label })}
                  >
                    {opt.label}
                  </Button>
                ))}
              </div>
            ) : null}

            <div className="mt-2.5 flex items-center gap-2">
              <Input
                type={item.is_secret ? "password" : "text"}
                className="h-8 flex-1 bg-background text-xs"
                placeholder={
                  item.is_secret
                    ? "输入凭据/Cookie/Token（直写加密保险库，绝不进入对话记录与模型上下文）"
                    : "输入补充说明后回车提交…"
                }
                value={val}
                onChange={(e) => setDrafts((prev) => ({ ...prev, [item.id]: e.target.value }))}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && val.trim() && !isBusy) {
                    e.preventDefault();
                    void submitAnswer(
                      item,
                      item.is_secret ? { secret_payload: val.trim() } : { answer_text: val.trim() },
                    );
                  }
                }}
              />
              <Button
                type="button"
                size="sm"
                className="h-8 gap-1.5 text-xs"
                disabled={isBusy || !val.trim()}
                onClick={() =>
                  void submitAnswer(
                    item,
                    item.is_secret ? { secret_payload: val.trim() } : { answer_text: val.trim() },
                  )
                }
              >
                {isBusy ? <Loader2 className="size-3.5 animate-spin" /> : item.is_secret ? <ShieldCheck className="size-3.5" /> : null}
                {item.is_secret ? "安全加密提交" : "提交并继续"}
              </Button>
            </div>
            {item.is_secret ? (
              <div className="mt-1.5 text-[10px] text-muted-foreground">
                物理隔离提示：该凭据将加密保存至任务保险库，对话流仅记录非敏感确认引用，不会暴露给模型历史。
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}
