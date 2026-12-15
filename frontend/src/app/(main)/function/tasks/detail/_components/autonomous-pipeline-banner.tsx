"use client";

import * as React from "react";
import Link from "next/link";
import { Bot, CheckCircle2, Cpu, Loader2, Radar, RefreshCw, Sparkles } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { type RiddleTask, type ScopeCandidateItem, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const ENGINES = ["fofa", "quake", "hunter", "zoomeye", "shodan", "censys"];

export function AutonomousPipelineBanner({
  task,
  onUpdated,
}: {
  task: RiddleTask | null;
  onUpdated: () => void | Promise<void>;
}) {
  const cat = String(task?.program_profile?.task_category || "");
  const normCat = cat === "firmware" || cat === "net_device" ? "firmware_device" : cat;
  const meta = (task?.program_profile?.category_meta || {}) as Record<string, unknown>;
  const stage = String(meta.pipeline_stage || "");
  const reverseSummary = String(meta.reverse_summary || "");
  const queriesMap = (meta.queries_by_engine || {}) as Record<string, string>;

  const [candidates, setCandidates] = React.useState<ScopeCandidateItem[]>([]);
  const [checkedUrls, setCheckedUrls] = React.useState<Set<string>>(new Set());
  const [extraUrlInput, setExtraUrlInput] = React.useState("");
  const [editEngine, setEditEngine] = React.useState(String(meta.cyberspace_engine || task?.engine || "fofa"));
  const [editQuery, setEditQuery] = React.useState(String(meta.cyberspace_query || task?.fofa_query || ""));
  const [rescouting, setRescouting] = React.useState(false);
  const [confirming, setConfirming] = React.useState(false);

  React.useEffect(() => {
    if (meta.cyberspace_engine && typeof meta.cyberspace_engine === "string") {
      setEditEngine(meta.cyberspace_engine);
    }
    if (meta.cyberspace_query && typeof meta.cyberspace_query === "string") {
      setEditQuery(meta.cyberspace_query);
    }
  }, [meta.cyberspace_engine, meta.cyberspace_query]);

  const loadCandidates = React.useCallback(async () => {
    if (!task?.id || normCat !== "firmware_device") return;
    try {
      const res = await riddleApi.listTaskScopeCandidates(task.id);
      const pending = (res.items ?? []).filter((x) => x.status === "pending");
      setCandidates(pending);
      setCheckedUrls((prev) => (prev.size > 0 ? prev : new Set(pending.map((p) => p.url))));
    } catch {}
  }, [task?.id, normCat]);

  React.useEffect(() => {
    void loadCandidates();
    if (stage === "init" || stage === "awaiting_scope_confirm") {
      const t = setInterval(() => void loadCandidates(), 5000);
      return () => clearInterval(t);
    }
  }, [loadCandidates, stage]);

  if (!task || !["mobile_app", "miniprogram", "firmware_device"].includes(normCat)) {
    return null;
  }

  const handleEngineSwitch = (nextEng: string) => {
    setEditEngine(nextEng);
    if (queriesMap[nextEng]) {
      setEditQuery(queriesMap[nextEng]);
    }
  };

  const handleRescout = async () => {
    if (!editQuery.trim()) {
      toast.error("请输入测绘指纹语句");
      return;
    }
    setRescouting(true);
    try {
      const res = await riddleApi.rescoutTaskScopeCandidates(task.id, {
        query: editQuery.trim(),
        engine: editEngine,
        max_results: 30,
      });
      if (!res.ok) {
        toast.error(res.error || "测绘未返回结果");
      } else {
        toast.success(`测绘智能体检索完成：获取到 ${res.count ?? 0} 台候选设备`);
        await loadCandidates();
        await onUpdated();
      }
    } catch (err) {
      toast.error(`重新测绘失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setRescouting(false);
    }
  };

  const handleConfirmAndContinue = async () => {
    const manualExtras = extraUrlInput
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const allSelected = Array.from(new Set([...Array.from(checkedUrls), ...manualExtras]));
    if (allSelected.length === 0) {
      toast.error("请至少勾选或输入 1 台确认纳入测试范围的设备");
      return;
    }
    setConfirming(true);
    try {
      const res = await riddleApi.confirmTaskScopeCandidates(task.id, {
        selected_urls: allSelected,
        start_task: true,
      });
      toast.success(`已确认 ${res.confirmed_count} 台设备范围，规划与渗透验证智能体已启动继续验证`);
      setExtraUrlInput("");
      await loadCandidates();
      await onUpdated();
    } catch (err) {
      toast.error(`确认范围失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setConfirming(false);
    }
  };

  const steps =
    normCat === "firmware_device"
      ? [
          { key: "reverse", label: "1. 逆向智能体解包提取指纹", done: stage !== "init" && stage !== "" },
          { key: "scout", label: "2. 测绘智能体自动检索公网设备", done: stage === "awaiting_scope_confirm" || stage === "ready" },
          { key: "confirm", label: "3. 用户确认目标范围", done: stage === "ready", active: stage === "awaiting_scope_confirm" },
          { key: "hunt", label: "4. 规划/验证/复核智能体协同复现", done: false, active: stage === "ready" && task.status === "running" },
        ]
      : [
          { key: "reverse", label: "1. 逆向智能体自动解包提取服务端资产", done: stage === "ready" },
          { key: "enqueue", label: "2. 自动写入目标清单与双图", done: stage === "ready" },
          { key: "hunt", label: "3. 规划/验证/复核智能体全自动挖掘", done: false, active: stage === "ready" && task.status === "running" },
        ];

  return (
    <Card
      className={cn(
        "border",
        stage === "awaiting_scope_confirm" ? "border-amber-500/60 bg-amber-500/5" : "border-primary/25 bg-primary/5",
      )}
    >
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-sm font-semibold">
            <Bot className="size-4 text-primary" />
            多智能体全自动协同流水线
          </CardTitle>
          <div className="flex flex-wrap items-center gap-1.5">
            {steps.map((st) => (
              <Badge
                key={st.key}
                variant={st.done ? "default" : st.active ? "secondary" : "outline"}
                className="text-[11px]"
              >
                {st.label}
              </Badge>
            ))}
          </div>
        </div>
        {reverseSummary ? (
          <CardDescription className="pt-1 font-mono text-xs text-foreground/85">
            {reverseSummary}
          </CardDescription>
        ) : stage === "init" || stage === "" ? (
          <CardDescription className="flex items-center gap-1.5 pt-1 text-xs">
            <Loader2 className="size-3.5 animate-spin text-primary" />
            {task.status === "running"
              ? "逆向智能体正在后台自动解包提取资产与指纹，请稍候…"
              : "点击右上角「启动」后，逆向智能体将自动解包并推进后续步骤。"}
          </CardDescription>
        ) : null}
      </CardHeader>

      {normCat === "firmware_device" && stage === "awaiting_scope_confirm" ? (
        <CardContent className="space-y-3 border-t border-amber-500/20 pt-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-medium text-amber-800 dark:text-amber-300">
              空间测绘智能体已完成检索，请确认允许继续验证的设备范围（未勾选设备绝不发包测试）：
            </div>
            {meta.cyberspace_error ? (
              <span className="text-amber-600 dark:text-amber-400">
                提示：{String(meta.cyberspace_error)}{" "}
                <Link href="/system/settings" className="underline">
                  去配置测绘引擎 Key
                </Link>
              </span>
            ) : null}
          </div>

          {/* Engine & Query Bar in case user wants to re-scout */}
          <div className="flex flex-wrap items-center gap-2">
            <Select value={editEngine} onValueChange={handleEngineSwitch}>
              <SelectTrigger className="h-8 w-28 bg-background text-xs uppercase">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ENGINES.map((e) => (
                  <SelectItem key={e} value={e} className="uppercase">
                    {e}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              className="h-8 min-w-[240px] flex-1 bg-background font-mono text-xs"
              value={editQuery}
              onChange={(e) => setEditQuery(e.target.value)}
              placeholder="逆向智能体自动生成的测绘指纹语法"
            />
            <Button size="sm" variant="outline" className="h-8 text-xs" disabled={rescouting} onClick={() => void handleRescout()}>
              {rescouting ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Radar className="mr-1 size-3.5" />}
              重新测绘
            </Button>
          </div>

          {candidates.length > 0 ? (
            <div className="space-y-2 rounded-lg border bg-background p-2.5">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">
                  测绘返回 {candidates.length} 台候选设备，当前已勾选{" "}
                  <strong className="text-foreground">{checkedUrls.size}</strong> 台
                </span>
                <div className="flex gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-[11px]"
                    onClick={() => setCheckedUrls(new Set(candidates.map((c) => c.url)))}
                  >
                    全选
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-[11px]"
                    onClick={() => setCheckedUrls(new Set())}
                  >
                    清空
                  </Button>
                </div>
              </div>
              <div className="max-h-52 space-y-1 overflow-y-auto">
                {candidates.map((c) => (
                  <label
                    key={c.url}
                    className="flex cursor-pointer items-center justify-between gap-2 rounded border px-2.5 py-1.5 hover:bg-muted/35"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Checkbox
                        checked={checkedUrls.has(c.url)}
                        onCheckedChange={(v) =>
                          setCheckedUrls((prev) => {
                            const next = new Set(prev);
                            if (v === true) next.add(c.url);
                            else next.delete(c.url);
                            return next;
                          })
                        }
                      />
                      <span className="truncate font-mono font-medium">{c.url}</span>
                      <span className="truncate text-[11px] text-muted-foreground">
                        {c.title || "-"} · {c.org || c.domain || c.ip}
                      </span>
                    </div>
                    <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                      {c.ip}:{c.port || "-"}
                    </Badge>
                  </label>
                ))}
              </div>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-8 flex-1 bg-background font-mono text-xs"
              placeholder="可选：补充已获授权的具体设备地址（逗号分隔，如 http://192.168.1.1:8080）"
              value={extraUrlInput}
              onChange={(e) => setExtraUrlInput(e.target.value)}
            />
            <Button size="sm" disabled={confirming} onClick={() => void handleConfirmAndContinue()}>
              {confirming ? (
                <Loader2 className="mr-1.5 size-3.5 animate-spin" />
              ) : (
                <CheckCircle2 className="mr-1.5 size-3.5" />
              )}
              确认范围并继续智能体验证
            </Button>
          </div>
        </CardContent>
      ) : null}
    </Card>
  );
}
