"use client";

import * as React from "react";
import {
  CheckCircle2,
  Compass,
  KeyRound,
  Loader2,
  Lock,
  Pause,
  Play,
  Plus,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Textarea } from "@/components/ui/textarea";
import {
  riddleApi,
  type ParseAuthBatchResult,
  type TaskCredentialItem,
  type TaskIntentsResponse,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const DIMENSION_OPTIONS = [
  { id: "recon", label: "资产与入口侦察" },
  { id: "js_contract", label: "前端路由与接口契约" },
  { id: "unauth_exposure", label: "未授权访问与配置暴露" },
  { id: "auth_idor", label: "多角色鉴权与越权隔离" },
  { id: "injection_rce", label: "服务端输入与参数边界" },
  { id: "file_transfer", label: "文件传输与路径边界" },
  { id: "business_logic", label: "业务状态机与流程一致性" },
  { id: "chain_escalate", label: "高危发现关联边界深挖" },
  { id: "audit_verify", label: "存量线索复核与证据闭环" },
];

const SOURCE_FORMAT_LABELS: Record<string, string> = {
  http_request: "HTTP 抓包",
  curl: "cURL",
  fetch: "fetch",
  natural_language: "自然语言",
  batch_line: "批量行",
};

function dimStateStyle(state: string): { label: string; cls: string } {
  switch (state) {
    case "finding":
      return { label: "已出洞", cls: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" };
    case "running":
      return { label: "专攻中", cls: "border-blue-500/50 bg-blue-500/10 text-blue-700 dark:text-blue-300" };
    case "done":
      return { label: "已核验", cls: "border-primary/40 bg-primary/5 text-foreground" };
    case "open":
      return { label: "待派发", cls: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300" };
    default:
      return { label: "未触达", cls: "border-border bg-muted/20 text-muted-foreground" };
  }
}

export function IntentFrontierPanel({
  taskId,
  data,
  onRefresh,
}: {
  taskId: string;
  data: TaskIntentsResponse | null;
  onRefresh: () => Promise<void> | void;
}) {
  const [planning, setPlanning] = React.useState(false);
  const [adding, setAdding] = React.useState(false);
  const [targetUrl, setTargetUrl] = React.useState("");
  const [dimension, setDimension] = React.useState("auth_idor");
  const [title, setTitle] = React.useState("");
  const [directive, setDirective] = React.useState("");

  const matrix = data?.coverage_matrix;
  const covPct = Math.round(Number(matrix?.coverage_ratio ?? 0) * 100);
  const items = data?.items ?? [];
  const todos = data?.planner_todo ?? [];

  const handleTriggerPlanner = async () => {
    setPlanning(true);
    try {
      const res = await riddleApi.triggerTaskPlanner(taskId);
      toast.success(`Planner 规划完成，新增 ${res.added} 条探索意图`);
      await onRefresh();
    } catch (err) {
      toast.error(`唤醒规划器失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setPlanning(false);
    }
  };

  const handleCreateIntent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || !title.trim()) {
      toast.error("请填写目标 URL 与专攻意图标题");
      return;
    }
    setAdding(true);
    try {
      await riddleApi.createTaskIntent(taskId, {
        target_url: targetUrl.trim(),
        dimension,
        title: title.trim(),
        directive: directive.trim() || title.trim(),
        priority: 180,
      });
      setTitle("");
      setDirective("");
      toast.success("探索意图已注入前沿队列");
      await onRefresh();
    } catch (err) {
      toast.error(`创建意图失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAdding(false);
    }
  };

  const handleControlIntent = async (intentId: string, action: "pause" | "resume" | "cancel" | "reopen") => {
    try {
      await riddleApi.controlTaskIntent(taskId, intentId, action);
      toast.success("意图状态已更新");
      await onRefresh();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* 9-Dimension Coverage Matrix */}
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Compass className="size-4 text-primary" /> 9 维纵深评估覆盖矩阵
              </CardTitle>
              <CardDescription className="text-xs">
                实时聚合各安全维度的意图派发进度与漏洞落盘覆盖度（已覆盖 {matrix?.covered_count ?? 0} / {matrix?.total_dimensions ?? 9} 维）
              </CardDescription>
            </div>
            <Button size="sm" onClick={() => void handleTriggerPlanner()} disabled={planning}>
              {planning ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Sparkles className="mr-1.5 size-3.5" />}
              立即唤醒 Planner 规划
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            <Progress value={covPct} className="h-1.5" />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {(matrix?.dimensions ?? []).map((d) => {
                const st = dimStateStyle(d.state);
                return (
                  <div key={d.dimension} className={cn("rounded-lg border p-2.5 text-xs transition-all", st.cls)}>
                    <div className="flex items-center justify-between gap-1 font-medium">
                      <span className="truncate">{d.label}</span>
                      <Badge variant="outline" className="h-4 px-1 text-[10px]">
                        {st.label}
                      </Badge>
                    </div>
                    <div className="mt-1 text-[11px] opacity-80">
                      意图 {d.total_intents} 条 · 产出 {d.findings_count} 洞
                    </div>
                  </div>
                );
              })}
            </div>

            {/* 2D Asset × Dimension Coverage Heatmap Matrix */}
            {(matrix?.asset_matrix?.rows?.length ?? 0) > 0 ? (
              <div className="space-y-2 pt-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium">
                    资产 × 维度二维覆盖矩阵（已触达单元格 {matrix?.asset_matrix?.covered_cells ?? 0} / {matrix?.asset_matrix?.total_cells ?? 0}）
                  </span>
                  <span className="text-[11px] text-muted-foreground">点击任意单元格可快捷填入右侧派单表单</span>
                </div>
                <div className="overflow-x-auto rounded-lg border">
                  <table className="w-full border-collapse text-[11px]">
                    <thead>
                      <tr className="border-b bg-muted/30">
                        <th className="px-2.5 py-1.5 text-left font-medium">资产域名</th>
                        {DIMENSION_OPTIONS.map((dimOpt) => (
                          <th key={dimOpt.id} className="px-1.5 py-1.5 text-center font-normal text-muted-foreground" title={dimOpt.label}>
                            {dimOpt.label.slice(0, 4)}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {(matrix?.asset_matrix?.rows ?? []).map((row) => (
                        <tr key={row.host} className="border-b last:border-b-0">
                          <td className="max-w-[180px] truncate px-2.5 py-1.5 font-mono font-medium">{row.host}</td>
                          {DIMENSION_OPTIONS.map((dimOpt) => {
                            const cellState = row.cells?.[dimOpt.id] ?? "untested";
                            const st = dimStateStyle(cellState);
                            return (
                              <td key={dimOpt.id} className="p-1 text-center">
                                <button
                                  type="button"
                                  title={`${row.host} · ${dimOpt.label}: ${st.label}`}
                                  onClick={() => {
                                    setTargetUrl(`https://${row.host}`);
                                    setDimension(dimOpt.id);
                                    setTitle(`[${row.host}] ${dimOpt.label}定向核查`);
                                  }}
                                  className={cn("w-full rounded border px-1 py-0.5 text-[10px] transition hover:opacity-80", st.cls)}
                                >
                                  {st.label}
                                </button>
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        {/* Natural-Language Live Directive Broadcast */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">自然语言实时指挥</CardTitle>
            <CardDescription className="text-xs">无需选维度填参数，一句话直接下发给蜂群自行拆解执行</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {todos.length > 0 ? (
              <div className="space-y-1.5 rounded-lg border bg-muted/20 p-2.5 text-xs">
                {todos.map((td) => (
                  <div key={td.id} className="flex items-center gap-2">
                    <CheckCircle2
                      className={cn(
                        "size-3.5 shrink-0",
                        td.status === "done"
                          ? "text-emerald-500"
                          : td.status === "in_progress"
                            ? "text-blue-500"
                            : "text-muted-foreground/50",
                      )}
                    />
                    <span className={cn("truncate", td.status === "done" && "line-through text-muted-foreground")}>
                      {td.title}
                    </span>
                  </div>
                ))}
              </div>
            ) : null}

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const text = directive.trim() || title.trim();
                if (!text) {
                  toast.error("请输入一句指挥指令");
                  return;
                }
                setAdding(true);
                try {
                  await riddleApi.createTaskIntent(taskId, {
                    target_url: targetUrl.trim() || "https://auto.local",
                    dimension: "auth_idor",
                    title: text.slice(0, 60),
                    directive: text,
                    priority: 220,
                  });
                  setTitle("");
                  setDirective("");
                  toast.success("指令已注入蜂群前沿队列");
                  await onRefresh();
                } catch (err) {
                  toast.error(`下发失败：${err instanceof Error ? err.message : String(err)}`);
                } finally {
                  setAdding(false);
                }
              }}
              className="space-y-2.5 pt-1"
            >
              <Textarea
                rows={5}
                placeholder={"例如：\n优先测订单导出接口的水平越权，带上刚贴的 user_b 会话；如果遇 403/429 自动降速并换代理。"}
                value={directive}
                onChange={(e) => setDirective(e.target.value)}
                className="text-xs leading-relaxed"
              />
              <Button type="submit" size="sm" className="w-full h-8 text-xs" disabled={adding}>
                {adding ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Sparkles className="mr-1.5 size-3.5" />}
                广播指令至智能体
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* ExplorationIntent Frontier Queue */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">探索意图前沿队列 ({items.length})</CardTitle>
          <CardDescription className="text-xs">
            展示每条探索意图的状态流转、已证实事实（facts）与确定性终态反思（reflection）
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {items.length === 0 ? (
            <div className="rounded-lg border border-dashed py-10 text-center text-xs text-muted-foreground">
              当前暂无探索意图。点击上方「立即唤醒 Planner 规划」或手动注入一条专攻意图。
            </div>
          ) : (
            items.map((it) => (
              <div key={it.id} className="space-y-2 rounded-xl border bg-muted/10 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {it.dimension_label}
                    </Badge>
                    <Badge variant={it.state === "running" ? "default" : "secondary"} className="text-[10px]">
                      {it.state}
                    </Badge>
                    <span className="font-semibold text-sm">{it.title}</span>
                    <span className="font-mono text-[11px] text-muted-foreground">{it.target_url}</span>
                  </div>
                  <div className="flex items-center gap-1">
                    {it.state === "open" || it.state === "running" ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => void handleControlIntent(it.id, "pause")}
                      >
                        <Pause className="mr-1 size-3" /> 暂停
                      </Button>
                    ) : null}
                    {it.state === "paused" ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => void handleControlIntent(it.id, "resume")}
                      >
                        <Play className="mr-1 size-3" /> 恢复
                      </Button>
                    ) : null}
                    {it.state === "done" || it.state === "exhausted" || it.state === "blocked" || it.state === "stopped" ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => void handleControlIntent(it.id, "reopen")}
                      >
                        <RotateCcw className="mr-1 size-3" /> 重开
                      </Button>
                    ) : null}
                    {it.state !== "stopped" && it.state !== "done" ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs text-destructive"
                        onClick={() => void handleControlIntent(it.id, "cancel")}
                      >
                        <Square className="mr-1 size-3" /> 终止
                      </Button>
                    ) : null}
                  </div>
                </div>

                {it.directive ? (
                  <div className="text-muted-foreground">
                    <span className="font-medium text-foreground">执行指令：</span>
                    {it.directive}
                  </div>
                ) : null}
                {it.facts?.length > 0 ? (
                  <div className="rounded-md bg-emerald-500/10 px-2.5 py-1.5 text-emerald-800 dark:text-emerald-300">
                    <span className="font-medium">已证实事实：</span>
                    {it.facts.join("；")}
                  </div>
                ) : null}
                {it.reflection ? (
                  <div className="rounded-md bg-muted/40 px-2.5 py-1.5 text-muted-foreground">
                    <span className="font-medium text-foreground">终态反思：</span>
                    {it.reflection}
                  </div>
                ) : null}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function CredentialVaultPanel({
  taskId,
  credentials,
  onRefresh,
}: {
  taskId: string;
  credentials: TaskCredentialItem[];
  onRefresh: () => Promise<void> | void;
}) {
  const [saving, setSaving] = React.useState(false);
  const [rawText, setRawText] = React.useState("");
  const [parsed, setParsed] = React.useState<ParseAuthBatchResult | null>(null);

  React.useEffect(() => {
    if (!rawText.trim()) {
      setParsed(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi.parseAuthBatch(rawText.trim()).then(setParsed).catch(() => setParsed(null));
    }, 380);
    return () => clearTimeout(timer);
  }, [rawText]);

  const handleSmartImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawText.trim()) {
      toast.error("请直接粘贴自然语言账号、Raw HTTP 抓包、cURL 或 fetch 代码");
      return;
    }
    setSaving(true);
    try {
      const res = await riddleApi.importSmartCredentials(taskId, rawText.trim());
      setRawText("");
      setParsed(null);
      toast.success(`已自动识别并加密注入 ${res.imported} 条凭据（实时热注入蜂群）`);
      await onRefresh();
    } catch (err) {
      toast.error(`智能导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleResetBreaker = async (credId: string) => {
    try {
      await riddleApi.resetTaskCredentialBreaker(taskId, credId);
      toast.success("已解除登录熔断状态");
      await onRefresh();
    } catch (err) {
      toast.error(`重置失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleDelete = async (credId: string) => {
    try {
      await riddleApi.deleteTaskCredential(taskId, credId);
      toast.success("凭据已销毁");
      await onRefresh();
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      {/* Zero-Form Smart Credential Paste */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Lock className="size-4 text-primary" /> 智能凭据直贴（热注入蜂群）
          </CardTitle>
          <CardDescription className="text-xs">
            无需手动填任何参数。直接粘贴自然语言多账号、登录后 Burp 原始请求、Copy as cURL 或 fetch，自动加密入库并同步到运行中的蜂群。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSmartImport(e)} className="space-y-3 text-xs">
            <Textarea
              rows={9}
              placeholder={"支持任意混合粘贴：\n\n管理员 admin 密码 Admin@123 登录 https://app.example.com/login\n\n普通用户A: alice/Pass123；用户B cookie: sid=xxx\n\ncurl 'https://app.example.com/api/me' -H 'Authorization: Bearer eyJ...'\n\nGET /api/profile HTTP/1.1\nHost: app.example.com\nCookie: SESSION=abc"}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              className="font-mono text-[11px] leading-relaxed"
            />
            {parsed && parsed.bindings.length > 0 ? (
              <div className="max-h-40 space-y-1.5 overflow-y-auto rounded-lg border bg-muted/15 p-2">
                <div className="text-[11px] font-medium text-muted-foreground">
                  实时预览（已脱敏 · 共识别 {parsed.parsed} 条）
                </div>
                {parsed.bindings.slice(0, 8).map((b, idx) => (
                  <div key={`${b.role_name || idx}-${idx}`} className="rounded border bg-background px-2 py-1 text-[11px]">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono font-semibold">{b.role_name || `role_${idx + 1}`}</span>
                      <Badge variant="outline" className="h-4 px-1 text-[9px]">
                        {SOURCE_FORMAT_LABELS[b.source_format || ""] || b.source_format || "已识别"}
                      </Badge>
                      {b.target && b.target !== "*" ? (
                        <span className="truncate font-mono text-[10px] text-muted-foreground">{b.target}</span>
                      ) : null}
                    </div>
                    <div className="truncate font-mono text-[10px] text-muted-foreground">{b.masked_preview}</div>
                  </div>
                ))}
              </div>
            ) : null}
            <Button type="submit" size="sm" className="w-full h-8 text-xs" disabled={saving}>
              {saving ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <KeyRound className="mr-1.5 size-3.5" />}
              自动识别并加密注入智能体
            </Button>
          </form>
        </CardContent>
      </Card>

      {/* Vault Credential List */}
      <Card className="lg:col-span-2">
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="size-4 text-emerald-500" /> 已托管测试角色凭据 ({credentials.length})
          </CardTitle>
          <CardDescription className="text-xs">
            Worker 通过 `session_login(credential_id)` 建立命名会话，并调用 `diff_http_responses` 开展多角色越权差分取证
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {credentials.length === 0 ? (
            <div className="rounded-lg border border-dashed py-12 text-center text-xs text-muted-foreground">
              尚未录入测试角色凭据。录入 `user_a` 与 `user_b`（或 `admin`）后即可自动启用双账号越权差分实证。
            </div>
          ) : (
            credentials.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-muted/10 p-3.5 text-xs">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-sm">{c.role_name}</span>
                    <Badge variant="outline" className="uppercase text-[10px]">
                      {c.auth_kind}
                    </Badge>
                    {c.totp_configured ? (
                      <Badge variant="secondary" className="text-[10px]">
                        TOTP 动态码已配
                      </Badge>
                    ) : null}
                    <Badge variant={c.breaker_open ? "destructive" : "default"} className="text-[10px]">
                      {c.breaker_open ? "熔断冷却中" : c.last_status}
                    </Badge>
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    ID: {c.id} · 范围: {c.target_scope}
                    {c.username ? ` · 账号: ${c.username}` : ""}
                    {c.login_url ? ` · 入口: ${c.login_url}` : ""}
                  </div>
                  {c.last_error ? <div className="text-[11px] text-destructive">最近异常：{c.last_error}</div> : null}
                  {c.note ? <div className="text-[11px] text-muted-foreground">{c.note}</div> : null}
                </div>
                <div className="flex items-center gap-1.5">
                  {c.breaker_open || c.breaker_failures > 0 ? (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => void handleResetBreaker(c.id)}
                    >
                      <RotateCcw className="mr-1 size-3" /> 解除熔断
                    </Button>
                  ) : null}
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 text-xs text-destructive"
                    onClick={() => void handleDelete(c.id)}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
