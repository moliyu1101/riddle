"use client";

import * as React from "react";
import { AlertTriangle, KeyRound, Pause, Play, Radio, RefreshCw, ScrollText, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, FilterBar, MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { sseUrl } from "@/lib/api";
import { riddleApi } from "@/lib/riddle-api";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";
import { v3Api, type V3AuditEvent, type V3Principal } from "@/lib/v3-api";

const LEVEL_TONE: Record<string, string> = {
  error: "text-rose-600 dark:text-rose-400",
  warn: "text-amber-600 dark:text-amber-400",
  info: "text-foreground/80",
};

export default function RuntimeLogsPage() {
  const [stats, setStats] = React.useState<{ total: number; errors: number; warns: number } | null>(null);
  const [logs, setLogs] = React.useState<Array<Record<string, unknown>>>([]);
  const [level, setLevel] = React.useState("all");
  const [search, setSearch] = React.useState("");
  const [loading, setLoading] = React.useState(true);

  const [streamLines, setStreamLines] = React.useState<LogLine[]>([]);
  const [paused, setPaused] = React.useState(false);
  const [connected, setConnected] = React.useState(false);
  const [streamQuery, setStreamQuery] = React.useState("");
  const pausedRef = React.useRef(false);
  pausedRef.current = paused;

  const [auditEvents, setAuditEvents] = React.useState<V3AuditEvent[]>([]);
  const [principals, setPrincipals] = React.useState<V3Principal[]>([]);
  const [newName, setNewName] = React.useState("");
  const [newRole, setNewRole] = React.useState("reviewer");
  const [issuing, setIssuing] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, lRes, aRes, pRes] = await Promise.allSettled([
        riddleApi.getRuntimeLogStats(),
        riddleApi.listRuntimeLogs({ level: level === "all" ? undefined : level, q: search || undefined, limit: 150 }),
        v3Api.listAuditEvents(80),
        v3Api.listPrincipals(),
      ]);
      if (sRes.status === "fulfilled") setStats(sRes.value);
      if (lRes.status === "fulfilled") setLogs((lRes.value.items ?? []) as Array<Record<string, unknown>>);
      if (aRes.status === "fulfilled") setAuditEvents(aRes.value.items ?? []);
      if (pRes.status === "fulfilled") setPrincipals(pRes.value.items ?? []);
    } finally {
      setLoading(false);
    }
  }, [level, search]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  React.useEffect(() => {
    let es: EventSource | null = null;
    try {
      es = new EventSource(sseUrl("/api/logs/stream"));
      es.onopen = () => setConnected(true);
      es.onerror = () => setConnected(false);
      es.onmessage = (ev) => {
        if (pausedRef.current) return;
        try {
          const parsed = JSON.parse(ev.data) as LogLine;
          setStreamLines((prev) => [...prev.slice(-399), parsed]);
        } catch {
          // ignore non-json heartbeat
        }
      };
    } catch {
      setConnected(false);
    }
    return () => {
      es?.close();
    };
  }, []);

  const handleIssue = async () => {
    if (!newName.trim()) return;
    setIssuing(true);
    try {
      const prn = await v3Api.createPrincipal(newName.trim(), newRole);
      toast.success(`已签发主体 ${prn.name}（令牌仅展示一次）`, { description: prn.token });
      setNewName("");
      await loadAll();
    } catch (e) {
      toast.error(`签发失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIssuing(false);
    }
  };

  const handleRevoke = async (id: string) => {
    try {
      await v3Api.revokePrincipal(id);
      toast.success("已吊销主体令牌");
      await loadAll();
    } catch (e) {
      toast.error(`吊销失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const filteredStream = streamQuery
    ? streamLines.filter((l) => `${l.text || ""} ${l.tag || ""}`.toLowerCase().includes(streamQuery.toLowerCase()))
    : streamLines;

  return (
    <WorkspacePage
      title="日志、审计与 RBAC"
      badge="AUDIT"
      description="统一排查运行异常日志、实时 SSE 日志流、不可篡改操作审计与多主体访问令牌。"
      actions={
        <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw className={cn("size-3.5", loading && "animate-spin")} /> 刷新
        </Button>
      }
    >
      <MetricStrip
        items={[
          { label: "异常日志总数", value: stats?.total ?? 0, hint: `错误 ${stats?.errors ?? 0} · 告警 ${stats?.warns ?? 0}`, icon: AlertTriangle, accentClass: "text-amber-500" },
          { label: "审计事件", value: auditEvents.length, hint: "最近 80 条不可篡改操作记录", icon: ShieldCheck, accentClass: "text-emerald-500" },
          { label: "RBAC 主体", value: principals.filter((p) => p.enabled).length, hint: `共 ${principals.length} 个已登记主体`, icon: KeyRound, accentClass: "text-primary" },
          { label: "实时日志流", value: connected ? "已连接" : "重连中", hint: `缓冲区 ${streamLines.length} 行`, icon: Radio, accentClass: connected ? "text-emerald-500" : "text-muted-foreground" },
        ]}
      />

      <Tabs defaultValue="anomalies" className="space-y-4">
        <TabsList>
          <TabsTrigger value="anomalies" className="gap-1.5 text-xs">
            <AlertTriangle className="size-3.5" /> 运行异常
          </TabsTrigger>
          <TabsTrigger value="stream" className="gap-1.5 text-xs">
            <Radio className="size-3.5" /> 实时流
          </TabsTrigger>
          <TabsTrigger value="audit" className="gap-1.5 text-xs">
            <ScrollText className="size-3.5" /> 审计流水
          </TabsTrigger>
          <TabsTrigger value="rbac" className="gap-1.5 text-xs">
            <KeyRound className="size-3.5" /> RBAC 令牌
          </TabsTrigger>
        </TabsList>

        <TabsContent value="anomalies" className="space-y-3">
          <FilterBar
            tabs={[
              { value: "all", label: "全部" },
              { value: "error", label: "错误", count: stats?.errors ?? 0 },
              { value: "warn", label: "告警", count: stats?.warns ?? 0 },
            ]}
            activeTab={level}
            onTabChange={setLevel}
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="搜索日志消息…"
          />
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            {logs.length === 0 ? (
              <EmptyCanvas icon={ShieldCheck} title="暂无异常日志" description="当前运行状态良好。" className="rounded-none border-0 py-10" />
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="bg-muted/30">
                      <TableHead className="w-24 text-xs">级别</TableHead>
                      <TableHead className="w-32 text-xs">来源</TableHead>
                      <TableHead className="text-xs">详情</TableHead>
                      <TableHead className="w-40 text-right text-xs">时间</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {logs.slice(0, 100).map((row, i) => {
                      const lv = String(row.level ?? "info").toLowerCase();
                      return (
                        <TableRow key={String(row.id ?? i)} className="text-xs">
                          <TableCell>
                            <Badge variant={lv === "error" ? "destructive" : "outline"} className="font-mono text-[10px] uppercase">
                              {lv}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-[11px] text-muted-foreground">{String(row.agent ?? row.source ?? "-")}</TableCell>
                          <TableCell className={cn("font-mono text-[11px]", LEVEL_TONE[lv])}>{String(row.message ?? row.msg ?? "")}</TableCell>
                          <TableCell className="text-right font-mono text-[11px] text-muted-foreground">{String(row.ts ?? row.created_at ?? "").slice(0, 19)}</TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="stream" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Input
              value={streamQuery}
              onChange={(e) => setStreamQuery(e.target.value)}
              placeholder="过滤实时输出关键字…"
              className="h-8 w-full text-xs sm:w-64"
            />
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => setPaused((v) => !v)}>
                {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
                {paused ? "继续" : "暂停"}
              </Button>
              <Button variant="ghost" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => setStreamLines([])}>
                <Trash2 className="size-3.5" /> 清屏
              </Button>
            </div>
          </div>
          <div className="max-h-[520px] overflow-y-auto rounded-xl border border-border/80 bg-card p-3 font-mono text-[11px] leading-relaxed">
            {filteredStream.length === 0 ? (
              <p className="py-6 text-center text-muted-foreground">等待实时日志流输出…</p>
            ) : (
              filteredStream.map((l, idx) => (
                <div key={idx} className={cn("border-b border-border/30 py-0.5 last:border-0", LEVEL_TONE[(l.level || "info").toLowerCase()])}>
                  <span className="mr-2 text-muted-foreground">{String(l.ts || "").slice(11, 19)}</span>
                  <span className="mr-2 font-semibold">[{l.level || "INFO"}]</span>
                  <span>{l.text}</span>
                </div>
              ))
            )}
          </div>
        </TabsContent>

        <TabsContent value="audit" className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {auditEvents.length === 0 ? (
            <EmptyCanvas icon={ScrollText} title="暂无审计事件" description="关键平台操作与任务变更将自动写入不可篡改审计表。" className="rounded-none border-0 py-10" />
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/30">
                    <TableHead className="text-xs">动作</TableHead>
                    <TableHead className="text-xs">操作主体</TableHead>
                    <TableHead className="text-xs">资源</TableHead>
                    <TableHead className="text-xs">结果</TableHead>
                    <TableHead className="text-right text-xs">时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {auditEvents.map((ev) => (
                    <TableRow key={ev.id} className="text-xs">
                      <TableCell className="font-mono font-medium text-primary">{ev.action}</TableCell>
                      <TableCell className="font-mono text-[11px]">{ev.actor}{ev.role ? ` (${ev.role})` : ""}</TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">{ev.resource_type}{ev.resource_id ? `:${ev.resource_id}` : ""}</TableCell>
                      <TableCell>
                        <Badge variant={ev.outcome === "ok" ? "secondary" : "destructive"} className="text-[10px]">{ev.outcome}</Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono text-[11px] text-muted-foreground">{ev.created_at.slice(0, 19)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </TabsContent>

        <TabsContent value="rbac" className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-border/80 bg-card p-4">
            <Input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="主体名称（如 ci-pipeline / sec-reviewer）"
              className="h-8 max-w-xs text-xs"
            />
            <Select value={newRole} onValueChange={setNewRole}>
              <SelectTrigger className="h-8 w-36 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="admin">admin</SelectItem>
                <SelectItem value="operator">operator</SelectItem>
                <SelectItem value="reviewer">reviewer</SelectItem>
                <SelectItem value="auditor">auditor</SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" className="h-8 text-xs" disabled={issuing || !newName.trim()} onClick={() => void handleIssue()}>
              签发令牌
            </Button>
          </div>

          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            {principals.length === 0 ? (
              <EmptyCanvas icon={KeyRound} title="尚未签发多主体令牌" description="可按角色签发最小权限 API 令牌供 CI/CD 或协作方调用。" className="rounded-none border-0 py-10" />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/30">
                    <TableHead className="text-xs">名称</TableHead>
                    <TableHead className="text-xs">角色</TableHead>
                    <TableHead className="text-xs">状态</TableHead>
                    <TableHead className="text-xs">创建时间</TableHead>
                    <TableHead className="text-right text-xs">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {principals.map((p) => (
                    <TableRow key={p.id} className="text-xs">
                      <TableCell className="font-medium">{p.name}</TableCell>
                      <TableCell><Badge variant="outline" className="font-mono text-[10px]">{p.role}</Badge></TableCell>
                      <TableCell><Badge variant={p.enabled ? "default" : "secondary"} className="text-[10px]">{p.enabled ? "启用" : "已吊销"}</Badge></TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">{p.created_at.slice(0, 19)}</TableCell>
                      <TableCell className="text-right">
                        {p.enabled ? (
                          <Button variant="ghost" size="sm" className="h-7 text-xs text-destructive" onClick={() => void handleRevoke(p.id)}>
                            吊销
                          </Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
