"use client";

import * as React from "react";
import Link from "next/link";
import {
  Activity,
  Building2,
  Check,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  riddleApi,
  riddleFetch,
  type AssetCompanyItem,
  type FusionConfigState,
  type InterceptItem,
  type RiddleFinding,
  type RiddleTask,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

function extractFindingsArray(res: { items?: RiddleFinding[] } | RiddleFinding[]): RiddleFinding[] {
  return Array.isArray(res) ? res : res.items ?? [];
}

export default function InterceptAndGatesPage() {
  const [fusionCfg, setFusionCfg] = React.useState<FusionConfigState | null>(null);
  const [savingGate, setSavingGate] = React.useState(false);
  const [loading, setLoading] = React.useState(true);

  const [intercepts, setIntercepts] = React.useState<InterceptItem[]>([]);
  const [selectedItem, setSelectedItem] = React.useState<InterceptItem | null>(null);
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [findings, setFindings] = React.useState<RiddleFinding[]>([]);
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [companies, setCompanies] = React.useState<AssetCompanyItem[]>([]);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [cfgRes, listRes, taskList, compRes] = await Promise.all([
        riddleApi.getFusionConfig(),
        riddleApi.listIntercepts({ status: statusFilter }),
        riddleApi.listTasks(),
        riddleApi.listAssetCompanies().catch(() => ({ companies: [] })),
      ]);
      setFusionCfg(cfgRes.config);
      const list = listRes.items ?? [];
      setIntercepts(list);
      if (list.length > 0) setSelectedItem((prev) => prev ?? list[0]);
      setTasks(taskList);
      setCompanies(compRes.companies ?? []);

      const perTask = await Promise.allSettled(
        taskList.slice(0, 12).map((t) => riddleApi.listTaskFindings(t.id, { limit: 100 })),
      );
      const merged: RiddleFinding[] = [];
      for (const r of perTask) {
        if (r.status === "fulfilled") merged.push(...extractFindingsArray(r.value));
      }
      setFindings(merged);
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleToggleGate = async (
    key: "evidence_gate_hard" | "scope_guard_hard" | "traffic_enabled",
    val: boolean,
  ) => {
    setSavingGate(true);
    try {
      const res = await riddleApi.putFusionConfig({ [key]: val });
      setFusionCfg(res.config);
      toast.success("硬闸门策略已更新");
    } finally {
      setSavingGate(false);
    }
  };

  const handleDecide = async (item: InterceptItem, decision: "approved" | "rejected") => {
    await riddleApi.decideIntercept(item.id, decision, decision === "approved" ? "人工核准" : "人工拒绝");
    toast.success(decision === "approved" ? "已批准放行" : "已拒绝");
    await loadAll();
  };

  const pendingCount = intercepts.filter((it) => it.status === "pending").length;
  const passedEvidenceCount = findings.filter((f) => Boolean(f.fusion_evidence?.passed)).length;

  return (
    <WorkspacePage
      title="边界审批"
      description="管控三大安全硬闸门、越界高危动作审批队列与 L1–L4 证据门禁审计。"
      actions={
        <>
          <Button
            size="sm"
            variant="outline"
            onClick={async () => {
              const res = await riddleFetch<{ swept: number }>("/fusion/intercept/sweep", { method: "POST" });
              toast.success(res.swept > 0 ? `已收口 ${res.swept} 条超时审批` : "无超时待审批项");
              await loadAll();
            }}
          >
            超时收口
          </Button>
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw className={cn("mr-1.5 size-3.5", loading && "animate-spin")} /> 刷新
          </Button>
        </>
      }
    >
      {/* 3 Hard Gate Toggle Cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {[
          { key: "evidence_gate_hard" as const, icon: ShieldCheck, color: "text-emerald-500", title: "证据硬闸门", desc: "未达 L2–L4 机械凭据不自动通过" },
          { key: "scope_guard_hard" as const, icon: ShieldAlert, color: "text-sky-500", title: "范围硬守卫", desc: "非授权域外资产禁止写入报告" },
          { key: "traffic_enabled" as const, icon: Activity, color: "text-violet-500", title: "实证流量留痕", desc: "逐请求落盘 JSONL 证据链" },
        ].map((g) => (
          <div key={g.key} className="flex items-center justify-between gap-3 rounded-xl border border-border/80 bg-card p-4">
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-1.5 font-semibold text-xs">
                <g.icon className={cn("size-4 shrink-0", g.color)} />
                {g.title}
              </div>
              <div className="truncate text-[11px] text-muted-foreground">{g.desc}</div>
            </div>
            <Switch
              disabled={savingGate || !fusionCfg}
              checked={Boolean(fusionCfg?.[g.key])}
              onCheckedChange={(v) => void handleToggleGate(g.key, v)}
            />
          </div>
        ))}
      </div>

      <Tabs defaultValue="queue" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="queue" className="h-7 gap-1.5 px-3 text-xs">
            审批队列 ({intercepts.length})
            {pendingCount > 0 ? <span className="rounded-full bg-amber-500 px-1.5 py-0 text-[10px] text-white">{pendingCount}</span> : null}
          </TabsTrigger>
          <TabsTrigger value="evidence" className="h-7 px-3 text-xs">
            证据审计 ({passedEvidenceCount}/{findings.length})
          </TabsTrigger>
          <TabsTrigger value="scope" className="h-7 px-3 text-xs">
            授权边界 ({tasks.length + companies.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="queue" className="space-y-3">
          <div className="flex justify-end">
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="h-8 w-32 bg-background text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="pending">待审批</SelectItem>
                <SelectItem value="approved">已放行</SelectItem>
                <SelectItem value="rejected">已拒绝</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <SplitPane
            className="min-h-[420px] lg:grid-cols-[minmax(320px,420px)_minmax(0,1fr)]"
            left={
              <div className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
                {intercepts.length === 0 ? (
                  <div className="p-6">
                    <EmptyCanvas icon={ShieldCheck} title="队列为空" description="当前无越界或高危待审批动作。" />
                  </div>
                ) : (
                  intercepts.map((it) => (
                    <button
                      key={it.id}
                      type="button"
                      onClick={() => setSelectedItem(it)}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        selectedItem?.id === it.id ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-1.5">
                        <Badge variant={it.verdict === "deny" ? "destructive" : "secondary"} className="h-4 px-1 text-[9px]">
                          {it.verdict}
                        </Badge>
                        <Badge variant={it.status === "pending" ? "outline" : "default"} className="h-4 px-1 text-[9px]">
                          {it.status}
                        </Badge>
                        <span className="ml-auto font-mono text-[10px] text-muted-foreground">{it.tool}</span>
                      </div>
                      <code className="truncate font-mono text-xs">{it.command}</code>
                    </button>
                  ))
                )}
              </div>
            }
            right={
              !selectedItem ? (
                <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
                  选择左侧拦截条目查看原因并执行放行/拒绝。
                </div>
              ) : (
                <div className="space-y-4 p-5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Badge variant={selectedItem.verdict === "deny" ? "destructive" : "secondary"}>{selectedItem.verdict}</Badge>
                      <Badge variant="outline">{selectedItem.status}</Badge>
                      <span className="font-mono text-muted-foreground">{selectedItem.tool}</span>
                    </div>
                    {selectedItem.status === "pending" ? (
                      <div className="flex gap-2">
                        <Button size="sm" className="h-7 gap-1 text-xs" onClick={() => void handleDecide(selectedItem, "approved")}>
                          <Check className="size-3" /> 放行
                        </Button>
                        <Button size="sm" variant="destructive" className="h-7 gap-1 text-xs" onClick={() => void handleDecide(selectedItem, "rejected")}>
                          <X className="size-3" /> 拒绝
                        </Button>
                      </div>
                    ) : null}
                  </div>
                  <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-xl border bg-muted/25 p-4 font-mono text-xs">
                    {selectedItem.command}
                  </pre>
                  <div className="rounded-xl border bg-muted/15 p-3 text-muted-foreground">
                    拦截原因：{selectedItem.reason || "命中安全护栏规则"}
                  </div>
                </div>
              )
            }
          />
        </TabsContent>

        <TabsContent value="evidence">
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>漏洞</TableHead>
                  <TableHead>等级</TableHead>
                  <TableHead>L1–L4 门禁</TableHead>
                  <TableHead className="text-right">详情</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.slice(0, 60).map((f) => (
                  <TableRow key={f.id}>
                    <TableCell className="max-w-[320px] truncate text-xs font-medium">{f.title}</TableCell>
                    <TableCell>
                      <StatusBadge domain="severity" value={f.review?.effective_severity || f.severity_claimed} />
                    </TableCell>
                    <TableCell>
                      <Badge variant={f.fusion_evidence?.passed ? "default" : "destructive"} className="text-[10px]">
                        {f.fusion_evidence?.tier_label || f.fusion_evidence?.tier || "待评估"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="ghost" className="h-7 text-xs" asChild>
                        <Link href={`/function/findings/detail?id=${encodeURIComponent(f.id)}`}>
                          查看 <ExternalLink className="ml-1 size-3" />
                        </Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        <TabsContent value="scope" className="grid gap-4 lg:grid-cols-2">
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <div className="flex items-center gap-2 border-b px-4 py-3 font-semibold text-xs">
              <Target className="size-4 text-primary" /> 评估任务范围 ({tasks.length})
            </div>
            <div className="divide-y divide-border/50 text-xs">
              {tasks.slice(0, 15).map((t) => (
                <div key={t.id} className="flex items-center justify-between gap-2 px-4 py-2.5">
                  <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`} className="truncate font-medium hover:text-primary">
                    {t.name}
                  </Link>
                  <Badge variant="outline" className="shrink-0 text-[10px]">{t.guard_ops?.length ?? 0} 红线</Badge>
                </div>
              ))}
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <div className="flex items-center gap-2 border-b px-4 py-3 font-semibold text-xs">
              <Building2 className="size-4 text-primary" /> 主体授权边界 ({companies.length})
            </div>
            <div className="divide-y divide-border/50 text-xs">
              {companies.length === 0 ? (
                <div className="p-6 text-center text-muted-foreground">暂无主体规则</div>
              ) : (
                companies.map((c) => (
                  <div key={c.id} className="flex items-center justify-between gap-2 px-4 py-2.5">
                    <span className="font-medium">{c.name}</span>
                    <span className="font-mono text-muted-foreground">{c.asset_count} 资产</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
