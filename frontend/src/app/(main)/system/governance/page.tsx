"use client";

import * as React from "react";
import { Activity, KeyRound, Loader2, RefreshCw, ShieldCheck, SlidersHorizontal, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { downloadWithAuth, riddleFetch } from "@/lib/riddle-api";

type OpsecPolicy = { ua: string; stripped_env_count: number; cleanup_checklist: string[] };
type QuotaRow = { id: string; profile?: string; provider: string; model: string; window_hours: number; max_tokens: number; max_calls: number };
type RecordRow = { id: number; task_id: string; model: string; total_tokens: number; ok: number; error: string };
type ScopePolicy = { mode: string; modes: string[]; danger_rules: string[] };
type TlsCaInfo = { exists?: boolean; fingerprint_sha256?: string; not_after?: string; cert_path?: string };
type ReconApproval = { id: string; host: string; status: string; expires_at?: string };

export default function GovernancePage() {
  const [opsec, setOpsec] = React.useState<OpsecPolicy | null>(null);
  const [quotas, setQuotas] = React.useState<QuotaRow[]>([]);
  const [records, setRecords] = React.useState<RecordRow[]>([]);
  const [scopePolicy, setScopePolicy] = React.useState<ScopePolicy | null>(null);
  const [tlsInfo, setTlsInfo] = React.useState<TlsCaInfo | null>(null);
  const [reconApprovals, setReconApprovals] = React.useState<ReconApproval[]>([]);
  const [loading, setLoading] = React.useState(false);

  const [qProfile, setQProfile] = React.useState("");
  const [qProvider, setQProvider] = React.useState("*");
  const [qModel, setQModel] = React.useState("*");
  const [qWindow, setQWindow] = React.useState("24");
  const [qMaxTokens, setQMaxTokens] = React.useState("0");
  const [qMaxCalls, setQMaxCalls] = React.useState("0");
  const [scopeTask, setScopeTask] = React.useState("");
  const [tlsHost, setTlsHost] = React.useState("localhost");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [op, qs, recs, sp, tls, recon] = await Promise.all([
        riddleFetch<OpsecPolicy>("/p2/opsec/policy").catch(() => null),
        riddleFetch<{ items: QuotaRow[] }>("/p2/llm/quotas").catch(() => ({ items: [] })),
        riddleFetch<{ items: RecordRow[] }>("/p2/llm/records?limit=15").catch(() => ({ items: [] })),
        riddleFetch<ScopePolicy>("/p4/scope/auto-approve/policy").catch(() => null),
        riddleFetch<TlsCaInfo>("/p2/tls/ca?include_pem=false").catch(() => null),
        riddleFetch<{ items: ReconApproval[] }>("/p4/internal-recon/approvals").catch(() => ({ items: [] })),
      ]);
      setOpsec(op);
      setQuotas(qs.items || []);
      setRecords(recs.items || []);
      setScopePolicy(sp);
      setTlsInfo(tls);
      setReconApprovals(recon.items || []);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <WorkspacePage
      title="配额治理"
      description="统一管理模型调用配额、OPSEC 凭据剥离、TLS/CA 证书与自主扩面策略。"
      actions={
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <RefreshCw className="mr-1.5 size-3.5" />}
          刷新
        </Button>
      }
    >
      <MetricStrip
        items={[
          { label: "配额策略", value: quotas.length, icon: SlidersHorizontal, hint: `近期调用 ${records.length} 条` },
          { label: "敏感变量剥离", value: opsec?.stripped_env_count ?? 0, icon: ShieldCheck, accentClass: "text-emerald-500", hint: "子进程零凭据泄露" },
          { label: "TLS CA 状态", value: tlsInfo?.exists ? "已就绪" : "待生成", icon: KeyRound, hint: tlsInfo?.not_after || "点击下载自动签发" },
          { label: "扩面模式", value: scopePolicy?.mode || "strict", icon: Activity, hint: `内网审批 ${reconApprovals.length} 项` },
        ]}
      />

      <Tabs defaultValue="quotas" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="quotas" className="h-7 px-3 text-xs">模型配额 ({quotas.length})</TabsTrigger>
          <TabsTrigger value="opsec" className="h-7 px-3 text-xs">OPSEC 与扩面</TabsTrigger>
          <TabsTrigger value="tls" className="h-7 px-3 text-xs">TLS / CA 证书</TabsTrigger>
        </TabsList>

        <TabsContent value="quotas" className="space-y-4">
          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <div className="grid gap-2.5 sm:grid-cols-3 lg:grid-cols-7">
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">Profile</Label><Input className="h-8 text-xs" placeholder="留空不限" value={qProfile} onChange={(e) => setQProfile(e.target.value)} /></div>
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">Provider</Label><Input className="h-8 text-xs" value={qProvider} onChange={(e) => setQProvider(e.target.value)} /></div>
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">Model</Label><Input className="h-8 text-xs" value={qModel} onChange={(e) => setQModel(e.target.value)} /></div>
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">窗口(h)</Label><Input className="h-8 text-xs" value={qWindow} onChange={(e) => setQWindow(e.target.value)} /></div>
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">Token 上限</Label><Input className="h-8 text-xs" value={qMaxTokens} onChange={(e) => setQMaxTokens(e.target.value)} /></div>
              <div className="space-y-1"><Label className="text-[11px] text-muted-foreground">调用上限</Label><Input className="h-8 text-xs" value={qMaxCalls} onChange={(e) => setQMaxCalls(e.target.value)} /></div>
              <div className="flex items-end">
                <Button
                  size="sm"
                  className="h-8 w-full text-xs"
                  onClick={async () => {
                    const res = await riddleFetch<{ ok: boolean; error?: string }>("/p2/llm/quotas", {
                      method: "POST",
                      body: JSON.stringify({
                        profile: qProfile,
                        provider: qProvider || "*",
                        model: qModel || "*",
                        window_hours: Number(qWindow || 24),
                        max_tokens: Number(qMaxTokens || 0),
                        max_calls: Number(qMaxCalls || 0),
                      }),
                    });
                    if (!res.ok) toast.error(res.error || "保存失败");
                    else {
                      toast.success("配额已保存");
                      await load();
                    }
                  }}
                >
                  添加配额
                </Button>
              </div>
            </div>

            <div className="space-y-1.5 pt-2">
              {quotas.length === 0 ? (
                <p className="text-muted-foreground">暂无配额限制</p>
              ) : (
                quotas.map((q) => (
                  <div key={q.id} className="flex items-center justify-between rounded-lg border bg-muted/15 px-3 py-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {q.profile ? <Badge>{q.profile}</Badge> : null}
                      <Badge variant="outline" className="font-mono text-[10px]">{q.provider}</Badge>
                      <Badge variant="outline" className="font-mono text-[10px]">{q.model}</Badge>
                      <span className="text-muted-foreground">{q.window_hours}h · token≤{q.max_tokens} · calls≤{q.max_calls}</span>
                    </div>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7 text-destructive"
                      onClick={async () => {
                        await riddleFetch(`/p2/llm/quotas/${encodeURIComponent(q.id)}`, { method: "DELETE" });
                        await load();
                      }}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="space-y-1.5 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <div className="mb-2 font-semibold text-sm">近期调用流水</div>
            {records.length === 0 ? (
              <p className="text-muted-foreground">暂无记录</p>
            ) : (
              records.map((r) => (
                <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/10 px-3 py-1.5 font-mono text-[11px]">
                  <span>{r.model || "-"}</span>
                  <span className={r.ok ? "text-emerald-600" : "text-rose-600"}>{r.ok ? "ok" : "fail"}</span>
                  <span>{r.total_tokens} tok</span>
                  <span className="text-muted-foreground">{r.task_id || "-"}</span>
                </div>
              ))
            )}
          </div>
        </TabsContent>

        <TabsContent value="opsec" className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-2 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <h2 className="font-semibold text-sm">OPSEC 脱敏策略</h2>
            {opsec ? (
              <>
                <div className="break-all text-muted-foreground">统一 UA：<code className="font-mono text-foreground">{opsec.ua}</code></div>
                <div>已剥离敏感环境变量：<span className="font-mono font-semibold">{opsec.stripped_env_count}</span></div>
                <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                  {opsec.cleanup_checklist.map((x) => <li key={x}>{x}</li>)}
                </ul>
              </>
            ) : (
              <p className="text-muted-foreground">加载中…</p>
            )}
          </div>

          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <h2 className="font-semibold text-sm">范围自主扩面审批</h2>
            <p className="text-muted-foreground">当前策略：<Badge>{scopePolicy?.mode || "strict"}</Badge></p>
            <div className="flex gap-2">
              <Input className="h-8 text-xs" placeholder="输入任务 ID" value={scopeTask} onChange={(e) => setScopeTask(e.target.value)} />
              <Button
                size="sm"
                className="h-8 text-xs"
                onClick={async () => {
                  if (!scopeTask.trim()) return;
                  await riddleFetch(`/p4/tasks/${encodeURIComponent(scopeTask.trim())}/scope-candidates/auto-approve`, {
                    method: "POST",
                    body: JSON.stringify({ mode: "" }),
                  });
                  toast.success("已执行自主扩面审批");
                }}
              >
                执行审批
              </Button>
            </div>
            {reconApprovals.length > 0 ? (
              <div className="space-y-1.5 border-t pt-3">
                {reconApprovals.map((a) => (
                  <div key={a.id} className="flex items-center justify-between rounded-lg border bg-muted/15 px-3 py-2">
                    <span className="font-mono">{a.host}</span>
                    <div className="flex items-center gap-1.5">
                      <Badge variant="outline" className="text-[10px]">{a.status}</Badge>
                      {a.status === "pending" ? (
                        <Button
                          size="sm"
                          className="h-6 px-2 text-[11px]"
                          onClick={async () => {
                            await riddleFetch(`/p4/internal-recon/approvals/${encodeURIComponent(a.id)}/decide`, {
                              method: "POST",
                              body: JSON.stringify({ approve: true, note: "批准" }),
                            });
                            await load();
                          }}
                        >
                          批准
                        </Button>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </TabsContent>

        <TabsContent value="tls">
          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <h2 className="font-semibold text-sm">本地 MITM CA 证书</h2>
            {tlsInfo?.exists ? (
              <div className="space-y-1 rounded-lg border bg-muted/15 p-3 font-mono text-[11px]">
                <div>SHA-256: {tlsInfo.fingerprint_sha256}</div>
                <div>有效期至: {tlsInfo.not_after}</div>
              </div>
            ) : (
              <p className="text-muted-foreground">CA 暂未生成，下载时自动初始化。</p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => void downloadWithAuth("/p2/tls/ca.pem", "riddle-mitm-ca.pem")}>
                下载 CA (.pem)
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={async () => {
                  if (!window.confirm("确定轮换本地 CA？")) return;
                  await riddleFetch("/p2/tls/ca/rotate", { method: "POST", body: JSON.stringify({ confirm: true, days: 3650 }) });
                  toast.success("已轮换 CA");
                  await load();
                }}
              >
                轮换 CA
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2 border-t pt-3">
              <Input className="h-8 w-56 font-mono text-xs" value={tlsHost} onChange={(e) => setTlsHost(e.target.value)} />
              <Button
                size="sm"
                className="h-8 text-xs"
                onClick={async () => {
                  await riddleFetch("/p2/tls/self-signed", { method: "POST", body: JSON.stringify({ hostname: tlsHost.trim() || "localhost", days: 365 }) });
                  toast.success("已生成自签服务证书");
                }}
              >
                生成自签证书
              </Button>
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
