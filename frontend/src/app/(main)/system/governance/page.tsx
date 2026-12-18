"use client";

import * as React from "react";
import { Loader2, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { downloadWithAuth, riddleFetch } from "@/lib/riddle-api";
import { useT } from "@/lib/i18n";

type OpsecPolicy = { ua: string; stripped_env_count: number; cleanup_checklist: string[] };
type QuotaRow = { id: string; profile?: string; provider: string; model: string; window_hours: number; max_tokens: number; max_calls: number; enabled: boolean };
type RecordRow = { id: number; task_id: string; provider: string; model: string; total_tokens: number; ok: number; error: string; created_at: string };
type ScopePolicy = { mode: string; modes: string[]; danger_rules: string[] };
type DoctorItem = { id: string; name: string; category: string; installed: boolean; purpose: string };
type TlsCaInfo = {
  ok?: boolean;
  exists?: boolean;
  fingerprint_sha256?: string;
  not_after?: string;
  cert_path?: string;
  key_path?: string;
  serial?: string;
  created?: boolean;
  error?: string;
};
type TlsServerCert = {
  ok?: boolean;
  hostname?: string;
  cert_path?: string;
  key_path?: string;
  fingerprint_sha256?: string;
  not_after?: string;
};
type ReconApproval = {
  id: string;
  host: string;
  task_id?: string;
  status: string;
  expires_at?: string;
  note?: string;
  plan?: { steps?: Array<{ step_id: string; service: string; port: number }> };
};

export default function GovernancePage() {
  const t = useT();
  const [opsec, setOpsec] = React.useState<OpsecPolicy | null>(null);
  const [quotas, setQuotas] = React.useState<QuotaRow[]>([]);
  const [records, setRecords] = React.useState<RecordRow[]>([]);
  const [scopePolicy, setScopePolicy] = React.useState<ScopePolicy | null>(null);
  const [missingTools, setMissingTools] = React.useState<DoctorItem[]>([]);
  const [tlsInfo, setTlsInfo] = React.useState<TlsCaInfo | null>(null);
  const [tlsHost, setTlsHost] = React.useState("localhost");
  const [tlsServerResult, setTlsServerResult] = React.useState<TlsServerCert | null>(null);
  const [reconApprovals, setReconApprovals] = React.useState<ReconApproval[]>([]);
  const [loading, setLoading] = React.useState(false);

  // quota form
  const [qProfile, setQProfile] = React.useState("");
  const [qProvider, setQProvider] = React.useState("*");
  const [qModel, setQModel] = React.useState("*");
  const [qWindow, setQWindow] = React.useState("24");
  const [qMaxTokens, setQMaxTokens] = React.useState("0");
  const [qMaxCalls, setQMaxCalls] = React.useState("0");

  // scope approve
  const [scopeTask, setScopeTask] = React.useState("");
  const [scopeResult, setScopeResult] = React.useState("");

  // asset sync
  const [syncBase, setSyncBase] = React.useState("");
  const [syncToken, setSyncToken] = React.useState("");
  const [syncEndpoint, setSyncEndpoint] = React.useState("/api/assets");
  const [syncTask, setSyncTask] = React.useState("");
  const [syncResult, setSyncResult] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [op, qs, recs, sp, doc, tls, recon] = await Promise.all([
        riddleFetch<OpsecPolicy>("/p2/opsec/policy").catch(() => null),
        riddleFetch<{ items: QuotaRow[] }>("/p2/llm/quotas").catch(() => ({ items: [] })),
        riddleFetch<{ items: RecordRow[] }>("/p2/llm/records?limit=10").catch(() => ({ items: [] })),
        riddleFetch<ScopePolicy>("/p4/scope/auto-approve/policy").catch(() => null),
        riddleFetch<{ items: DoctorItem[] }>("/p2/toolchain/doctor").catch(() => ({ items: [] })),
        riddleFetch<TlsCaInfo>("/p2/tls/ca?include_pem=false").catch(() => null),
        riddleFetch<{ items: ReconApproval[] }>("/p4/internal-recon/approvals").catch(() => ({ items: [] })),
      ]);
      setOpsec(op);
      setQuotas(qs.items || []);
      setRecords(recs.items || []);
      setScopePolicy(sp);
      setMissingTools((doc.items || []).filter((x) => !x.installed).slice(0, 20));
      setTlsInfo(tls);
      setReconApprovals(recon.items || []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function addQuota() {
    try {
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
      if (!res.ok) {
        toast.error(res.error || "保存失败");
        return;
      }
      toast.success("配额已保存");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    }
  }

  async function removeQuota(id: string) {
    try {
      await riddleFetch(`/p2/llm/quotas/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    }
  }

  async function runScopeApprove() {
    if (!scopeTask.trim()) {
      toast.error("请输入任务 ID");
      return;
    }
    try {
      const res = await riddleFetch<Record<string, unknown>>(
        `/p4/tasks/${encodeURIComponent(scopeTask.trim())}/scope-candidates/auto-approve`,
        { method: "POST", body: JSON.stringify({ mode: "" }) },
      );
      setScopeResult(JSON.stringify(res, null, 2));
      toast.success("自主扩面审批已执行");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "执行失败");
    }
  }

  async function installTool(itemId: string, name: string) {
    if (!window.confirm(`确认安装 ${name}（会修改宿主环境）？`)) return;
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string; hint?: string; installed?: boolean }>(
        "/p2/toolchain/install",
        { method: "POST", body: JSON.stringify({ item_id: itemId, confirm: true }) },
      );
      if (!res.ok) {
        toast.error(res.hint || res.error || "安装失败");
        return;
      }
      toast.success(`${name} 安装完成`);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "安装失败");
    }
  }

  async function runAssetSync() {
    if (!syncBase.trim()) {
      toast.error("请输入资产平台 Base URL");
      return;
    }
    try {
      const res = await riddleFetch<Record<string, unknown>>("/p2/asset-sync/scopesentry", {
        method: "POST",
        body: JSON.stringify({
          base_url: syncBase, token: syncToken, endpoint: syncEndpoint || "/api/assets",
          task_id: syncTask, company: "",
        }),
      });
      setSyncResult(JSON.stringify(res, null, 2));
      toast[(res as { ok?: boolean }).ok ? "success" : "error"]("资产同步已执行");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "同步失败");
    }
  }

  async function downloadCaCert() {
    try {
      await downloadWithAuth("/p2/tls/ca.pem", "riddle-mitm-ca.pem");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "下载 CA 证书失败");
    }
  }

  async function rotateCaCert() {
    if (!window.confirm("轮换本地 MITM CA 后，已有子进程需重新信任新 CA，确认继续？")) return;
    try {
      const res = await riddleFetch<TlsCaInfo>("/p2/tls/ca/rotate", {
        method: "POST",
        body: JSON.stringify({ confirm: true, days: 3650 }),
      });
      setTlsInfo(res);
      toast.success("本地 CA 已轮换");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "轮换 CA 失败");
    }
  }

  async function generateServerCert() {
    try {
      const res = await riddleFetch<TlsServerCert>("/p2/tls/self-signed", {
        method: "POST",
        body: JSON.stringify({ hostname: tlsHost.trim() || "localhost", days: 365 }),
      });
      setTlsServerResult(res);
      toast.success("自签服务证书已生成");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "生成自签证书失败");
    }
  }

  async function decideReconApproval(id: string, approve: boolean) {
    try {
      await riddleFetch(`/p4/internal-recon/approvals/${encodeURIComponent(id)}/decide`, {
        method: "POST",
        body: JSON.stringify({ approve, note: approve ? "人工审批通过" : "人工拒绝" }),
      });
      toast.success(approve ? "已批准，可在有效期内执行" : "已拒绝");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "审批失败");
    }
  }

  async function executeReconApproval(id: string) {
    try {
      const res = await riddleFetch<{ ok?: boolean; executed_count?: number; error?: string }>(
        `/p4/internal-recon/approvals/${encodeURIComponent(id)}/execute`,
        { method: "POST", body: JSON.stringify({}) },
      );
      if (res.ok === false) {
        toast.error(res.error || "执行失败");
        return;
      }
      toast.success(`执行完成：${res.executed_count ?? 0} 个动作`);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "执行失败");
    }
  }

  return (
    <div className="flex h-full flex-col gap-4 overflow-auto p-4 md:p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t("治理与配额")}</h1>
          <p className="text-sm text-muted-foreground">{t("OPSEC 策略 · LLM 配额台账 · 范围自主扩面 · 宿主工具安装 · 资产同步")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />} 刷新
        </Button>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base"><ShieldCheck className="size-4" /> OPSEC 策略</CardTitle>
            <CardDescription>子进程凭据剥离与统一 UA 身份</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {opsec ? (
              <>
                <div className="break-all">统一 UA：<span className="font-mono text-xs">{opsec.ua}</span></div>
                <div>已剥离敏感环境变量数：{opsec.stripped_env_count}</div>
                <ul className="list-disc space-y-1 pl-4 text-muted-foreground text-xs">
                  {opsec.cleanup_checklist.map((x) => <li key={x}>{x}</li>)}
                </ul>
              </>
            ) : (
              <p className="text-muted-foreground">加载中…</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">范围自主扩面策略</CardTitle>
            <CardDescription>三档策略与危险范围拒绝规则</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {scopePolicy && (
              <>
                <div>当前模式：<Badge>{scopePolicy.mode}</Badge>（可选：{scopePolicy.modes.join(" / ")}）</div>
                <div className="text-muted-foreground text-xs">危险规则：{scopePolicy.danger_rules.join("；")}</div>
              </>
            )}
            <div className="flex items-center gap-2">
              <Input placeholder="任务 ID" value={scopeTask} onChange={(e) => setScopeTask(e.target.value)} />
              <Button size="sm" onClick={() => void runScopeApprove()}>执行自主审批</Button>
            </div>
            {scopeResult && (
              <pre className="max-h-40 overflow-auto rounded bg-muted/40 p-2 text-xs">{scopeResult}</pre>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">LLM 配额与调用台账</CardTitle>
            <CardDescription>per-profile / provider / model 时间窗配额（0 表示不限制）</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-2 md:grid-cols-7">
              <div><Label>通道 Profile</Label><Input placeholder="留空=不限" value={qProfile} onChange={(e) => setQProfile(e.target.value)} /></div>
              <div><Label>Provider</Label><Input value={qProvider} onChange={(e) => setQProvider(e.target.value)} /></div>
              <div><Label>Model</Label><Input value={qModel} onChange={(e) => setQModel(e.target.value)} /></div>
              <div><Label>窗口(h)</Label><Input value={qWindow} onChange={(e) => setQWindow(e.target.value)} /></div>
              <div><Label>Token 上限</Label><Input value={qMaxTokens} onChange={(e) => setQMaxTokens(e.target.value)} /></div>
              <div><Label>调用上限</Label><Input value={qMaxCalls} onChange={(e) => setQMaxCalls(e.target.value)} /></div>
              <div className="flex items-end"><Button onClick={() => void addQuota()}>保存配额</Button></div>
            </div>
            {quotas.length === 0 && <p className="text-sm text-muted-foreground">暂无配额策略</p>}
            {quotas.map((q) => (
              <div key={q.id} className="flex items-center justify-between rounded-md border p-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  {q.profile ? <Badge>{q.profile}</Badge> : null}
                  <Badge variant="outline">{q.provider}</Badge>
                  <Badge variant="outline">{q.model}</Badge>
                  <span className="text-muted-foreground text-xs">{q.window_hours}h · token≤{q.max_tokens} · calls≤{q.max_calls}</span>
                </div>
                <Button variant="ghost" size="sm" onClick={() => void removeQuota(q.id)}><Trash2 className="size-3" /></Button>
              </div>
            ))}
            <div className="text-sm font-medium">最近调用记录</div>
            {records.length === 0 ? (
              <p className="text-sm text-muted-foreground">暂无调用记录</p>
            ) : (
              <div className="space-y-1">
                {records.map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between rounded border px-2 py-1 text-xs">
                    <span className="font-mono">{r.model || "-"}</span>
                    <span className={r.ok ? "text-green-600" : "text-red-600"}>{r.ok ? "ok" : "fail"}</span>
                    <span>{r.total_tokens} tokens</span>
                    <span className="text-muted-foreground">{r.task_id}</span>
                    {r.error && <span className="max-w-[280px] truncate text-destructive">{r.error}</span>}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">TLS / CA 与 HTTPS MITM 解密捕获</CardTitle>
            <CardDescription>本地 CA 用于子进程代理 HTTPS 解密留存；可下载安装信任、轮换或生成自签服务证书</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            {tlsInfo?.exists ? (
              <div className="space-y-1 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">CA 已就绪</Badge>
                  <span className="text-muted-foreground">有效期至 {tlsInfo.not_after || "-"}</span>
                </div>
                <div className="break-all font-mono text-muted-foreground">SHA256: {tlsInfo.fingerprint_sha256 || "-"}</div>
                <div className="break-all font-mono text-muted-foreground">证书路径: {tlsInfo.cert_path || "-"}</div>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">CA 暂未就绪，点击刷新或下载时自动生成。</p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => void downloadCaCert()}>下载 CA 证书 (.pem)</Button>
              <Button size="sm" variant="outline" onClick={() => void rotateCaCert()}>轮换 CA（需确认）</Button>
            </div>
            <div className="flex flex-wrap items-center gap-2 border-t pt-3">
              <Input
                className="w-56"
                placeholder="服务主机名，如 riddle.example.com"
                value={tlsHost}
                onChange={(e) => setTlsHost(e.target.value)}
              />
              <Button size="sm" onClick={() => void generateServerCert()}>生成自签服务证书</Button>
            </div>
            {tlsServerResult ? (
              <div className="space-y-1 rounded bg-muted/40 p-2 text-xs">
                <div className="font-mono break-all">证书: {tlsServerResult.cert_path || "-"}</div>
                <div className="font-mono break-all">私钥: {tlsServerResult.key_path || "-"}</div>
                <div className="font-mono break-all text-muted-foreground">SHA256: {tlsServerResult.fingerprint_sha256 || "-"}</div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">内网侦察人工审批台账</CardTitle>
            <CardDescription>智能体申请的执行计划需人工批准后才能在有效期内执行（执行仍受 Program Profile/护栏约束）</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {reconApprovals.length === 0 && <p className="text-sm text-muted-foreground">暂无内网侦察审批申请</p>}
            {reconApprovals.map((a) => (
              <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-2 text-sm">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={a.status === "approved" ? "default" : a.status === "pending" ? "outline" : "secondary"}>
                      {a.status}
                    </Badge>
                    <span className="font-mono text-xs">{a.host}</span>
                    <span className="text-xs text-muted-foreground">{a.plan?.steps?.length ?? 0} 个步骤</span>
                    {a.expires_at ? <span className="text-xs text-muted-foreground">有效期至 {a.expires_at}</span> : null}
                  </div>
                  <div className="mt-1 truncate text-xs text-muted-foreground">
                    {(a.plan?.steps || []).map((s) => `${s.service}:${s.port}`).join(" · ") || "-"}
                  </div>
                </div>
                <div className="flex flex-wrap gap-1">
                  {a.status === "pending" ? (
                    <>
                      <Button size="sm" variant="outline" onClick={() => void decideReconApproval(a.id, true)}>批准</Button>
                      <Button size="sm" variant="outline" onClick={() => void decideReconApproval(a.id, false)}>拒绝</Button>
                    </>
                  ) : null}
                  {a.status === "approved" ? (
                    <Button size="sm" onClick={() => void executeReconApproval(a.id)}>执行计划</Button>
                  ) : null}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">宿主工具安装（缺失项）</CardTitle>
            <CardDescription>白名单 pip/apt/brew 安装计划，需手动确认</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {missingTools.length === 0 && <p className="text-sm text-muted-foreground">无缺失项</p>}
            {missingTools.map((t) => (
              <div key={t.id} className="flex items-center justify-between rounded-md border p-2 text-sm">
                <div className="min-w-0">
                  <div>{t.name} <span className="text-xs text-muted-foreground">({t.id})</span></div>
                  <div className="truncate text-xs text-muted-foreground">{t.purpose}</div>
                </div>
                <Button variant="outline" size="sm" onClick={() => void installTool(t.id, t.name)}>安装</Button>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">外部资产同步（ScopeSentry / 通用 JSON）</CardTitle>
            <CardDescription>拉取资产 JSON 写入全局资产图（只读同步，不触发扫描）</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <Input placeholder="Base URL，如 http://scopesentry.local" value={syncBase} onChange={(e) => setSyncBase(e.target.value)} />
            <div className="grid grid-cols-2 gap-2">
              <Input placeholder="Token（可选）" value={syncToken} onChange={(e) => setSyncToken(e.target.value)} />
              <Input placeholder="/api/assets" value={syncEndpoint} onChange={(e) => setSyncEndpoint(e.target.value)} />
            </div>
            <Input placeholder="任务 ID（可选）" value={syncTask} onChange={(e) => setSyncTask(e.target.value)} />
            <Button size="sm" onClick={() => void runAssetSync()}>执行同步</Button>
            {syncResult && (
              <pre className="max-h-40 overflow-auto rounded bg-muted/40 p-2 text-xs">{syncResult}</pre>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
