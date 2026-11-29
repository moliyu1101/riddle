"use client";

import * as React from "react";
import {
  Copy,
  FileCode2,
  FolderGit2,
  Globe,
  Loader2,
  PackageSearch,
  Radio,
  RefreshCw,
  ShieldAlert,
  Square,
  Terminal,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  riddleApi,
  type BackgroundJobItem,
  type ContractAuditResult,
  type EgressReceiptItem,
  type MiniProgramAuditResult,
  type OOBInteractionItem,
  type OOBTokenItem,
  type WhiteboxAuditResult,
} from "@/lib/riddle-api";

export function P1SpecialSurfacesPanel({
  taskId,
  onAssetsUpdated,
}: {
  taskId: string;
  onAssetsUpdated?: () => Promise<void> | void;
}) {
  // 1. Background Jobs state
  const [jobs, setJobs] = React.useState<BackgroundJobItem[]>([]);
  const [selectedJobId, setSelectedJobId] = React.useState("");
  const [jobStdout, setJobStdout] = React.useState("");
  const [loadingJobOut, setLoadingJobOut] = React.useState(false);

  // 2. OOB Callback Verifier state
  const [oobLabel, setOobLabel] = React.useState("");
  const [oobTokens, setOobTokens] = React.useState<OOBTokenItem[]>([]);
  const [oobHits, setOobHits] = React.useState<OOBInteractionItem[]>([]);
  const [creatingOob, setCreatingOob] = React.useState(false);

  // 3. OpenAPI / SourceMap Contract Auditor state
  const [contractUrl, setContractUrl] = React.useState("");
  const [contractSpec, setContractSpec] = React.useState("");
  const [auditingContract, setAuditingContract] = React.useState(false);
  const [contractRes, setContractRes] = React.useState<ContractAuditResult | null>(null);

  // 4. MiniProgram .wxapkg Auditor state
  const [wxFile, setWxFile] = React.useState<File | null>(null);
  const [wxPath, setWxPath] = React.useState("");
  const [auditingWx, setAuditingWx] = React.useState(false);
  const [wxRes, setWxRes] = React.useState<MiniProgramAuditResult | null>(null);

  // 5. Whitebox Source Hybrid Auditor & Task Egress Receipts (P2)
  const [wbFile, setWbFile] = React.useState<File | null>(null);
  const [wbDir, setWbDir] = React.useState("");
  const [wbBaseUrl, setWbBaseUrl] = React.useState("");
  const [auditingWb, setAuditingWb] = React.useState(false);
  const [wbRes, setWbRes] = React.useState<WhiteboxAuditResult | null>(null);
  const [egressReceipts, setEgressReceipts] = React.useState<EgressReceiptItem[]>([]);

  const loadRuntimeData = React.useCallback(async () => {
    const [jRes, oRes, egRes] = await Promise.allSettled([
      riddleApi.listBackgroundJobs(taskId),
      riddleApi.listOOBInteractions({ taskId, limit: 40 }),
      riddleApi.getTaskEgressReceipts(taskId),
    ]);
    if (jRes.status === "fulfilled") setJobs(jRes.value.items ?? []);
    if (oRes.status === "fulfilled") {
      setOobTokens(oRes.value.tokens ?? []);
      setOobHits(oRes.value.interactions ?? []);
    }
    if (egRes.status === "fulfilled") setEgressReceipts(egRes.value.items ?? []);
  }, [taskId]);

  React.useEffect(() => {
    void loadRuntimeData();
    const timer = setInterval(() => void loadRuntimeData(), 6000);
    return () => clearInterval(timer);
  }, [loadRuntimeData]);

  const handleViewJobOutput = async (jobId: string) => {
    setSelectedJobId(jobId);
    setLoadingJobOut(true);
    try {
      const res = await riddleApi.getBackgroundJobOutput(jobId, 0, 16000);
      setJobStdout(res.stdout || "(暂无输出)");
    } catch (err) {
      toast.error(`读取作业输出失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingJobOut(false);
    }
  };

  const handleStopJob = async (jobId: string) => {
    try {
      await riddleApi.stopBackgroundJob(jobId);
      toast.success("已终止该后台作业");
      await loadRuntimeData();
    } catch (err) {
      toast.error(`终止失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateOob = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingOob(true);
    try {
      const res = await riddleApi.createOOBToken(taskId, oobLabel.trim() || "blind_verify");
      setOobLabel("");
      toast.success(`已生成 OOB 验证地址：${res.callback_url}`);
      await loadRuntimeData();
    } catch (err) {
      toast.error(`生成 OOB Token 失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreatingOob(false);
    }
  };

  const handleAuditContract = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!contractUrl.trim() && !contractSpec.trim()) {
      toast.error("请输入目标 URL 或粘贴 OpenAPI / SourceMap JSON");
      return;
    }
    setAuditingContract(true);
    try {
      const res = await riddleApi.auditContracts({
        url: contractUrl.trim(),
        spec_text: contractSpec.trim(),
        task_id: taskId,
      });
      setContractRes(res);
      toast.success(
        `契约解析完成：提取 ${res.total_endpoints} 个接口，已向双图新增 ${res.asset_writeback?.total_new ?? 0} 个资产节点`,
      );
      await onAssetsUpdated?.();
    } catch (err) {
      toast.error(`契约解析失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAuditingContract(false);
    }
  };

  const handleAuditMiniProgram = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wxFile && !wxPath.trim()) {
      toast.error("请选择 .wxapkg 文件或填写工作区目录路径");
      return;
    }
    setAuditingWx(true);
    try {
      const fd = new FormData();
      fd.set("task_id", taskId);
      if (wxFile) fd.set("file", wxFile);
      if (wxPath.trim()) fd.set("path", wxPath.trim());
      const res = await riddleApi.auditMiniProgram(fd);
      setWxRes(res);
      toast.success(
        `小程序包审计完成：提取 ${res.api_urls_count} 条 API 与 ${res.cloud_functions.length} 个云函数，已实时同步至双图`,
      );
      await onAssetsUpdated?.();
    } catch (err) {
      toast.error(`小程序包审计失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAuditingWx(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Card 1: OOB Callback Verifier */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Radio className="size-4 text-primary" /> 内置 OOB 带外回连验证台账
              </CardTitle>
              <CardDescription className="text-xs">
                为无回显 SSRF / Webhook 外发 / 盲 XXE 提供带 SHA-256 摘要的机械回连实证
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={() => void loadRuntimeData()}>
              <RefreshCw className="size-3.5" />
            </Button>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <form onSubmit={(e) => void handleCreateOob(e)} className="flex items-center gap-2">
              <Input
                placeholder="备注探测点（如 pdf_export_ssrf）…"
                value={oobLabel}
                onChange={(e) => setOobLabel(e.target.value)}
                className="h-8 text-xs"
              />
              <Button type="submit" size="sm" className="h-8 shrink-0 text-xs" disabled={creatingOob}>
                {creatingOob ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : null}
                生成回调地址
              </Button>
            </form>

            {oobTokens.length > 0 ? (
              <div className="space-y-1.5 rounded-lg border bg-muted/20 p-2.5">
                <div className="font-medium text-[11px] text-muted-foreground">已注册验证 Token</div>
                {oobTokens.slice(0, 5).map((t) => (
                  <div key={t.token} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="truncate">{t.callback_url}</span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-6 px-2 text-[11px]"
                      onClick={() => {
                        void navigator.clipboard?.writeText(t.callback_url);
                        toast.success("回调 URL 已复制");
                      }}
                    >
                      <Copy className="size-3" />
                    </Button>
                  </div>
                ))}
              </div>
            ) : null}

            <div className="space-y-1.5">
              <div className="font-medium text-[11px] text-muted-foreground">
                真实外部回连命中记录 ({oobHits.length})
              </div>
              {oobHits.length === 0 ? (
                <div className="rounded-lg border border-dashed py-5 text-center text-muted-foreground">
                  暂未收到外部回连请求
                </div>
              ) : (
                <div className="max-h-48 space-y-1.5 overflow-y-auto">
                  {oobHits.map((h) => (
                    <div key={h.id} className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-2">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="font-semibold text-emerald-700 dark:text-emerald-300">
                          {h.method} {h.path} ← {h.remote_ip || "local"}
                        </span>
                        <span className="text-[10px] text-muted-foreground">{h.created_at.slice(0, 19)}</span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                        SHA256: {h.proof_sha256}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Card 2: Async Background Jobs */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Terminal className="size-4 text-primary" /> 异步后台作业池 ({jobs.length})
            </CardTitle>
            <CardDescription className="text-xs">
              展示 Worker 通过 `job_start` 投递的非阻塞长耗时子进程状态与实时增量输出
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {jobs.length === 0 ? (
              <div className="rounded-lg border border-dashed py-8 text-center text-muted-foreground">
                当前任务暂无后台作业记录
              </div>
            ) : (
              <div className="space-y-2 max-h-56 overflow-y-auto">
                {jobs.map((j) => (
                  <div key={j.job_id} className="flex items-center justify-between gap-2 rounded-lg border p-2.5">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <Badge variant={j.state === "running" ? "default" : "secondary"} className="text-[10px]">
                          {j.state}
                        </Badge>
                        <span className="truncate font-medium">{j.label}</span>
                        <span className="text-[11px] text-muted-foreground">{j.elapsed_seconds}s</span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{j.command}</div>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void handleViewJobOutput(j.job_id)}>
                        输出
                      </Button>
                      {j.state === "running" ? (
                        <Button size="sm" variant="ghost" className="h-7 text-xs text-destructive" onClick={() => void handleStopJob(j.job_id)}>
                          <Square className="size-3" />
                        </Button>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {selectedJobId ? (
              <div className="space-y-1">
                <div className="font-mono text-[11px] text-muted-foreground">作业输出 ({selectedJobId})</div>
                <pre className="max-h-44 overflow-auto rounded-lg border bg-muted/35 p-2.5 font-mono text-[11px] whitespace-pre-wrap">
                  {loadingJobOut ? "加载中…" : jobStdout}
                </pre>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Card 3: OpenAPI / SourceMap Contract Auditor */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <FileCode2 className="size-4 text-primary" /> OpenAPI / SourceMap 契约解析与入图
            </CardTitle>
            <CardDescription className="text-xs">
              自动探测 Swagger / OpenAPI 规范与前端 `.js.map` 源码映射，识别免鉴权接口并实时灌入双图 `endpoint` 节点
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <form onSubmit={(e) => void handleAuditContract(e)} className="space-y-2">
              <Input
                placeholder="目标根地址、swagger.json URL 或 app.js.map URL…"
                value={contractUrl}
                onChange={(e) => setContractUrl(e.target.value)}
                className="h-8 font-mono text-xs"
              />
              <Textarea
                rows={3}
                placeholder="或直接粘贴已获取的 OpenAPI JSON / .js.map JSON 文本…"
                value={contractSpec}
                onChange={(e) => setContractSpec(e.target.value)}
                className="font-mono text-xs"
              />
              <Button type="submit" size="sm" className="h-8 text-xs" disabled={auditingContract}>
                {auditingContract ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : null}
                解析契约并同步至双图资产库
              </Button>
            </form>

            {contractRes ? (
              <div className="space-y-2 rounded-lg border bg-muted/15 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="default" className="uppercase text-[10px]">
                    {contractRes.contract_type}
                  </Badge>
                  <span>总接口 {contractRes.total_endpoints} 条</span>
                  {typeof contractRes.unauth_count === "number" ? (
                    <Badge variant="destructive" className="text-[10px]">
                      免鉴权开放接口 {contractRes.unauth_count} 条
                    </Badge>
                  ) : null}
                  <Badge variant="outline" className="text-[10px]">
                    新增入图 {contractRes.asset_writeback?.total_new ?? 0} 项
                  </Badge>
                </div>
                <div className="max-h-40 space-y-1 overflow-y-auto font-mono text-[11px]">
                  {contractRes.endpoints.slice(0, 20).map((ep, i) => (
                    <div key={i} className="flex items-center justify-between gap-2 rounded bg-background px-2 py-1">
                      <span className="truncate">
                        <span className="font-semibold">{ep.method}</span> {ep.path}
                      </span>
                      {ep.auth_required === false ? (
                        <span className="shrink-0 text-[10px] text-amber-600 dark:text-amber-400">免鉴权</span>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        {/* Card 4: MiniProgram .wxapkg Unpacker & Static Auditor */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <PackageSearch className="size-4 text-primary" /> 小程序代码包 (.wxapkg) 静态契约与密钥审计
            </CardTitle>
            <CardDescription className="text-xs">
              内存解包标准 `.wxapkg` 归档，提取页面路由、后端 API 域名、云函数与硬编码敏感凭据并自动同步至双图
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <form onSubmit={(e) => void handleAuditMiniProgram(e)} className="space-y-2">
              <div className="space-y-1">
                <Label className="text-[11px]">上传标准 .wxapkg 包文件</Label>
                <Input
                  type="file"
                  accept=".wxapkg"
                  onChange={(e) => setWxFile(e.target.files?.[0] ?? null)}
                  className="h-8 text-xs"
                />
              </div>
              <Input
                placeholder="或填写服务器本地 .wxapkg / 解包目录路径…"
                value={wxPath}
                onChange={(e) => setWxPath(e.target.value)}
                className="h-8 font-mono text-xs"
              />
              <Button type="submit" size="sm" className="h-8 text-xs" disabled={auditingWx}>
                {auditingWx ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Upload className="mr-1.5 size-3.5" />}
                解包审计并写入双图资产库
              </Button>
            </form>

            {wxRes ? (
              <div className="space-y-2 rounded-lg border bg-muted/15 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{wxRes.filename}</Badge>
                  <span>页面 {wxRes.pages_count} 个</span>
                  <span>后端接口 {wxRes.api_urls_count} 条</span>
                  <span>云函数 {wxRes.cloud_functions.length} 个</span>
                  <Badge variant="secondary" className="text-[10px]">
                    新增入图 {wxRes.asset_writeback?.total_new ?? 0} 项
                  </Badge>
                </div>
                {wxRes.passive_alerts.length > 0 ? (
                  <div className="space-y-1 rounded border border-amber-500/40 bg-amber-500/10 p-2">
                    {wxRes.passive_alerts.map((al, idx) => (
                      <div key={idx} className="flex items-center gap-1.5 text-[11px] text-amber-800 dark:text-amber-300">
                        <ShieldAlert className="size-3.5 shrink-0" />
                        <span>
                          {al.label} ({al.masked_samples.join(", ")})
                        </span>
                      </div>
                    ))}
                  </div>
                ) : null}
                {wxRes.api_urls.length > 0 ? (
                  <div className="max-h-32 space-y-1 overflow-y-auto font-mono text-[11px]">
                    {wxRes.api_urls.slice(0, 15).map((u, idx) => (
                      <div key={idx} className="truncate rounded bg-background px-2 py-0.5">
                        {u}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {/* P2 Row: Whitebox Source Hybrid Audit + Task Outbound Egress Receipt */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <FolderGit2 className="size-4 text-primary" /> 白盒源码挂载混合审计（SAST → 线上探索意图联动）
            </CardTitle>
            <CardDescription className="text-xs">
              扫描本地授权源码目录或上传源码 ZIP，提取框架路由入双图，并将静态高危汇点自动转化为线上可达性验证意图。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!wbFile && !wbDir.trim()) {
                  toast.error("请上传源码 ZIP 或填写本地授权源码目录路径");
                  return;
                }
                setAuditingWb(true);
                try {
                  const fd = new FormData();
                  fd.set("task_id", taskId);
                  fd.set("seed_intents", "true");
                  if (wbBaseUrl.trim()) fd.set("base_url", wbBaseUrl.trim());
                  if (wbFile) fd.set("file", wbFile);
                  if (wbDir.trim()) fd.set("source_dir", wbDir.trim());
                  const res = await riddleApi.auditWhitebox(fd);
                  setWbRes(res);
                  toast.success(
                    `白盒审计完成：扫描 ${res.scanned_files} 个文件，发现 ${res.sinks_count} 处汇点，派生 ${res.seeded_intents_count ?? 0} 条线上验证意图`,
                  );
                  await onAssetsUpdated?.();
                } catch (err) {
                  toast.error(`白盒审计失败：${err instanceof Error ? err.message : String(err)}`);
                } finally {
                  setAuditingWb(false);
                }
              }}
              className="space-y-2"
            >
              <Input
                placeholder="关联线上目标根地址（如 https://staging.corp.example.com，用于路由入图与派生意图）"
                value={wbBaseUrl}
                onChange={(e) => setWbBaseUrl(e.target.value)}
                className="h-8 font-mono text-xs"
              />
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  type="file"
                  accept=".zip"
                  onChange={(e) => setWbFile(e.target.files?.[0] ?? null)}
                  className="h-8 text-xs"
                />
                <Input
                  placeholder="或服务器本地授权源码目录路径…"
                  value={wbDir}
                  onChange={(e) => setWbDir(e.target.value)}
                  className="h-8 font-mono text-xs"
                />
              </div>
              <Button type="submit" size="sm" className="h-8 text-xs" disabled={auditingWb}>
                {auditingWb ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : null}
                执行白盒扫描并派生线上核验意图
              </Button>
            </form>

            {wbRes ? (
              <div className="space-y-2 rounded-lg border bg-muted/15 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span>扫描文件 {wbRes.scanned_files}</span>
                  <span>提取路由 {wbRes.routes_count}</span>
                  <Badge variant="destructive" className="text-[10px]">
                    静态汇点 {wbRes.sinks_count} 处
                  </Badge>
                  <Badge variant="default" className="text-[10px]">
                    派生意图 {wbRes.seeded_intents_count ?? 0} 条
                  </Badge>
                </div>
                <div className="max-h-36 space-y-1 overflow-y-auto font-mono text-[11px]">
                  {wbRes.sinks.slice(0, 12).map((s, idx) => (
                    <div key={idx} className="rounded bg-background px-2 py-1">
                      <span className="font-semibold text-amber-600 dark:text-amber-400">[{s.sink_kind}]</span>{" "}
                      {s.file}:{s.line} {s.linked_route ? `→ ${s.linked_method} ${s.linked_route}` : ""}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Globe className="size-4 text-primary" /> 任务级只读出网出口回执 (Egress Receipt)
            </CardTitle>
            <CardDescription className="text-xs">
              按任务聚合记录所有原生 HTTP 探测请求的真实出口通道、脱敏代理端点与请求计数，满足授权合规溯源。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {egressReceipts.length === 0 ? (
              <div className="rounded-lg border border-dashed py-10 text-center text-muted-foreground">
                当前任务尚未产生出网请求回执记录
              </div>
            ) : (
              egressReceipts.map((eg) => (
                <div key={eg.id} className="flex items-center justify-between gap-2 rounded-lg border p-2.5">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Badge variant={eg.egress_mode === "proxy" ? "default" : "outline"} className="uppercase text-[10px]">
                        {eg.egress_mode}
                      </Badge>
                      <span className="truncate font-mono font-medium">{eg.masked_endpoint}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-muted-foreground">
                      出口 IP：{eg.exit_ip || "未标定"} · 最近活跃：{eg.last_used_at.slice(0, 19).replace("T", " ")}
                    </div>
                  </div>
                  <Badge variant="secondary" className="font-mono tabular-nums">
                    {eg.request_count} reqs
                  </Badge>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
