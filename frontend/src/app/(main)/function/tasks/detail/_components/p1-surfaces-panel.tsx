"use client";

import * as React from "react";
import { CheckCircle2, Globe, Loader2, Radio, RefreshCw, Square, Terminal } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  type BackgroundJobItem,
  type EgressReceiptItem,
  type OOBInteractionItem,
  type ScopeCandidateItem,
  riddleApi,
} from "@/lib/riddle-api";

export function P1SpecialSurfacesPanel({
  taskId,
  onAssetsUpdated,
}: {
  taskId: string;
  onAssetsUpdated?: () => Promise<void> | void;
}) {
  const [jobs, setJobs] = React.useState<BackgroundJobItem[]>([]);
  const [selectedJobId, setSelectedJobId] = React.useState("");
  const [jobStdout, setJobStdout] = React.useState("");
  const [loadingJobOut, setLoadingJobOut] = React.useState(false);

  const [oobHits, setOobHits] = React.useState<OOBInteractionItem[]>([]);
  const [egressReceipts, setEgressReceipts] = React.useState<EgressReceiptItem[]>([]);

  const [scopeCandidates, setScopeCandidates] = React.useState<ScopeCandidateItem[]>([]);
  const [selectedUrls, setSelectedUrls] = React.useState<Set<string>>(new Set());
  const [confirmingScope, setConfirmingScope] = React.useState(false);

  const loadRuntimeData = React.useCallback(async () => {
    const [jRes, oRes, egRes, scRes] = await Promise.allSettled([
      riddleApi.listBackgroundJobs(taskId),
      riddleApi.listOOBInteractions({ taskId, limit: 40 }),
      riddleApi.getTaskEgressReceipts(taskId),
      riddleApi.listTaskScopeCandidates(taskId),
    ]);
    if (jRes.status === "fulfilled") setJobs(jRes.value.items ?? []);
    if (oRes.status === "fulfilled") setOobHits(oRes.value.interactions ?? []);
    if (egRes.status === "fulfilled") setEgressReceipts(egRes.value.items ?? []);
    if (scRes.status === "fulfilled") {
      const pending = (scRes.value.items ?? []).filter((x) => x.status === "pending");
      setScopeCandidates(pending);
      setSelectedUrls((prev) => {
        if (prev.size > 0) return prev;
        return new Set(pending.map((p) => p.url));
      });
    }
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

  const handleConfirmScope = async () => {
    const urls = Array.from(selectedUrls);
    if (urls.length === 0) {
      toast.error("请至少勾选 1 个授权目标");
      return;
    }
    setConfirmingScope(true);
    try {
      const res = await riddleApi.confirmTaskScopeCandidates(taskId, {
        selected_urls: urls,
        start_task: true,
      });
      toast.success(`已确认 ${res.confirmed_count} 个目标范围并启动智能体复现验证`);
      await loadRuntimeData();
      if (onAssetsUpdated) await onAssetsUpdated();
    } catch (err) {
      toast.error(`确认范围失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setConfirmingScope(false);
    }
  };

  return (
    <div className="space-y-4">
      {scopeCandidates.length > 0 ? (
        <Card className="border-amber-500/50 bg-amber-500/5">
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center justify-between text-base">
              <span>待确认测绘资产范围 ({scopeCandidates.length} 台候选设备)</span>
              <Button size="sm" disabled={confirmingScope} onClick={() => void handleConfirmScope()}>
                <CheckCircle2 className="mr-1.5 size-3.5" />
                {confirmingScope ? "确认中…" : `确认选中范围并开始复现 (${selectedUrls.size})`}
              </Button>
            </CardTitle>
            <CardDescription className="text-xs">
              智能体已根据固件/设备指纹检索出以下候选资产，请核对勾选授权测试范围后再启动复现验证。
            </CardDescription>
          </CardHeader>
          <CardContent className="max-h-60 space-y-1.5 overflow-y-auto text-xs">
            {scopeCandidates.map((c) => (
              <label key={c.url} className="flex cursor-pointer items-center gap-2.5 rounded border bg-background px-3 py-2">
                <Checkbox
                  checked={selectedUrls.has(c.url)}
                  onCheckedChange={(v) =>
                    setSelectedUrls((prev) => {
                      const next = new Set(prev);
                      if (v === true) next.add(c.url);
                      else next.delete(c.url);
                      return next;
                    })
                  }
                />
                <span className="font-mono font-medium">{c.url}</span>
                <span className="truncate text-muted-foreground">
                  {c.title || "-"} · {c.org || c.domain || c.ip}
                </span>
              </label>
            ))}
          </CardContent>
        </Card>
      ) : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-1.5 text-sm">
              <Terminal className="size-4 text-primary" /> 智能体后台作业 ({jobs.length})
            </CardTitle>
            <Button size="icon" variant="ghost" className="size-7" onClick={() => void loadRuntimeData()}>
              <RefreshCw className="size-3.5" />
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {jobs.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">当前无运行中的后台长耗时作业</div>
            ) : (
              jobs.map((jb) => (
                <div key={jb.job_id} className="flex items-center justify-between rounded border p-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono">{jb.label || jb.command}</div>
                    <Badge variant="outline" className="mt-1 text-[10px]">
                      {jb.state}
                    </Badge>
                  </div>
                  <div className="flex gap-1">
                    <Button size="sm" variant="ghost" onClick={() => void handleViewJobOutput(jb.job_id)}>
                      输出
                    </Button>
                    {jb.state === "running" ? (
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 text-destructive"
                        onClick={() => void riddleApi.stopBackgroundJob(jb.job_id).then(loadRuntimeData)}
                      >
                        <Square className="size-3.5" />
                      </Button>
                    ) : null}
                  </div>
                </div>
              ))
            )}
            {selectedJobId ? (
              <pre className="max-h-40 overflow-auto rounded border bg-muted/30 p-2 font-mono text-[11px]">
                {loadingJobOut ? <Loader2 className="size-4 animate-spin" /> : jobStdout}
              </pre>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-1.5 text-sm">
              <Radio className="size-4 text-primary" /> 智能体 OOB 带外回调实证 ({oobHits.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-56 space-y-1.5 overflow-y-auto text-xs">
            {oobHits.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">
                智能体执行无回显 SSRF / 命令注入复现时会自动生成并监听带外回调
              </div>
            ) : (
              oobHits.map((hit, idx) => (
                <div key={idx} className="rounded border bg-emerald-500/10 p-2 font-mono text-[11px]">
                  [{hit.method}] {hit.path} ← {hit.remote_ip}
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-1.5 text-sm">
              <Globe className="size-4 text-primary" /> 任务出口代理审计回执 ({egressReceipts.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-56 space-y-1.5 overflow-y-auto text-xs">
            {egressReceipts.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">暂无外部出口流量记录</div>
            ) : (
              egressReceipts.map((eg) => (
                <div key={eg.id} className="flex items-center justify-between rounded border p-2 font-mono text-[11px]">
                  <span className="truncate">{eg.masked_endpoint || "direct"}</span>
                  <Badge variant="outline">{eg.request_count} reqs</Badge>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
