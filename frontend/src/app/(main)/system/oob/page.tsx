"use client";

import * as React from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  KeyRound,
  Loader2,
  Play,
  RadioTower,
  RefreshCw,
  Save,
  Square,
  Wrench,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  riddleApi,
  type OOBInteractionItem,
  type OOBRelaySettings,
  type OOBTokenItem,
  type ToolchainDoctorReport,
} from "@/lib/riddle-api";
import { v3Api, type V3SandboxStatus } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

export default function OobAndHostEnvPage() {
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);
  const [relay, setRelay] = React.useState<OOBRelaySettings | null>(null);
  const [doctor, setDoctor] = React.useState<ToolchainDoctorReport | null>(null);
  const [tokens, setTokens] = React.useState<OOBTokenItem[]>([]);
  const [interactions, setInteractions] = React.useState<OOBInteractionItem[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [refreshingDoc, setRefreshingDoc] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    const [sb, rl, doc, oob] = await Promise.allSettled([
      v3Api.getSandboxStatus(),
      riddleApi.getOobRelaySettings(),
      riddleApi.getToolchainDoctor(false),
      riddleApi.listOOBInteractions({ limit: 50 }),
    ]);
    if (sb.status === "fulfilled") setSandbox(sb.value);
    if (rl.status === "fulfilled") setRelay(rl.value);
    if (doc.status === "fulfilled") setDoctor(doc.value);
    if (oob.status === "fulfilled") {
      setTokens(oob.value.tokens ?? []);
      setInteractions(oob.value.interactions ?? []);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveRelay = async () => {
    if (!relay) return;
    setSaving(true);
    try {
      const res = await riddleApi.saveOobRelaySettings(relay);
      setRelay(res.settings);
      toast.success("已保存回连通道配置");
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleSelfTest = async () => {
    setTesting(true);
    try {
      const res = await riddleApi.selfTestOobCallback();
      if (res.ok) toast.success(`回调自检通过 · ${res.callback_url}`);
      else toast.error(res.error || "回调自检失败");
      await loadAll();
    } catch (err) {
      toast.error(`自检失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTesting(false);
    }
  };

  const handleRefreshDoctor = async () => {
    setRefreshingDoc(true);
    try {
      setDoctor(await riddleApi.getToolchainDoctor(true));
      toast.success("已刷新宿主环境检测");
    } finally {
      setRefreshingDoc(false);
    }
  };

  const isContainer = sandbox?.sandbox.active_backend === "container";

  return (
    <WorkspacePage
      title="沙盒与带外回连"
      badge="ISOLATION"
      description="统一管理容器隔离执行面、零明文凭据代注、带外回连通道与宿主工具链健康诊断。"
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
          <Button size="sm" disabled={testing} onClick={() => void handleSelfTest()}>
            {testing ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Activity className="mr-1.5 size-3.5" />}
            回调自检
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          {
            label: "沙盒执行环境",
            value: isContainer ? "OCI Container" : "Hardened Local",
            hint: isContainer ? "容器强隔离模式" : "支持 RIDDLE_SANDBOX_MODE=container",
            icon: Cpu,
            accentClass: isContainer ? "text-emerald-500" : "text-amber-500",
          },
          {
            label: "凭据代注代理",
            value: sandbox?.identity_broker.zero_secret_mode ? "零明文托管" : "已就绪",
            hint: "工具全程不接触明文密钥",
            icon: KeyRound,
            accentClass: "text-emerald-500",
          },
          {
            label: "独立回调面",
            value: sandbox?.callback_plane.hmac_configured ? "HMAC 已启用" : "本地直连",
            hint: relay?.effective_base_url || "POST /api/p1/oob/ingest",
            icon: RadioTower,
            accentClass: "text-sky-500",
          },
          {
            label: "工具链就绪率",
            value: doctor ? `${Math.round((doctor.readiness_ratio ?? 0) * 100)}%` : "—",
            hint: doctor ? `${doctor.installed_count} / ${doctor.total} 可用` : "正在检测宿主环境",
            icon: Wrench,
          },
        ]}
      />

      <Tabs defaultValue="relay" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="relay" className="h-7 px-3 text-xs">
            回连通道配置
          </TabsTrigger>
          <TabsTrigger value="events" className="h-7 px-3 text-xs">
            命中记录 ({interactions.length})
          </TabsTrigger>
          <TabsTrigger value="doctor" className="h-7 px-3 text-xs">
            宿主工具诊断 ({doctor?.total ?? 0})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="relay" className="space-y-4">
          <div className="space-y-4 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="space-y-1">
                <Label className="text-xs">回连模式</Label>
                <Select
                  value={relay?.mode || "local"}
                  onValueChange={(v) => setRelay((prev) => (prev ? { ...prev, mode: v } : prev))}
                >
                  <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="local">local（本地直连）</SelectItem>
                    <SelectItem value="public_url">public_url（公网反代）</SelectItem>
                    <SelectItem value="ssh_tunnel">ssh_tunnel（SSH 隧道）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label className="text-xs">公网回调基地址 (public_base_url)</Label>
                <Input
                  className="h-8 font-mono text-xs"
                  placeholder="https://oob.example.com"
                  value={relay?.public_base_url || ""}
                  onChange={(e) => setRelay((prev) => (prev ? { ...prev, public_base_url: e.target.value } : prev))}
                />
              </div>
            </div>

            {relay?.mode === "ssh_tunnel" ? (
              <div className="grid grid-cols-2 gap-3 rounded-lg border bg-muted/15 p-3 md:grid-cols-4">
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">SSH Host</Label>
                  <Input className="h-8 font-mono text-xs" value={relay.ssh_host} onChange={(e) => setRelay({ ...relay, ssh_host: e.target.value })} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">SSH Port</Label>
                  <Input className="h-8 font-mono text-xs" type="number" value={relay.ssh_port} onChange={(e) => setRelay({ ...relay, ssh_port: Number(e.target.value) || 22 })} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">SSH User</Label>
                  <Input className="h-8 font-mono text-xs" value={relay.ssh_user} onChange={(e) => setRelay({ ...relay, ssh_user: e.target.value })} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">远端端口</Label>
                  <Input className="h-8 font-mono text-xs" type="number" value={relay.remote_bind_port} onChange={(e) => setRelay({ ...relay, remote_bind_port: Number(e.target.value) || 8080 })} />
                </div>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-3">
              <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                <span>生效地址：<code className="font-mono text-foreground">{relay?.effective_base_url || "—"}</code></span>
                {relay?.mode === "ssh_tunnel" ? (
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-xs"
                    onClick={async () => {
                      const action = relay.tunnel_running ? "stop" : "start";
                      const res = await riddleApi.manageOobTunnel(action);
                      if (res.ok) toast.success(action === "start" ? "隧道已启动" : "隧道已停止");
                      else toast.error(res.error || "操作失败");
                      await loadAll();
                    }}
                  >
                    {relay.tunnel_running ? <Square className="size-3" /> : <Play className="size-3" />}
                    {relay.tunnel_running ? "停止隧道" : "启动隧道"}
                  </Button>
                ) : null}
              </div>
              <Button size="sm" disabled={saving || !relay} onClick={() => void handleSaveRelay()}>
                <Save className="mr-1.5 size-3.5" /> 保存配置
              </Button>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="events" className="space-y-3">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>已签发 OOB Token：{tokens.length} 个 · 命中事件：{interactions.length} 条</span>
          </div>
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>协议</TableHead>
                  <TableHead>Token</TableHead>
                  <TableHead>来源 IP</TableHead>
                  <TableHead>摘要</TableHead>
                  <TableHead>时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {interactions.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-24 text-center text-xs text-muted-foreground">
                      暂无带外命中记录
                    </TableCell>
                  </TableRow>
                ) : (
                  interactions.map((it) => (
                    <TableRow key={it.id}>
                      <TableCell><Badge variant="outline" className="font-mono text-[10px] uppercase">{it.protocol}</Badge></TableCell>
                      <TableCell className="font-mono text-xs">{it.token}</TableCell>
                      <TableCell className="font-mono text-xs">{it.remote_ip || "-"}</TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-[11px] text-muted-foreground">{it.path || it.body_preview || "-"}</TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">{it.created_at}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        <TabsContent value="doctor" className="space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">
              {doctor ? `可用 ${doctor.installed_count} / 缺失 ${doctor.missing_count}` : "正在加载诊断报告…"}
            </span>
            <Button size="sm" variant="outline" className="h-7 text-xs" disabled={refreshingDoc} onClick={() => void handleRefreshDoctor()}>
              <RefreshCw className={cn("mr-1 size-3", refreshingDoc && "animate-spin")} /> 重新检测
            </Button>
          </div>
          <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>组件</TableHead>
                  <TableHead>分类</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>用途 / 路径</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(doctor?.items ?? []).map((item) => (
                  <TableRow key={item.id}>
                    <TableCell className="font-mono font-medium text-xs">{item.name}</TableCell>
                    <TableCell><Badge variant="secondary" className="text-[10px]">{item.category}</Badge></TableCell>
                    <TableCell>
                      {item.installed ? (
                        <span className="inline-flex items-center gap-1 text-emerald-600 text-xs dark:text-emerald-400">
                          <CheckCircle2 className="size-3.5" /> 就绪
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-muted-foreground text-xs">
                          <XCircle className="size-3.5" /> 缺失
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="max-w-md truncate text-xs text-muted-foreground">
                      {item.purpose} {item.path ? `(${item.path})` : ""}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
