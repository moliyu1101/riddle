"use client";

import * as React from "react";
import {
  Activity,
  CheckCircle2,
  Globe,
  Loader2,
  Plug,
  Plus,
  RefreshCw,
  RotateCcw,
  ServerCog,
  ShieldCheck,
  Trash2,
  Wrench,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  riddleApi,
  type MCPServerItem,
  type ProxyNodeItem,
  type ProxyPoolSettings,
  type ToolchainDoctorReport,
} from "@/lib/riddle-api";

const SERVICE_OPTIONS = [
  "redis",
  "memcached",
  "elasticsearch",
  "docker_api",
  "etcd",
  "nacos",
  "prometheus",
  "kubelet_ro",
  "mysql",
  "postgresql",
  "mongodb",
  "ssh",
  "ftp",
  "smtp",
];

export default function SystemInfraPage() {
  // 1. Proxy Pool
  const [proxySettings, setProxySettings] = React.useState<ProxyPoolSettings>({
    global_enabled: false,
    strategy: "round_robin",
    fallback_direct: true,
  });
  const [proxies, setProxies] = React.useState<ProxyNodeItem[]>([]);
  const [proxyRawText, setProxyRawText] = React.useState("");
  const [proxyScheme, setProxyScheme] = React.useState("http");
  const [importingProxy, setImportingProxy] = React.useState(false);
  const [probingProxyId, setProbingProxyId] = React.useState("");

  // 2. MCP Servers
  const [mcpServers, setMcpServers] = React.useState<MCPServerItem[]>([]);
  const [mcpName, setMcpName] = React.useState("");
  const [mcpTransport, setMcpTransport] = React.useState("http");
  const [mcpEndpoint, setMcpEndpoint] = React.useState("");
  const [mcpArgs, setMcpArgs] = React.useState("");
  const [addingMcp, setAddingMcp] = React.useState(false);
  const [probingMcpId, setProbingMcpId] = React.useState("");

  // 3. Toolchain Doctor & Protocol Probe
  const [doctor, setDoctor] = React.useState<ToolchainDoctorReport | null>(null);
  const [loadingDoctor, setLoadingDoctor] = React.useState(false);
  const [probeHost, setProbeHost] = React.useState("");
  const [probeService, setProbeService] = React.useState("redis");
  const [probePort, setProbePort] = React.useState("");
  const [probingService, setProbingService] = React.useState(false);
  const [probeResult, setProbeResult] = React.useState<Record<string, unknown> | null>(null);

  const loadAll = React.useCallback(async () => {
    const [pRes, mRes, dRes] = await Promise.allSettled([
      riddleApi.getProxies(),
      riddleApi.listMCPServers(),
      riddleApi.getToolchainDoctor(false),
    ]);
    if (pRes.status === "fulfilled") {
      setProxySettings(pRes.value.settings);
      setProxies(pRes.value.items ?? []);
    }
    if (mRes.status === "fulfilled") {
      setMcpServers(mRes.value.items ?? []);
    }
    if (dRes.status === "fulfilled") {
      setDoctor(dRes.value);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleToggleProxySetting = async (patch: Partial<ProxyPoolSettings>) => {
    try {
      const res = await riddleApi.saveProxySettings(patch);
      setProxySettings(res.settings);
      toast.success("代理池调度配置已更新");
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleImportProxies = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!proxyRawText.trim()) {
      toast.error("请粘贴代理列表或 Base64 订阅内容");
      return;
    }
    setImportingProxy(true);
    try {
      const res = await riddleApi.importProxies({
        raw_text: proxyRawText.trim(),
        default_scheme: proxyScheme,
      });
      setProxyRawText("");
      toast.success(`导入成功：新增 ${res.added} 个节点，去重跳过 ${res.skipped} 个`);
      await loadAll();
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImportingProxy(false);
    }
  };

  const handleProbeProxy = async (id: string) => {
    setProbingProxyId(id);
    try {
      const res = await riddleApi.probeProxy(id);
      if (res.ok) {
        toast.success(`探活成功：出口 IP ${res.exit_ip || "已连通"} (${res.latency_ms}ms)`);
      } else {
        toast.error(`节点不可达：${res.error || "连接失败"}`);
      }
      await loadAll();
    } catch (err) {
      toast.error(`探活失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingProxyId("");
    }
  };

  const handleProxyAction = async (id: string, action: "enable" | "disable" | "reset_breaker" | "delete") => {
    try {
      await riddleApi.manageProxy(id, action);
      toast.success("代理节点状态已更新");
      await loadAll();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateMcp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mcpName.trim() || !mcpEndpoint.trim()) {
      toast.error("请填写 MCP 服务名称与端点/命令");
      return;
    }
    setAddingMcp(true);
    try {
      const argsList = mcpArgs
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const created = await riddleApi.createMCPServer({
        name: mcpName.trim(),
        transport: mcpTransport,
        endpoint: mcpEndpoint.trim(),
        args: argsList,
      });
      setMcpName("");
      setMcpEndpoint("");
      setMcpArgs("");
      toast.success(`MCP 服务 ${created.server.name} 已注册`);
      await loadAll();
    } catch (err) {
      toast.error(`注册失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAddingMcp(false);
    }
  };

  const handleProbeMcp = async (id: string) => {
    setProbingMcpId(id);
    try {
      const res = await riddleApi.probeMCPServer(id);
      if (res.ok) {
        toast.success(`MCP 握手成功：同步 ${res.server?.tools_count ?? 0} 个外部工具`);
      } else {
        toast.error(`MCP 握手异常：${res.error || "连接失败"}`);
      }
      await loadAll();
    } catch (err) {
      toast.error(`探测失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingMcpId("");
    }
  };

  const handleDeleteMcp = async (id: string) => {
    try {
      await riddleApi.deleteMCPServer(id);
      toast.success("已移除该 MCP 服务");
      await loadAll();
    } catch (err) {
      toast.error(`移除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleRefreshDoctor = async () => {
    setLoadingDoctor(true);
    try {
      const res = await riddleApi.getToolchainDoctor(true);
      setDoctor(res);
      toast.success(`宿主环境体检已刷新：就绪 ${res.installed_count} / ${res.total} 项`);
    } catch (err) {
      toast.error(`刷新失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingDoctor(false);
    }
  };

  const handleServiceCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probeHost.trim()) {
      toast.error("请输入目标主机名或 IP");
      return;
    }
    setProbingService(true);
    try {
      const res = await riddleApi.checkServiceAuth({
        host: probeHost.trim(),
        service: probeService,
        port: probePort.trim() ? Number(probePort.trim()) : 0,
      });
      setProbeResult(res);
      if (res.ok) {
        toast.success(
          res.unauthenticated_access
            ? "检测到未授权只读响应暴露！"
            : "握手完成（已开启鉴权或仅返回协议 Banner）",
        );
      } else {
        toast.error(String(res.error || "连接未响应"));
      }
    } catch (err) {
      toast.error(`核验失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingService(false);
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        title="基础设施与开放工具生态"
        description="统一管理多出口代理池健康轮换、Model Context Protocol (MCP) 外部工具服务挂载、宿主机安全工具链体检与只读中间件探针。"
        actions={
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新状态
          </Button>
        }
      />

      <Tabs defaultValue="proxies" className="space-y-4">
        <TabsList>
          <TabsTrigger value="proxies">
            <Globe className="mr-1.5 size-3.5" /> 多出口代理池 ({proxies.length})
          </TabsTrigger>
          <TabsTrigger value="mcp">
            <Plug className="mr-1.5 size-3.5" /> MCP 协议扩展 ({mcpServers.length})
          </TabsTrigger>
          <TabsTrigger value="doctor">
            <Wrench className="mr-1.5 size-3.5" /> 宿主工具体检与只读探针 ({doctor?.installed_count ?? 0}/{doctor?.total ?? 24})
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Outbound Proxy Pool */}
        <TabsContent value="proxies" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">调度策略与批量订阅导入</CardTitle>
                <CardDescription className="text-xs">
                  支持 HTTP / HTTPS / SOCKS5 节点列表或 Base64 订阅内容；连续 3 次传输失败自动熔断冷却 5 分钟。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex items-center justify-between rounded-lg border p-2.5">
                  <div>
                    <div className="font-medium">全局默认启用代理池轮换</div>
                    <div className="text-[11px] text-muted-foreground">开启后原生 HTTP 请求自动轮换健康节点</div>
                  </div>
                  <Switch
                    checked={proxySettings.global_enabled}
                    onCheckedChange={(v) => void handleToggleProxySetting({ global_enabled: v })}
                  />
                </div>

                <div className="flex items-center justify-between rounded-lg border p-2.5">
                  <div>
                    <div className="font-medium">节点故障回退直连</div>
                    <div className="text-[11px] text-muted-foreground">单节点异常时自动回退直连防断流</div>
                  </div>
                  <Switch
                    checked={proxySettings.fallback_direct}
                    onCheckedChange={(v) => void handleToggleProxySetting({ fallback_direct: v })}
                  />
                </div>

                <div className="space-y-1">
                  <Label className="text-[11px]">轮换策略</Label>
                  <select
                    value={proxySettings.strategy}
                    onChange={(e) => void handleToggleProxySetting({ strategy: e.target.value })}
                    className="flex h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                  >
                    <option value="round_robin">顺序均衡轮换 (round_robin)</option>
                    <option value="least_fail">最少失败与最低延迟优先 (least_fail)</option>
                  </select>
                </div>

                <form onSubmit={(e) => void handleImportProxies(e)} className="space-y-2 pt-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-[11px]">批量节点或 Base64 订阅</Label>
                    <select
                      value={proxyScheme}
                      onChange={(e) => setProxyScheme(e.target.value)}
                      className="rounded border bg-background px-1.5 py-0.5 text-[11px]"
                    >
                      <option value="http">默认 http://</option>
                      <option value="socks5">默认 socks5://</option>
                    </select>
                  </div>
                  <Textarea
                    rows={4}
                    placeholder={"http://user:pass@1.2.3.4:8080 # 华东出口1\nsocks5://127.0.0.1:1080\n或粘贴整段 Base64 订阅内容"}
                    value={proxyRawText}
                    onChange={(e) => setProxyRawText(e.target.value)}
                    className="font-mono text-xs"
                  />
                  <Button type="submit" size="sm" className="w-full h-8 text-xs" disabled={importingProxy}>
                    {importingProxy ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Plus className="mr-1.5 size-3.5" />}
                    解析并导入代理节点
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">出口代理节点池 ({proxies.length})</CardTitle>
                <CardDescription className="text-xs">认证口令已自动脱敏；可逐节点测试出口 IP 与延迟</CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>节点标签 / 脱敏地址</TableHead>
                      <TableHead>健康状态</TableHead>
                      <TableHead>出口 IP / 延迟</TableHead>
                      <TableHead>请求 / 失败</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {proxies.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="h-28 text-center text-xs text-muted-foreground">
                          暂无代理节点，左侧粘贴 HTTP / SOCKS5 地址或订阅文本即可启用多出口轮换。
                        </TableCell>
                      </TableRow>
                    ) : (
                      proxies.map((p) => (
                        <TableRow key={p.id}>
                          <TableCell className="text-xs">
                            <div className="font-medium">{p.label}</div>
                            <div className="font-mono text-[11px] text-muted-foreground">{p.masked_url}</div>
                          </TableCell>
                          <TableCell>
                            {!p.enabled ? (
                              <Badge variant="secondary" className="text-[10px]">已停用</Badge>
                            ) : p.circuit_open ? (
                              <Badge variant="destructive" className="text-[10px]">熔断冷却中</Badge>
                            ) : (
                              <Badge variant="default" className="text-[10px]">健康就绪</Badge>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {p.last_exit_ip || "-"}
                            {p.last_latency_ms ? <span className="ml-1 text-muted-foreground">({p.last_latency_ms}ms)</span> : null}
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {p.total_requests} / <span className="text-rose-500">{p.total_failures}</span>
                          </TableCell>
                          <TableCell className="text-right space-x-1">
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 px-2 text-xs"
                              disabled={probingProxyId === p.id}
                              onClick={() => void handleProbeProxy(p.id)}
                            >
                              {probingProxyId === p.id ? <Loader2 className="size-3 animate-spin" /> : "探活"}
                            </Button>
                            {p.circuit_open ? (
                              <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={() => void handleProxyAction(p.id, "reset_breaker")}>
                                <RotateCcw className="size-3" />
                              </Button>
                            ) : null}
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-xs"
                              onClick={() => void handleProxyAction(p.id, p.enabled ? "disable" : "enable")}
                            >
                              {p.enabled ? "停用" : "启用"}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-xs text-destructive"
                              onClick={() => void handleProxyAction(p.id, "delete")}
                            >
                              <Trash2 className="size-3" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 2: MCP Protocol Servers */}
        <TabsContent value="mcp" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">挂载外部 MCP Server</CardTitle>
                <CardDescription className="text-xs">
                  支持 JSON-RPC 2.0 Streamable HTTP 与本地 `stdio` 子进程模式；注册后 Worker 可通过 `mcp_call_tool` 原生调用。
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={(e) => void handleCreateMcp(e)} className="space-y-2.5 text-xs">
                  <div className="space-y-1">
                    <Label className="text-[11px]">服务名称</Label>
                    <Input
                      placeholder="例如：semgrep-mcp 或 internal-cmdb"
                      value={mcpName}
                      onChange={(e) => setMcpName(e.target.value)}
                      className="h-8 text-xs font-mono"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px]">传输协议</Label>
                    <select
                      value={mcpTransport}
                      onChange={(e) => setMcpTransport(e.target.value)}
                      className="flex h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                    >
                      <option value="http">HTTP JSON-RPC 2.0 (Streamable HTTP)</option>
                      <option value="stdio">本地标准输入输出子进程 (stdio)</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px]">{mcpTransport === "http" ? "MCP HTTP Endpoint URL" : "可执行命令 (command)"}</Label>
                    <Input
                      placeholder={mcpTransport === "http" ? "http://127.0.0.1:8900/mcp" : "npx"}
                      value={mcpEndpoint}
                      onChange={(e) => setMcpEndpoint(e.target.value)}
                      className="h-8 text-xs font-mono"
                    />
                  </div>
                  {mcpTransport === "stdio" ? (
                    <div className="space-y-1">
                      <Label className="text-[11px]">启动参数（空格分隔）</Label>
                      <Input
                        placeholder="-y @modelcontextprotocol/server-filesystem ./work"
                        value={mcpArgs}
                        onChange={(e) => setMcpArgs(e.target.value)}
                        className="h-8 text-xs font-mono"
                      />
                    </div>
                  ) : null}
                  <Button type="submit" size="sm" className="w-full h-8 text-xs" disabled={addingMcp}>
                    {addingMcp ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Plug className="mr-1.5 size-3.5" />}
                    注册 MCP 服务
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">已挂载 MCP 服务与工具目录 ({mcpServers.length})</CardTitle>
                <CardDescription className="text-xs">点击「握手同步」执行 `initialize + tools/list` 刷新外部工具 Schema</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {mcpServers.length === 0 ? (
                  <div className="rounded-lg border border-dashed py-12 text-center text-xs text-muted-foreground">
                    尚未挂载外部 MCP Server。
                  </div>
                ) : (
                  mcpServers.map((s) => (
                    <div key={s.id} className="space-y-2 rounded-xl border bg-muted/10 p-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-sm">{s.name}</span>
                          <Badge variant="outline" className="uppercase text-[10px]">{s.transport}</Badge>
                          <Badge variant={s.last_status === "online" ? "default" : "secondary"} className="text-[10px]">
                            {s.last_status} ({s.tools_count} tools)
                          </Badge>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 text-xs"
                            disabled={probingMcpId === s.id}
                            onClick={() => void handleProbeMcp(s.id)}
                          >
                            {probingMcpId === s.id ? <Loader2 className="mr-1 size-3 animate-spin" /> : <Activity className="mr-1 size-3" />}
                            握手同步
                          </Button>
                          <Button size="sm" variant="ghost" className="h-7 text-xs text-destructive" onClick={() => void handleDeleteMcp(s.id)}>
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {s.endpoint} {s.args?.length ? s.args.join(" ") : ""}
                      </div>
                      {s.last_error ? <div className="text-[11px] text-destructive">错误：{s.last_error}</div> : null}
                      {s.tools?.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {s.tools.map((t) => (
                            <Badge key={t.name} variant="secondary" className="font-mono text-[10px]" title={t.description}>
                              {t.name}
                            </Badge>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 3: Toolchain Doctor & Read-Only Service Auth Checker */}
        <TabsContent value="doctor" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader className="flex flex-row items-center justify-between pb-3">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ServerCog className="size-4 text-primary" /> 宿主机安全工具链体检
                  </CardTitle>
                  <CardDescription className="text-xs">
                    就绪率 {Math.round((doctor?.readiness_ratio ?? 0) * 100)}%（已安装 {doctor?.installed_count ?? 0} / {doctor?.total ?? 0}）
                  </CardDescription>
                </div>
                <Button size="sm" variant="outline" onClick={() => void handleRefreshDoctor()} disabled={loadingDoctor}>
                  {loadingDoctor ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <RefreshCw className="mr-1.5 size-3.5" />}
                  重新体检
                </Button>
              </CardHeader>
              <CardContent className="space-y-3">
                <Progress value={Math.round((doctor?.readiness_ratio ?? 0) * 100)} className="h-1.5" />
                <div className="max-h-96 overflow-y-auto rounded-lg border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>组件</TableHead>
                        <TableHead>分类</TableHead>
                        <TableHead>状态</TableHead>
                        <TableHead>版本 / 用途</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(doctor?.items ?? []).map((it) => (
                        <TableRow key={it.id}>
                          <TableCell className="font-mono text-xs font-medium">{it.name}</TableCell>
                          <TableCell className="text-xs text-muted-foreground">{it.category}</TableCell>
                          <TableCell>
                            {it.installed ? (
                              <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                                <CheckCircle2 className="size-3.5" /> 就绪
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                                <XCircle className="size-3.5" /> 未安装
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="max-w-[300px] truncate text-xs text-muted-foreground">
                            {it.version ? <span className="font-mono text-foreground mr-2">{it.version}</span> : null}
                            {it.purpose}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldCheck className="size-4 text-primary" /> 中间件只读握手核验
                </CardTitle>
                <CardDescription className="text-xs">
                  零破坏发送标准只读握手包（如 Redis PING / ES Cluster Health / 数据库首包 Banner），核验是否存在未授权暴露。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <form onSubmit={(e) => void handleServiceCheck(e)} className="space-y-2.5">
                  <div className="space-y-1">
                    <Label className="text-[11px]">目标主机 / IP</Label>
                    <Input
                      placeholder="127.0.0.1 或 cache.corp.internal"
                      value={probeHost}
                      onChange={(e) => setProbeHost(e.target.value)}
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-1">
                      <Label className="text-[11px]">协议类型</Label>
                      <select
                        value={probeService}
                        onChange={(e) => setProbeService(e.target.value)}
                        className="flex h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                      >
                        {SERVICE_OPTIONS.map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="space-y-1">
                      <Label className="text-[11px]">端口（留空默认）</Label>
                      <Input
                        type="number"
                        placeholder="自动默认端口"
                        value={probePort}
                        onChange={(e) => setProbePort(e.target.value)}
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                  </div>
                  <Button type="submit" size="sm" className="w-full h-8 text-xs" disabled={probingService}>
                    {probingService ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : null}
                    执行只读鉴权配置核验
                  </Button>
                </form>

                {probeResult ? (
                  <pre className="max-h-56 overflow-auto rounded-lg border bg-muted/35 p-2.5 font-mono text-[11px] whitespace-pre-wrap">
                    {JSON.stringify(probeResult, null, 2)}
                  </pre>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
