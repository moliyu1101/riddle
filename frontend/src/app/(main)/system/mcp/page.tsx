"use client";

import * as React from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Loader2,
  Plug,
  Plus,
  Radio,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, MetricStrip, SplitPane, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type MCPPresetItem, type MCPServerItem } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

interface BuiltinMcpInfo {
  server: string;
  version: string;
  tools: Array<{ name: string; description: string }>;
}

export default function McpHubPage() {
  const [builtin, setBuiltin] = React.useState<BuiltinMcpInfo | null>(null);
  const [servers, setServers] = React.useState<MCPServerItem[]>([]);
  const [presets, setPresets] = React.useState<MCPPresetItem[]>([]);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [probingId, setProbingId] = React.useState<string | null>(null);

  const [addOpen, setAddOpen] = React.useState(false);
  const [formName, setFormName] = React.useState("");
  const [formTransport, setFormTransport] = React.useState("http");
  const [formEndpoint, setFormEndpoint] = React.useState("");
  const [formArgs, setFormArgs] = React.useState("");
  const [formHeaders, setFormHeaders] = React.useState("");
  const [formEnv, setFormEnv] = React.useState("");
  const [formInsecureTls, setFormInsecureTls] = React.useState(true);
  const [pasteText, setPasteText] = React.useState("");
  const [addMode, setAddMode] = React.useState<"paste" | "manual">("paste");
  const [saving, setSaving] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [bRes, sRes, pRes] = await Promise.allSettled([
        fetch("/api/v1/mcp/tools", { credentials: "include" }).then((r) => (r.ok ? r.json() : null)),
        riddleApi.listMCPServers(),
        riddleApi.listMcpPresets(),
      ]);
      if (bRes.status === "fulfilled" && bRes.value) setBuiltin(bRes.value as BuiltinMcpInfo);
      if (sRes.status === "fulfilled") {
        const items = sRes.value.items ?? [];
        setServers(items);
        if (items.length > 0 && !selectedId) setSelectedId(items[0].id);
      }
      if (pRes.status === "fulfilled") setPresets(pRes.value.items ?? []);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCopyConfig = async () => {
    const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:18800";
    const snippet = JSON.stringify({ mcpServers: { "riddle-1.0": { url: `${origin}/api/v1/mcp` } } }, null, 2);
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      toast.success("已复制 MCP 客户端配置 JSON");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("复制失败");
    }
  };

  const handleSmartImportMcp = async () => {
    const raw = pasteText.trim();
    if (!raw) {
      toast.error("请粘贴 mcpServers JSON、启动命令或 HTTP/SSE 地址");
      return;
    }
    setSaving(true);
    try {
      const toCreate: Array<{ name: string; transport: string; endpoint: string; args: string[]; env?: Record<string, string>; headers?: Record<string, string>; insecure_tls?: boolean }> = [];
      if (raw.startsWith("{")) {
        const obj = JSON.parse(raw) as Record<string, unknown>;
        const map = (obj.mcpServers && typeof obj.mcpServers === "object" ? obj.mcpServers : obj) as Record<string, Record<string, unknown>>;
        for (const [key, cfg] of Object.entries(map)) {
          if (!cfg || typeof cfg !== "object") continue;
          if (typeof cfg.url === "string" && cfg.url.trim()) {
            const url = cfg.url.trim();
            toCreate.push({
              name: key,
              transport: url.includes("/sse") ? "sse" : "http",
              endpoint: url,
              args: [],
              headers: (cfg.headers as Record<string, string>) || {},
              env: (cfg.env as Record<string, string>) || {},
              insecure_tls: true,
            });
          } else if (typeof cfg.command === "string" && cfg.command.trim()) {
            toCreate.push({
              name: key,
              transport: "stdio",
              endpoint: cfg.command.trim(),
              args: Array.isArray(cfg.args) ? cfg.args.map(String) : [],
              env: (cfg.env as Record<string, string>) || {},
              insecure_tls: true,
            });
          }
        }
      } else if (/^https?:\/\//i.test(raw)) {
        const hostName = (() => {
          try {
            return new URL(raw).hostname.replace(/[^a-zA-Z0-9_-]/g, "-");
          } catch {
            return "mcp-remote";
          }
        })();
        toCreate.push({
          name: hostName,
          transport: raw.includes("/sse") ? "sse" : "http",
          endpoint: raw,
          args: [],
          insecure_tls: true,
        });
      } else {
        const parts = raw.split(/\s+/).filter(Boolean);
        const cmd = parts[0];
        const args = parts.slice(1);
        const inferred = args.find((a) => !a.startsWith("-"))?.split("/").pop()?.replace(/@.*$/, "") || cmd;
        toCreate.push({ name: inferred, transport: "stdio", endpoint: cmd, args, insecure_tls: true });
      }
      if (toCreate.length === 0) {
        toast.error("未识别到有效的 MCP 服务配置");
        return;
      }
      for (const item of toCreate) {
        await riddleApi.createMcpServerFull(item);
      }
      toast.success(`已自动识别并挂载 ${toCreate.length} 个 MCP 服务`);
      setAddOpen(false);
      setPasteText("");
      await loadAll();
    } catch (err) {
      toast.error(`解析挂载失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleCreateServer = async () => {
    if (!formName.trim() || !formEndpoint.trim()) {
      toast.error("请填写名称与地址/命令");
      return;
    }
    setSaving(true);
    try {
      const headers = formHeaders.trim() ? (JSON.parse(formHeaders) as Record<string, string>) : {};
      const env = formEnv.trim() ? (JSON.parse(formEnv) as Record<string, string>) : {};
      const res = await riddleApi.createMcpServerFull({
        name: formName.trim(),
        transport: formTransport,
        endpoint: formEndpoint.trim(),
        args: formArgs.split(/\s+/).map((s) => s.trim()).filter(Boolean),
        headers,
        env,
        insecure_tls: formInsecureTls,
      });
      toast.success(`已挂载 ${res.server.name}`);
      setAddOpen(false);
      setFormName("");
      setFormEndpoint("");
      setFormArgs("");
      setFormHeaders("");
      setFormEnv("");
      await loadAll();
      setSelectedId(res.server.id);
    } catch (err) {
      toast.error(`添加失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleProbe = async (serverId: string) => {
    setProbingId(serverId);
    try {
      const res = await riddleApi.probeMCPServer(serverId);
      if (res.ok) toast.success("探测成功，已更新工具清单");
      else toast.error(res.error || "探测失败");
      await loadAll();
    } catch (err) {
      toast.error(`探测失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingId(null);
    }
  };

  const activeServer = servers.find((s) => s.id === selectedId) ?? null;

  return (
    <WorkspacePage
      title="双向 MCP 中心"
      badge="MCP 2024-11"
      description="对外暴露 Riddle 1.0 能力给 IDE 智能体调用，同时支持挂载外部 MCP 工具扩展。"
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
          <Button variant="outline" size="sm" onClick={() => void handleCopyConfig()}>
            {copied ? <Check className="mr-1.5 size-3.5" /> : <Copy className="mr-1.5 size-3.5" />}
            复制配置 JSON
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 挂载外部服务
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "内置 Server", value: builtin?.server ?? "riddle-1.0-mcp", icon: Radio, accentClass: "text-emerald-500", hint: "POST /api/v1/mcp & stdio" },
          { label: "对外暴露工具", value: `${builtin?.tools.length ?? 5} 个`, icon: Plug, accentClass: "text-primary", hint: `v${builtin?.version ?? "1.0.0"}` },
          { label: "已挂载外部服务", value: servers.length, icon: Activity, hint: `已启用 ${servers.filter((s) => s.enabled).length} 个` },
        ]}
      />

      {builtin?.tools?.length ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {builtin.tools.map((t) => (
            <div key={t.name} className="rounded-xl border border-border/75 bg-card p-3 text-xs">
              <div className="truncate font-mono font-semibold text-primary">{t.name}</div>
              <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">{t.description}</p>
            </div>
          ))}
        </div>
      ) : null}

      <SplitPane
        className="min-h-[440px] lg:grid-cols-[minmax(300px,380px)_minmax(0,1fr)]"
        left={
          <div className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
            {loading ? (
              <div className="py-12 text-center text-xs text-muted-foreground">加载中…</div>
            ) : servers.length === 0 ? (
              <div className="p-6">
                <EmptyCanvas
                  icon={Plug}
                  title="暂未挂载外部 MCP"
                  description="点击「挂载外部服务」或从预设快速接入。"
                  action={
                    <Button size="sm" variant="outline" onClick={() => setAddOpen(true)}>
                      <Plus className="mr-1.5 size-3.5" /> 添加服务
                    </Button>
                  }
                />
              </div>
            ) : (
              servers.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSelectedId(s.id)}
                  className={cn(
                    "flex w-full flex-col gap-1 px-3.5 py-3 text-left transition-colors",
                    selectedId === s.id ? "bg-primary/8" : "hover:bg-muted/40",
                  )}
                >
                  <div className="flex items-center gap-2">
                    <span className="truncate font-semibold text-xs">{s.name}</span>
                    {Boolean((s as unknown as { tools_changed?: boolean }).tools_changed) ? (
                      <Badge variant="destructive" className="h-4 px-1 text-[9px]">
                        <AlertTriangle className="mr-0.5 size-2.5" /> 变更告警
                      </Badge>
                    ) : null}
                    <Badge variant="outline" className="ml-auto font-mono text-[9px] uppercase">
                      {s.transport}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                    <span className="truncate font-mono">{s.endpoint}</span>
                    <span className="shrink-0 font-mono">{s.tools_count} 工具</span>
                  </div>
                </button>
              ))
            )}
          </div>
        }
        right={
          !activeServer ? (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
              选择左侧 MCP 服务查看健康状态与发现的工具列表。
            </div>
          ) : (
            <div className="space-y-4 overflow-y-auto p-5 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/70 pb-4">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-semibold text-base">{activeServer.name}</h2>
                    <Badge variant="outline" className="font-mono text-[10px] uppercase">{activeServer.transport}</Badge>
                    <Badge variant={activeServer.last_status === "ok" ? "default" : "secondary"} className="text-[10px]">
                      {activeServer.last_status || "未探测"}
                    </Badge>
                  </div>
                  <div className="break-all font-mono text-muted-foreground">{activeServer.endpoint}</div>
                </div>
                <div className="flex items-center gap-2">
                  <Switch
                    checked={activeServer.enabled}
                    onCheckedChange={async () => {
                      await riddleApi.toggleMcpServer(activeServer.id);
                      await loadAll();
                    }}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-xs"
                    disabled={probingId === activeServer.id}
                    onClick={() => void handleProbe(activeServer.id)}
                  >
                    {probingId === activeServer.id ? <Loader2 className="size-3 animate-spin" /> : <Activity className="size-3" />}
                    探测
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7 text-destructive"
                    onClick={async () => {
                      if (!window.confirm(`移除 MCP 服务 ${activeServer.name}？`)) return;
                      await riddleApi.deleteMCPServer(activeServer.id);
                      toast.success("已移除");
                      setSelectedId(null);
                      await loadAll();
                    }}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>

              {Boolean((activeServer as unknown as { tools_changed?: boolean }).tools_changed) ? (
                <div className="flex items-start gap-2.5 rounded-lg border border-destructive/50 bg-destructive/10 p-3 text-xs text-destructive">
                  <ShieldAlert className="mt-0.5 size-4 shrink-0" />
                  <div className="space-y-1">
                    <div className="font-semibold">检测到远端工具 Schema 指纹突变（防 Rug-Pull 投毒告警）</div>
                    <div className="font-mono text-[11px] opacity-90">
                      Hash: {String((activeServer as unknown as { tools_hash?: string }).tools_hash || "").slice(0, 16) || "unknown"} — 请核对新增/变更的工具描述后点击「探测」重新同步确认。
                    </div>
                  </div>
                </div>
              ) : null}

              {activeServer.last_error ? (
                <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 font-mono text-[11px] text-destructive">
                  {activeServer.last_error}
                </div>
              ) : null}

              <div className="space-y-2">
                <div className="font-semibold">发现的工具（{activeServer.tools?.length ?? 0}）</div>
                {(activeServer.tools ?? []).length === 0 ? (
                  <p className="text-muted-foreground">尚未拉取到工具，点击「探测」刷新。</p>
                ) : (
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                    {activeServer.tools.map((t) => (
                      <div key={t.name} className="rounded-lg border border-border/75 bg-muted/15 p-3">
                        <div className="font-mono font-medium text-primary">{t.name}</div>
                        <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">{t.description || "—"}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )
        }
      />

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>挂载外部 MCP 服务</DialogTitle>
            <DialogDescription>直接粘贴 Claude / Cursor 配置 JSON、启动命令或 URL，一键自动导入。</DialogDescription>
          </DialogHeader>
          <Tabs value={addMode} onValueChange={(v) => setAddMode(v as "paste" | "manual")} className="space-y-3">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="paste" className="text-xs">智能直贴（推荐）</TabsTrigger>
              <TabsTrigger value="manual" className="text-xs">高级参数</TabsTrigger>
            </TabsList>
            <TabsContent value="paste" className="space-y-2.5 text-xs">
              <Textarea
                rows={7}
                className="font-mono text-[11px] leading-relaxed"
                placeholder={'支持直接粘贴任意格式：\n\n1) { "mcpServers": { "playwright": { "command": "npx", "args": ["-y", "@playwright/mcp@latest"] } } }\n2) npx -y @modelcontextprotocol/server-fetch\n3) http://127.0.0.1:9876/sse'}
                value={pasteText}
                onChange={(e) => setPasteText(e.target.value)}
              />
              {presets.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {presets.slice(0, 6).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() =>
                        setPasteText(
                          p.transport === "stdio"
                            ? `${p.endpoint} ${(p.args || []).join(" ")}`.trim()
                            : p.endpoint,
                        )
                      }
                      className="rounded-md border bg-muted/30 px-2 py-1 text-[11px] hover:border-primary/40"
                    >
                      {p.title || p.name}
                    </button>
                  ))}
                </div>
              ) : null}
            </TabsContent>
            <TabsContent value="manual" className="space-y-3 text-xs">
              <div className="grid grid-cols-3 gap-2.5">
                <div className="col-span-2 space-y-1">
                  <Label className="text-xs">名称 *</Label>
                  <Input value={formName} onChange={(e) => setFormName(e.target.value)} placeholder="如 nuclei-mcp" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">协议</Label>
                  <Select value={formTransport} onValueChange={setFormTransport}>
                    <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http">HTTP</SelectItem>
                      <SelectItem value="sse">SSE</SelectItem>
                      <SelectItem value="stdio">stdio</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">端点 URL 或启动命令 *</Label>
                <Input className="font-mono text-xs" value={formEndpoint} onChange={(e) => setFormEndpoint(e.target.value)} placeholder="http://127.0.0.1:9000/mcp 或 npx" />
              </div>
              {formTransport === "stdio" ? (
                <div className="space-y-1">
                  <Label className="text-xs">命令参数（空格分隔）</Label>
                  <Input className="font-mono text-xs" value={formArgs} onChange={(e) => setFormArgs(e.target.value)} />
                </div>
              ) : null}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label className="text-xs">请求头 Headers (JSON，可选)</Label>
                  <Textarea rows={2} className="font-mono text-[11px]" placeholder='{"Authorization":"Bearer ..."}' value={formHeaders} onChange={(e) => setFormHeaders(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">环境变量 Env (JSON，可选)</Label>
                  <Textarea rows={2} className="font-mono text-[11px]" placeholder='{"API_KEY":"..."}' value={formEnv} onChange={(e) => setFormEnv(e.target.value)} />
                </div>
              </div>
              <label className="flex cursor-pointer items-center justify-between rounded-lg border border-border/70 px-3 py-2 text-xs">
                <span className="text-muted-foreground">忽略自签名 TLS 证书（内网 MCP）</span>
                <Switch checked={formInsecureTls} onCheckedChange={setFormInsecureTls} />
              </label>
            </TabsContent>
          </Tabs>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>取消</Button>
            <Button disabled={saving} onClick={() => void (addMode === "paste" ? handleSmartImportMcp() : handleCreateServer())}>
              {saving ? "挂载中…" : "确认挂载"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
