"use client";

import * as React from "react";
import {
  Activity,
  CheckCircle2,
  ClipboardPaste,
  Download,
  Loader2,
  Play,
  Plug,
  Plus,
  RadioTower,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Server,
  Settings2,
  Trash2,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type AgentProfileItem,
  type MCPPresetItem,
  type MCPServerItem,
  type OOBRelaySettings,
  type ProxyNodeItem,
  type ProxyPoolSettings,
  type ToolchainDoctorReport,
  type UnifiedToolCatalogItem,
  riddleApi,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

function shortAgentLabel(name: string): string {
  return name.split("·")[0]?.trim() || name;
}

function parseKeyValueLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const ln of raw.split(/\r?\n/)) {
    const s = ln.trim();
    if (!s || s.startsWith("#")) continue;
    const eq = s.indexOf("=");
    if (eq > 0) {
      out[s.slice(0, eq).trim()] = s.slice(eq + 1).trim();
    }
  }
  return out;
}

// ══════════════════════════════════════════════════════════════════════════════
// 1. MCP Hub View (Preset Cards + Dashed Add Card + Server Cards + Sheet Drawer)
// ══════════════════════════════════════════════════════════════════════════════

export function McpHubView({ showHeader = true }: { showHeader?: boolean }) {
  const t = useT();
  const [presets, setPresets] = React.useState<MCPPresetItem[]>([]);
  const [servers, setServers] = React.useState<MCPServerItem[]>([]);
  const [agents, setAgents] = React.useState<AgentProfileItem[]>([]);

  // Sheet Drawer State
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [editingServer, setEditingServer] = React.useState<MCPServerItem | null>(null);
  const [drawerTab, setDrawerTab] = React.useState<"config" | "tools">("config");
  const [formName, setFormName] = React.useState("");
  const [formTransport, setFormTransport] = React.useState<"stdio" | "http" | "sse">("stdio");
  const [formEndpoint, setFormEndpoint] = React.useState("");
  const [formArgs, setFormArgs] = React.useState("");
  const [formEnv, setFormEnv] = React.useState("");
  const [formInsecure, setFormInsecure] = React.useState(true);
  const [formRequires, setFormRequires] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [probingId, setProbingId] = React.useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<MCPServerItem | null>(null);

  const load = React.useCallback(async () => {
    const [preRes, srvRes, agRes] = await Promise.allSettled([
      riddleApi.listMcpPresets(),
      riddleApi.listMCPServers(),
      riddleApi.listAgentProfiles(),
    ]);
    if (preRes.status === "fulfilled") setPresets(preRes.value.items ?? []);
    if (srvRes.status === "fulfilled") {
      const list = srvRes.value.items ?? [];
      setServers(list);
      setEditingServer((cur) => (cur ? list.find((x) => x.id === cur.id) ?? cur : null));
    }
    if (agRes.status === "fulfilled") setAgents(agRes.value.items ?? []);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const openAddBlank = () => {
    setEditingServer(null);
    setDrawerTab("config");
    setFormName("");
    setFormTransport("stdio");
    setFormEndpoint("");
    setFormArgs("");
    setFormEnv("");
    setFormInsecure(true);
    setFormRequires("");
    setSheetOpen(true);
  };

  const openFromPreset = (p: MCPPresetItem) => {
    setEditingServer(null);
    setDrawerTab("config");
    setFormName(p.name);
    setFormTransport((p.transport as "stdio" | "http" | "sse") || "stdio");
    setFormEndpoint(p.endpoint);
    setFormArgs((p.args || []).join(" "));
    setFormEnv((p.env_keys || []).map((k) => `${k}=`).join("\n"));
    setFormInsecure(true);
    setFormRequires(p.requires || "");
    setSheetOpen(true);
  };

  const openEditServer = (s: MCPServerItem) => {
    setEditingServer(s);
    setDrawerTab("config");
    setFormName(s.name);
    setFormTransport((s.transport as "stdio" | "http" | "sse") || "stdio");
    setFormEndpoint(s.endpoint);
    setFormArgs((s.args || []).join(" "));
    setFormEnv("");
    setFormInsecure(s.insecure_tls !== false);
    setFormRequires("");
    setSheetOpen(true);
  };

  const handleSaveServer = async () => {
    if (!formName.trim()) {
      toast.error("请填写名称");
      return;
    }
    if (!formEndpoint.trim()) {
      toast.error(formTransport === "stdio" ? "请填写启动命令" : "请填写远程 URL");
      return;
    }
    setSaving(true);
    try {
      const kv = parseKeyValueLines(formEnv);
      const args = formTransport === "stdio" && formArgs.trim() ? formArgs.trim().split(/\s+/) : [];
      const res = await riddleApi.createMcpServerFull({
        ...(editingServer ? { id: editingServer.id } : {}),
        name: formName.trim(),
        transport: formTransport,
        endpoint: formEndpoint.trim(),
        args,
        headers: formTransport !== "stdio" ? kv : {},
        env: formTransport === "stdio" ? kv : {},
        insecure_tls: formInsecure,
      });
      toast.success(editingServer ? "已保存 MCP 配置" : `已添加 MCP 服务器「${res.server.name}」`);
      if (!editingServer) setSheetOpen(false);
      await load();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleProbe = async (serverId: string) => {
    setProbingId(serverId);
    try {
      const res = await riddleApi.probeMCPServer(serverId);
      if (!res.ok) {
        toast.error(`探测失败：${res.error || "连接异常"}`);
      } else {
        toast.success(`发现 ${res.server?.tools_count ?? 0} 个工具`);
      }
      await load();
    } catch (err) {
      toast.error(`探测异常：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingId(null);
    }
  };

  const toggleAgentMcpVisibility = async (agent: AgentProfileItem, serverId: string, on: boolean) => {
    const allIds = servers.map((s) => s.id);
    const currentIds = (agent.bound_mcps || []).includes("*") ? allIds : agent.bound_mcps || [];
    const next = on ? Array.from(new Set([...currentIds, serverId])) : currentIds.filter((x) => x !== serverId);
    try {
      await riddleApi.updateAgentProfile(agent.key, { bound_mcps: next });
      toast.success(`${on ? "授予" : "取消"}「${agent.name}」可见`);
      await load();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const renderDrawerForm = () => (
    <div className="grid gap-4 py-4">
      {formRequires ? (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
          运行依赖说明：{formRequires}
        </div>
      ) : null}

      <div className="grid gap-2">
        <Label className="text-xs">传输方式</Label>
        <div className="flex flex-wrap gap-2">
          {(
            [
              { id: "stdio", label: "stdio（本地）" },
              { id: "http", label: "http（远程）" },
              { id: "sse", label: "sse（流端点）" },
            ] as const
          ).map((tp) => (
            <Button
              key={tp.id}
              type="button"
              size="sm"
              variant={formTransport === tp.id ? "default" : "outline"}
              onClick={() => setFormTransport(tp.id)}
            >
              {tp.label}
            </Button>
          ))}
        </div>
      </div>

      <div className="grid gap-1.5">
        <Label className="text-xs">名称</Label>
        <Input
          placeholder="如 playwright / shodan / burp"
          value={formName}
          onChange={(e) => setFormName(e.target.value)}
        />
      </div>

      {formTransport === "stdio" ? (
        <>
          <div className="grid gap-1.5">
            <Label className="text-xs">命令</Label>
            <Input
              className="font-mono text-xs"
              placeholder="npx / uvx / python"
              value={formEndpoint}
              onChange={(e) => setFormEndpoint(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">参数（空格分隔）</Label>
            <Input
              className="font-mono text-xs"
              placeholder="-y @playwright/mcp@latest"
              value={formArgs}
              onChange={(e) => setFormArgs(e.target.value)}
            />
          </div>
        </>
      ) : (
        <div className="grid gap-2">
          <Label className="text-xs">远程 URL</Label>
          <Input
            className="font-mono text-xs"
            placeholder={formTransport === "sse" ? "http://127.0.0.1:9876/sse" : "https://mcp.example.com/mcp"}
            value={formEndpoint}
            onChange={(e) => setFormEndpoint(e.target.value)}
          />
          <label className="flex items-center gap-2 text-xs text-muted-foreground">
            <Checkbox checked={formInsecure} onCheckedChange={(v) => setFormInsecure(v === true)} />
            跳过 TLS 证书校验（自签证书）
          </label>
        </div>
      )}

      <div className="grid gap-1.5">
        <Label className="text-xs">
          {formTransport !== "stdio"
            ? "请求头（每行 KEY=VALUE，留空保持已存凭据）"
            : "环境变量（每行 KEY=VALUE，留空保持已存变量）"}
        </Label>
        <Textarea
          rows={3}
          className="font-mono text-xs"
          placeholder={formTransport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
          value={formEnv}
          onChange={(e) => setFormEnv(e.target.value)}
        />
      </div>
    </div>
  );

  return (
    <div className="flex flex-1 flex-col gap-5">
      {showHeader ? (
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("MCP")}</h1>
          <p className="text-muted-foreground text-sm">{t("外部 MCP 工具服务器 · 按 Agent 授权可见")}</p>
        </div>
      ) : null}

      {/* Preset Cards Grid */}
      <div className="flex flex-col gap-2.5">
        <div className="flex flex-wrap items-baseline gap-2">
          <h2 className="font-medium text-sm">常用 MCP 预设</h2>
          <span className="text-muted-foreground text-xs">点击即弹出配置抽屉，确认后再保存</span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {presets.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => openFromPreset(p)}
              className="flex flex-col items-start gap-1 rounded-lg border bg-card p-3 text-left transition hover:border-primary/60 hover:shadow-sm"
            >
              <span className="flex items-center gap-2 font-medium text-sm">
                <Server className="size-4 shrink-0 text-muted-foreground" />
                <span className="truncate">{p.title}</span>
              </span>
              <span className="line-clamp-2 text-muted-foreground text-xs leading-relaxed">{p.description}</span>
              {p.requires ? <span className="text-[11px] text-muted-foreground/80">{p.requires}</span> : null}
            </button>
          ))}
        </div>
      </div>

      {/* Dashed Add Card + Registered Server Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <button
          type="button"
          onClick={openAddBlank}
          className="flex min-h-[140px] flex-col items-center justify-center gap-2 rounded-xl border border-foreground/50 border-dashed text-foreground/70 transition hover:bg-muted/60 hover:shadow-sm"
        >
          <Plus className="size-6" />
          <span className="font-medium text-sm">添加 MCP</span>
        </button>

        {servers.map((s) => {
          const isOnline = s.last_status === "online";
          const isError = s.last_status === "error";
          return (
            <Card
              key={s.id}
              onClick={() => openEditServer(s)}
              className="cursor-pointer gap-3 transition hover:border-primary/60 hover:shadow-sm"
            >
              <CardHeader className="pb-0">
                <div className="flex flex-wrap items-center gap-2">
                  <Server className="size-4 shrink-0 text-muted-foreground" />
                  <CardTitle className="truncate text-base">{s.name}</CardTitle>
                  <Badge variant="outline" className="uppercase text-[10px]">
                    {s.transport}
                  </Badge>
                  {isOnline ? (
                    <Badge
                      variant="outline"
                      className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400 text-[11px]"
                    >
                      ● 健康{s.last_latency_ms ? ` · ${s.last_latency_ms}ms` : ""}
                    </Badge>
                  ) : isError ? (
                    <Badge variant="outline" className="border-destructive/50 text-destructive text-[11px]">
                      ● 异常
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="text-muted-foreground text-[11px]">
                      待探测
                    </Badge>
                  )}

                  <div className="ml-auto flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                    <Switch
                      checked={s.enabled}
                      onCheckedChange={() => void riddleApi.toggleMcpServer(s.id).then(load)}
                      aria-label="启用"
                    />
                    <Button
                      size="icon"
                      variant="outline"
                      className="size-7"
                      aria-label="删除"
                      onClick={() => setPendingDelete(s)}
                    >
                      <Trash2 className="size-3.5 text-destructive" />
                    </Button>
                  </div>
                </div>
              </CardHeader>

              <CardContent className="grid gap-3">
                <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
                  <span>{s.tools_count > 0 ? `${s.tools_count} 个工具` : "尚未发现工具"}</span>
                  {s.tools_changed ? (
                    <Badge variant="outline" className="border-amber-500/50 text-amber-600 text-[10px]">
                      描述已变更
                    </Badge>
                  ) : null}
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="ml-auto h-6 px-2 text-xs"
                    disabled={probingId === s.id}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleProbe(s.id);
                    }}
                  >
                    <RefreshCw className={cn("mr-1 size-3", probingId === s.id && "animate-spin")} />
                    探测
                  </Button>
                </div>

                {s.enabled && isError && s.last_error ? (
                  <p className="line-clamp-2 break-all text-destructive text-xs" title={s.last_error}>
                    {s.last_error}
                  </p>
                ) : null}

                <div className="grid gap-1.5" onClick={(e) => e.stopPropagation()}>
                  <span className="text-muted-foreground text-xs">可见性（按 Agent 授权）</span>
                  <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                    {agents.map((ag) => {
                      const checked =
                        (ag.bound_mcps || []).includes("*") || (ag.bound_mcps || []).includes(s.id);
                      return (
                        <label key={ag.key} className="flex cursor-pointer items-center gap-1.5 text-xs" title={ag.name}>
                          <Checkbox
                            checked={checked}
                            onCheckedChange={(v) => void toggleAgentMcpVisibility(ag, s.id, v === true)}
                          />
                          <span>{shortAgentLabel(ag.name)}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Add / Edit MCP Sheet Drawer */}
      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>{editingServer ? editingServer.name : "添加 MCP 服务器"}</SheetTitle>
            <SheetDescription>stdio（本地起进程）、http（远程 JSON-RPC）或 sse（流式端点）</SheetDescription>
          </SheetHeader>

          {editingServer ? (
            <Tabs
              value={drawerTab}
              onValueChange={(v) => setDrawerTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-5 pt-3"
            >
              <TabsList className="w-fit">
                <TabsTrigger value="config">配置</TabsTrigger>
                <TabsTrigger value="tools">
                  工具列表{editingServer.tools_count ? `（${editingServer.tools_count}）` : ""}
                </TabsTrigger>
              </TabsList>

              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderDrawerForm()}
                <div className="flex gap-2 pb-6">
                  <Button onClick={() => void handleSaveServer()} disabled={saving}>
                    <Save className="mr-1.5 size-4" /> 保存
                  </Button>
                </div>
              </TabsContent>

              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto py-4">
                <div className="mb-3 flex items-center justify-between">
                  <span className="text-muted-foreground text-xs">{editingServer.tools?.length ?? 0} 个工具</span>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={probingId === editingServer.id}
                    onClick={() => void handleProbe(editingServer.id)}
                  >
                    <RefreshCw className={cn("mr-1.5 size-3.5", probingId === editingServer.id && "animate-spin")} />
                    刷新发现
                  </Button>
                </div>
                {!editingServer.tools?.length ? (
                  <p className="text-muted-foreground text-xs">尚未发现工具，点击右上角「刷新发现」握手同步。</p>
                ) : (
                  <div className="divide-y rounded-lg border">
                    {editingServer.tools.map((tl) => (
                      <div key={tl.name} className="p-3">
                        <code className="font-mono font-medium text-xs">{tl.name}</code>
                        {tl.description ? (
                          <p className="mt-1 text-muted-foreground text-xs leading-relaxed">{tl.description}</p>
                        ) : null}
                      </div>
                    ))}
                  </div>
                )}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-5">
              {renderDrawerForm()}
              <div className="pb-6">
                <Button onClick={() => void handleSaveServer()} disabled={saving}>
                  <Plus className="mr-1.5 size-4" /> 添加
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* Delete Confirmation */}
      <AlertDialog open={Boolean(pendingDelete)} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除 MCP 服务器「{pendingDelete?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>
              将移除该服务器及其缓存的工具清单；已授权的智能体将不再挂载该服务。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={async () => {
                if (!pendingDelete) return;
                await riddleApi.deleteMCPServer(pendingDelete.id);
                setPendingDelete(null);
                setSheetOpen(false);
                toast.success("已删除 MCP 服务器");
                await load();
              }}
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. Tools Hub View (3-Column ToolGridCard + Builtin Sheet + Custom Tool Sheet)
// ══════════════════════════════════════════════════════════════════════════════

function ToolGridCard({
  tool,
  boundAgentNames,
  onClick,
}: {
  tool: UnifiedToolCatalogItem;
  boundAgentNames: string[];
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "flex flex-col gap-2 rounded-lg border bg-card p-3.5 text-left transition-colors hover:border-primary/50 hover:shadow-sm",
        !tool.enabled && "opacity-60",
      )}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <code className="font-medium font-mono text-sm">{tool.name}</code>
        {tool.source === "builtin" ? (
          <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
            系统
          </Badge>
        ) : (
          <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
            自定义{tool.exec_kind ? `·${tool.exec_kind.replace("_template", "").replace("_script", "")}` : ""}
          </Badge>
        )}
        {tool.has_override ? (
          <Badge variant="outline" className="border-primary/40 px-1.5 py-0 text-[10px] text-primary">
            已微调
          </Badge>
        ) : null}
        {!tool.enabled ? (
          <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-destructive">
            已停用
          </Badge>
        ) : null}
        <span className="ml-auto text-[11px] text-muted-foreground">{tool.category}</span>
      </div>

      <p className="line-clamp-2 min-h-8 text-muted-foreground text-xs leading-relaxed">
        {tool.description || "（无描述）"}
      </p>

      <div className="flex flex-wrap gap-1">
        {boundAgentNames.slice(0, 5).map((nm) => (
          <Badge key={nm} variant="secondary" className="px-1.5 py-0 font-normal text-[10px]">
            {nm}
          </Badge>
        ))}
        {boundAgentNames.length > 5 ? (
          <span className="text-[10px] text-muted-foreground">+{boundAgentNames.length - 5}</span>
        ) : null}
      </div>
    </button>
  );
}

export function ToolsHubView({ showHeader = true }: { showHeader?: boolean }) {
  const t = useT();
  const [catalog, setCatalog] = React.useState<UnifiedToolCatalogItem[]>([]);
  const [agents, setAgents] = React.useState<AgentProfileItem[]>([]);
  const [query, setQuery] = React.useState("");

  // Builtin Tool Sheet State
  const [selectedBuiltin, setSelectedBuiltin] = React.useState<UnifiedToolCatalogItem | null>(null);
  const [btEnabled, setBtEnabled] = React.useState(true);
  const [btDesc, setBtDesc] = React.useState("");
  const [btDefaults, setBtDefaults] = React.useState<Record<string, string>>({});
  const [btBoundAgents, setBtBoundAgents] = React.useState<string[]>([]);
  const [savingBuiltin, setSavingBuiltin] = React.useState(false);

  // Custom Tool Sheet State ("new" or existing UnifiedToolCatalogItem)
  const [customEdit, setCustomEdit] = React.useState<UnifiedToolCatalogItem | "new" | null>(null);
  const [ctName, setCtName] = React.useState("");
  const [ctDesc, setCtDesc] = React.useState("");
  const [ctKind, setCtKind] = React.useState<"python_script" | "command_template" | "http_template">("python_script");
  const [ctEnabled, setCtEnabled] = React.useState(true);
  const [ctHttpMethod, setCtHttpMethod] = React.useState("GET");
  const [ctUrlTpl, setCtUrlTpl] = React.useState("{{base_url}}/actuator/info");
  const [ctCmdTpl, setCtCmdTpl] = React.useState("curl -I -s {{target_url}}");
  const [ctPyScript, setCtPyScript] = React.useState(
    "import hashlib\nraw = str(args.get('input', 'demo'))\nprint('sha256=' + hashlib.sha256(raw.encode()).hexdigest())",
  );
  const [ctBoundAgents, setCtBoundAgents] = React.useState<string[]>([]);
  const [ctSampleParams, setCtSampleParams] = React.useState('{"input": "hello", "base_url": "https://example.com"}');
  const [ctTesting, setCtTesting] = React.useState(false);
  const [ctTestResult, setCtTestResult] = React.useState<{ text: string; isError: boolean } | null>(null);
  const [savingCustom, setSavingCustom] = React.useState(false);
  const [confirmDeleteCustom, setConfirmDeleteCustom] = React.useState(false);

  const load = React.useCallback(async () => {
    const [tlRes, agRes] = await Promise.allSettled([
      riddleApi.getUnifiedToolCatalog(),
      riddleApi.listAgentProfiles(),
    ]);
    if (tlRes.status === "fulfilled") setCatalog(tlRes.value.items ?? []);
    if (agRes.status === "fulfilled") setAgents(agRes.value.items ?? []);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const getBoundAgentsForTool = React.useCallback(
    (t: UnifiedToolCatalogItem): AgentProfileItem[] => {
      if (t.source === "builtin") {
        return agents.filter((ag) => !(ag.disabled_tools || []).includes(t.name));
      }
      const raw = t.raw_name || t.name.replace(/^custom_/, "");
      return agents.filter(
        (ag) => (ag.custom_tools || []).includes("*") || (ag.custom_tools || []).includes(raw),
      );
    },
    [agents],
  );

  const openBuiltinSheet = (t: UnifiedToolCatalogItem) => {
    setSelectedBuiltin(t);
    setBtEnabled(t.enabled);
    setBtDesc(t.description);
    const defs: Record<string, string> = {};
    for (const p of t.parameters || []) {
      if (p.default_value !== undefined && p.default_value !== null && p.default_value !== "") {
        defs[p.name] = String(p.default_value);
      }
    }
    setBtDefaults(defs);
    setBtBoundAgents(getBoundAgentsForTool(t).map((a) => a.key));
  };

  const saveBuiltinSheet = async (reset = false) => {
    if (!selectedBuiltin) return;
    setSavingBuiltin(true);
    try {
      await riddleApi.saveBuiltinToolOverride(selectedBuiltin.name, {
        reset,
        enabled: reset ? true : btEnabled,
        custom_description: btDesc.trim(),
        param_defaults: btDefaults,
      });
      if (!reset && !selectedBuiltin.locked_core) {
        await Promise.all(
          agents.map(async (ag) => {
            const shouldHave = btBoundAgents.includes(ag.key);
            const currentlyDisabled = (ag.disabled_tools || []).includes(selectedBuiltin.name);
            if (shouldHave && currentlyDisabled) {
              await riddleApi.updateAgentProfile(ag.key, {
                disabled_tools: (ag.disabled_tools || []).filter((x) => x !== selectedBuiltin.name),
              });
            } else if (!shouldHave && !currentlyDisabled) {
              await riddleApi.updateAgentProfile(ag.key, {
                disabled_tools: [...(ag.disabled_tools || []), selectedBuiltin.name],
              });
            }
          }),
        );
      }
      toast.success(reset ? "已恢复系统默认定义" : `已保存「${selectedBuiltin.name}」`);
      setSelectedBuiltin(null);
      await load();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingBuiltin(false);
    }
  };

  const openCustomSheet = (target: UnifiedToolCatalogItem | "new") => {
    setCustomEdit(target);
    setCtTestResult(null);
    if (target === "new") {
      setCtName("");
      setCtDesc("");
      setCtKind("python_script");
      setCtEnabled(true);
      setCtHttpMethod("GET");
      setCtUrlTpl("{{base_url}}/actuator/info");
      setCtCmdTpl("curl -I -s {{target_url}}");
      setCtPyScript(
        "import hashlib\nraw = str(args.get('input', 'demo'))\nprint('sha256=' + hashlib.sha256(raw.encode()).hexdigest())",
      );
      setCtBoundAgents(agents.map((a) => a.key));
      return;
    }
    const raw = target.raw_name || target.name.replace(/^custom_/, "");
    const spec = (target.template_spec || {}) as Record<string, unknown>;
    setCtName(raw);
    setCtDesc(target.description);
    setCtKind((target.exec_kind as "python_script" | "command_template" | "http_template") || "python_script");
    setCtEnabled(target.enabled);
    setCtHttpMethod(String(spec.method || "GET"));
    setCtUrlTpl(String(spec.url || "{{base_url}}/"));
    setCtCmdTpl(String(spec.command || ""));
    setCtPyScript(String(spec.script || spec.code || ""));
    setCtBoundAgents(getBoundAgentsForTool(target).map((a) => a.key));
  };

  const buildCustomTemplateSpec = () => {
    if (ctKind === "http_template") return { method: ctHttpMethod, url: ctUrlTpl.trim() };
    if (ctKind === "command_template") return { command: ctCmdTpl.trim(), timeout: 20 };
    return { script: ctPyScript, timeout: 15 };
  };

  const runDraftTestInDrawer = async () => {
    let parsedArgs: Record<string, unknown> = {};
    if (ctSampleParams.trim()) {
      try {
        parsedArgs = JSON.parse(ctSampleParams) as Record<string, unknown>;
      } catch {
        toast.error("示例参数 JSON 格式错误");
        return;
      }
    }
    setCtTesting(true);
    setCtTestResult(null);
    try {
      const res = await riddleApi.testRunCustomTool({
        exec_kind: ctKind,
        template_spec: buildCustomTemplateSpec(),
        arguments: parsedArgs,
      });
      const outText = String(res.output ?? res.error ?? JSON.stringify(res, null, 2));
      setCtTestResult({ text: outText, isError: !res.ok });
    } catch (err) {
      setCtTestResult({ text: err instanceof Error ? err.message : String(err), isError: true });
    } finally {
      setCtTesting(false);
    }
  };

  const saveCustomSheet = async () => {
    const cleanKey = ctName.trim().replace(/^custom_/, "");
    if (!/^[a-zA-Z][a-zA-Z0-9_]*$/.test(cleanKey)) {
      toast.error("Key 需以字母开头，仅含字母、数字与下划线");
      return;
    }
    if (!ctDesc.trim()) {
      toast.error("请填写发给模型的工具描述");
      return;
    }
    setSavingCustom(true);
    try {
      const existingItem = customEdit && customEdit !== "new" ? customEdit : null;
      await riddleApi.upsertCustomTool({
        ...(existingItem?.id ? { id: existingItem.id } : {}),
        name: cleanKey,
        description: ctDesc.trim(),
        exec_kind: ctKind,
        template_spec: buildCustomTemplateSpec(),
        enabled: ctEnabled,
      });
      const allCustomRaw = Array.from(
        new Set([
          ...catalog.filter((t) => t.source === "custom").map((t) => t.raw_name || t.name.replace(/^custom_/, "")),
          cleanKey,
        ]),
      );
      await Promise.all(
        agents.map(async (ag) => {
          const curRaw = (ag.custom_tools || []).includes("*") ? allCustomRaw : ag.custom_tools || [];
          const want = ctBoundAgents.includes(ag.key);
          const has = curRaw.includes(cleanKey);
          if (want && !has) {
            await riddleApi.updateAgentProfile(ag.key, { custom_tools: [...curRaw, cleanKey] });
          } else if (!want && has) {
            await riddleApi.updateAgentProfile(ag.key, { custom_tools: curRaw.filter((x) => x !== cleanKey) });
          }
        }),
      );
      toast.success(existingItem ? "已保存自定义工具" : `已创建自定义工具 custom_${cleanKey}`);
      setCustomEdit(null);
      await load();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingCustom(false);
    }
  };

  const allBuiltin = catalog.filter((t) => t.source === "builtin");
  const allCustom = catalog.filter((t) => t.source === "custom");
  const q = query.trim().toLowerCase();
  const matchFn = (t: UnifiedToolCatalogItem) =>
    !q ||
    t.name.toLowerCase().includes(q) ||
    t.category.toLowerCase().includes(q) ||
    t.description.toLowerCase().includes(q);
  const systemTools = allBuiltin.filter(matchFn);
  const customTools = allCustom.filter(matchFn);

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {showHeader ? (
          <div>
            <h1 className="font-semibold text-xl tracking-tight">{t("工具")}</h1>
            <p className="text-muted-foreground text-sm">
              {t("内置工具描述/默认参数覆盖，以及自定义工具构建与在线试跑")}
            </p>
          </div>
        ) : (
          <div className="text-muted-foreground text-xs">点击任意工具卡片打开右侧抽屉进行参数微调、Agent 绑定或试跑调试</div>
        )}
        <div className="relative w-64">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder="按名称、分类或描述筛选…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <Tabs defaultValue="system" className="space-y-3">
        <TabsList>
          <TabsTrigger value="system">系统工具（{allBuiltin.length}）</TabsTrigger>
          <TabsTrigger value="custom">自定义工具（{allCustom.length}）</TabsTrigger>
        </TabsList>

        <TabsContent value="system">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">系统工具</CardTitle>
              <CardDescription>
                {q
                  ? `平台内置执行面，${systemTools.length} / ${allBuiltin.length} 个匹配，点击卡片编辑`
                  : `平台内置执行面，共 ${allBuiltin.length} 个，点击卡片编辑描述、默认值与 Agent 授权`}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {systemTools.length === 0 ? (
                <p className="py-8 text-center text-muted-foreground text-sm">没有匹配的系统工具</p>
              ) : (
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {systemTools.map((t) => (
                    <ToolGridCard
                      key={t.name}
                      tool={t}
                      boundAgentNames={getBoundAgentsForTool(t).map((a) => shortAgentLabel(a.name))}
                      onClick={() => openBuiltinSheet(t)}
                    />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="custom">
          <Card>
            <CardHeader>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <CardTitle className="text-base">自定义工具</CardTitle>
                  <CardDescription>
                    Python 脚本 / 命令模板 / HTTP 接口，共 {allCustom.length} 个，点击卡片编辑或在线试跑
                  </CardDescription>
                </div>
                <Button size="sm" onClick={() => openCustomSheet("new")}>
                  <Plus className="mr-1.5 size-4" /> 新建自定义工具
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <button
                  type="button"
                  onClick={() => openCustomSheet("new")}
                  className="flex min-h-[112px] flex-col items-center justify-center gap-1.5 rounded-lg border border-foreground/45 border-dashed text-foreground/70 transition hover:bg-muted/60"
                >
                  <Plus className="size-5" />
                  <span className="font-medium text-xs">新建自定义工具</span>
                </button>
                {customTools.map((t) => (
                  <ToolGridCard
                    key={t.name}
                    tool={t}
                    boundAgentNames={getBoundAgentsForTool(t).map((a) => shortAgentLabel(a.name))}
                    onClick={() => openCustomSheet(t)}
                  />
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Sheet 1: Builtin Tool Editor */}
      <Sheet open={Boolean(selectedBuiltin)} onOpenChange={(o) => !o && setSelectedBuiltin(null)}>
        <SheetContent
          side="right"
          className="flex w-full flex-col gap-0 p-0 sm:w-[38vw] sm:min-w-[440px] sm:max-w-[38vw]"
        >
          {selectedBuiltin ? (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono text-base">{selectedBuiltin.name}</SheetTitle>
                <SheetDescription>编辑展示给模型的描述、参数默认值与 Agent 绑定</SheetDescription>
              </SheetHeader>

              <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div>
                    <div className="font-medium text-xs">全局启用状态</div>
                    <div className="text-[11px] text-muted-foreground">
                      {selectedBuiltin.locked_core ? "核心汇报/技能工具常驻开启" : "关闭后所有智能体均不再暴露该工具"}
                    </div>
                  </div>
                  <Switch
                    disabled={selectedBuiltin.locked_core}
                    checked={btEnabled}
                    onCheckedChange={setBtEnabled}
                  />
                </div>

                {!selectedBuiltin.locked_core ? (
                  <div className="grid gap-2">
                    <Label className="text-muted-foreground text-xs">绑定 Agent</Label>
                    <div className="flex flex-wrap gap-x-4 gap-y-2">
                      {agents.map((ag) => (
                        <label key={ag.key} className="flex cursor-pointer items-center gap-2 text-xs">
                          <Checkbox
                            checked={btBoundAgents.includes(ag.key)}
                            onCheckedChange={(v) =>
                              setBtBoundAgents((prev) =>
                                v === true ? [...prev, ag.key] : prev.filter((x) => x !== ag.key),
                              )
                            }
                          />
                          <span>{ag.name}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ) : null}

                <div className="grid gap-1.5">
                  <Label className="text-xs">工具描述（发给模型）</Label>
                  <Textarea rows={3} className="text-xs" value={btDesc} onChange={(e) => setBtDesc(e.target.value)} />
                </div>

                {selectedBuiltin.parameters.length > 0 ? (
                  <div className="grid gap-2">
                    <Label className="text-xs">参数默认值覆盖</Label>
                    {selectedBuiltin.parameters.map((p) => (
                      <div key={p.name} className="rounded-lg border p-2.5 text-xs">
                        <div className="flex items-center justify-between font-mono">
                          <span className="font-medium">{p.name}</span>
                          <span className="text-[10px] text-muted-foreground">
                            {p.type}
                            {p.required ? " · 必填" : ""}
                          </span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-muted-foreground">{p.description}</p>
                        {["string", "integer", "number", "boolean"].includes(p.type) ? (
                          <Input
                            className="mt-1.5 h-7 font-mono text-xs"
                            placeholder="留空使用代码默认值"
                            value={btDefaults[p.name] ?? ""}
                            onChange={(e) => setBtDefaults((prev) => ({ ...prev, [p.name]: e.target.value }))}
                          />
                        ) : null}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>

              <Separator />
              <div className="flex items-center gap-2 p-4">
                <Button size="sm" disabled={savingBuiltin} onClick={() => void saveBuiltinSheet(false)}>
                  <Save className="mr-1.5 size-3.5" /> 保存
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={savingBuiltin}
                  onClick={() => void saveBuiltinSheet(true)}
                >
                  <RotateCcw className="mr-1.5 size-3.5" /> 恢复默认
                </Button>
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>

      {/* Sheet 2: Custom Tool Editor + Live Test Runner */}
      <Sheet open={Boolean(customEdit)} onOpenChange={(o) => !o && setCustomEdit(null)}>
        <SheetContent
          side="right"
          className="flex w-full flex-col gap-0 p-0 sm:w-[44vw] sm:min-w-[480px] sm:max-w-[44vw]"
        >
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>
              {customEdit === "new" ? "新建自定义工具" : `编辑 ${customEdit?.name ?? ""}`}
            </SheetTitle>
            <SheetDescription>
              支持 Python 脚本、Shell 命令模板与 HTTP 接口请求；保存前可直接传参测试运行。
            </SheetDescription>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            <div className="grid gap-1.5">
              <Label className="text-xs">Key（英文标识）</Label>
              <Input
                className="font-mono text-xs"
                placeholder="如 jwt_sign / actuator_probe"
                disabled={customEdit !== "new"}
                value={ctName}
                onChange={(e) => setCtName(e.target.value)}
              />
            </div>

            <div className="grid gap-1.5">
              <Label className="text-xs">描述（发给模型说明调用时机）</Label>
              <Textarea rows={2} className="text-xs" value={ctDesc} onChange={(e) => setCtDesc(e.target.value)} />
            </div>

            <div className="grid gap-1.5">
              <Label className="text-xs">执行类型</Label>
              <Select
                value={ctKind}
                onValueChange={(v) => setCtKind(v as "python_script" | "command_template" | "http_template")}
              >
                <SelectTrigger className="w-64 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="python_script">script（Python 隔离脚本）</SelectItem>
                  <SelectItem value="command_template">command（Shell 命令模板）</SelectItem>
                  <SelectItem value="http_template">http（API 请求模板）</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {ctKind === "python_script" ? (
              <div className="grid gap-1.5">
                <Label className="text-xs">Python 正文（可直接读取 `args` 字典并 `print` 输出结果）</Label>
                <Textarea
                  rows={8}
                  className="font-mono text-xs"
                  value={ctPyScript}
                  onChange={(e) => setCtPyScript(e.target.value)}
                />
              </div>
            ) : ctKind === "command_template" ? (
              <div className="grid gap-1.5">
                <Label className="text-xs">命令模板（占位符 `{"{{param}}"}`）</Label>
                <Textarea
                  rows={3}
                  className="font-mono text-xs"
                  value={ctCmdTpl}
                  onChange={(e) => setCtCmdTpl(e.target.value)}
                />
              </div>
            ) : (
              <div className="flex gap-2">
                <div className="grid gap-1.5">
                  <Label className="text-xs">Method</Label>
                  <Select value={ctHttpMethod} onValueChange={setCtHttpMethod}>
                    <SelectTrigger className="w-24 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="GET">GET</SelectItem>
                      <SelectItem value="HEAD">HEAD</SelectItem>
                      <SelectItem value="POST">POST</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid flex-1 gap-1.5">
                  <Label className="text-xs">URL 模板（支持 `{"{{base_url}}"}` 等占位符）</Label>
                  <Input
                    className="font-mono text-xs"
                    value={ctUrlTpl}
                    onChange={(e) => setCtUrlTpl(e.target.value)}
                  />
                </div>
              </div>
            )}

            <div className="grid gap-2">
              <Label className="text-muted-foreground text-xs">绑定 Agent</Label>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {agents.map((ag) => (
                  <label key={ag.key} className="flex cursor-pointer items-center gap-2 text-xs">
                    <Checkbox
                      checked={ctBoundAgents.includes(ag.key)}
                      onCheckedChange={(v) =>
                        setCtBoundAgents((prev) =>
                          v === true ? [...prev, ag.key] : prev.filter((x) => x !== ag.key),
                        )
                      }
                    />
                    <span>{ag.name}</span>
                  </label>
                ))}
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs">
              <Switch checked={ctEnabled} onCheckedChange={setCtEnabled} />
              <span>启用该工具</span>
            </label>

            {/* Drawer-internal Dry-Run Test Box */}
            <div className="grid gap-2 rounded-lg border bg-muted/15 p-3">
              <Label className="font-medium text-xs">测试运行（用当前表单草稿，不会保存）</Label>
              <Textarea
                rows={2}
                className="bg-background font-mono text-xs"
                placeholder='示例参数 JSON，如 {"input": "hello"}'
                value={ctSampleParams}
                onChange={(e) => setCtSampleParams(e.target.value)}
              />
              <div>
                <Button size="sm" variant="outline" disabled={ctTesting} onClick={() => void runDraftTestInDrawer()}>
                  {ctTesting ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Play className="mr-1.5 size-3.5" />}
                  {ctTesting ? "运行中…" : "测试运行"}
                </Button>
              </div>
              {ctTestResult ? (
                <pre
                  className={cn(
                    "max-h-56 overflow-auto whitespace-pre-wrap break-words rounded border bg-background p-2.5 font-mono text-xs",
                    ctTestResult.isError && "border-destructive/40 text-destructive",
                  )}
                >
                  {ctTestResult.text || "（无输出）"}
                </pre>
              ) : null}
            </div>
          </div>

          <Separator />
          <div className="flex items-center gap-2 p-4">
            <Button size="sm" disabled={savingCustom} onClick={() => void saveCustomSheet()}>
              <Save className="mr-1.5 size-3.5" /> {customEdit === "new" ? "创建" : "保存"}
            </Button>
            {customEdit && customEdit !== "new" && customEdit.id ? (
              <Button
                size="sm"
                variant="outline"
                className="text-destructive"
                onClick={() => setConfirmDeleteCustom(true)}
              >
                <Trash2 className="mr-1.5 size-3.5" /> 删除
              </Button>
            ) : null}
          </div>

          <AlertDialog open={confirmDeleteCustom} onOpenChange={setConfirmDeleteCustom}>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>
                  删除自定义工具「{customEdit !== "new" ? customEdit?.name : ""}」？
                </AlertDialogTitle>
                <AlertDialogDescription>删除后绑定该工具的智能体将立即失去它，此操作不可撤销。</AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>取消</AlertDialogCancel>
                <AlertDialogAction
                  onClick={async () => {
                    if (customEdit && customEdit !== "new" && customEdit.id) {
                      await riddleApi.deleteCustomTool(customEdit.id);
                      toast.success("已删除自定义工具");
                    }
                    setConfirmDeleteCustom(false);
                    setCustomEdit(null);
                    await load();
                  }}
                >
                  删除
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </SheetContent>
      </Sheet>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. Proxy Pool Hub View (Clean Top Action Bar + Dialog Modals + Node Table)
// ══════════════════════════════════════════════════════════════════════════════

export function ProxyPoolHubView({ showHeader = true }: { showHeader?: boolean }) {
  const t = useT();
  const [settings, setSettings] = React.useState<ProxyPoolSettings>({
    global_enabled: false,
    strategy: "round_robin",
    fallback_direct: true,
  });
  const [proxies, setProxies] = React.useState<ProxyNodeItem[]>([]);
  const [probingAll, setProbingAll] = React.useState(false);

  // Dialogs instead of raw inline inputs
  const [subDialogOpen, setSubDialogOpen] = React.useState(false);
  const [subUrl, setSubUrl] = React.useState("");
  const [importingSub, setImportingSub] = React.useState(false);

  const [bulkDialogOpen, setBulkDialogOpen] = React.useState(false);
  const [bulkText, setBulkText] = React.useState("");
  const [importingBulk, setImportingBulk] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const res = await riddleApi.getProxies();
      setSettings(res.settings);
      setProxies(res.items ?? []);
    } catch {}
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const usableCount = proxies.filter((p) => p.enabled && !p.circuit_open).length;
  const deadCount = proxies.filter((p) => p.circuit_open).length;

  const handleImportSub = async () => {
    if (!subUrl.trim()) {
      toast.error("请填写订阅链接");
      return;
    }
    setImportingSub(true);
    try {
      const res = await riddleApi.importProxySubscriptionUrl(subUrl.trim(), "clash");
      toast.success(`订阅导入完成：新增 ${res.added} 个节点（跳过重复 ${res.skipped} 个）`);
      setSubUrl("");
      setSubDialogOpen(false);
      await load();
    } catch (err) {
      toast.error(`拉取订阅失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImportingSub(false);
    }
  };

  const handleBulkImport = async () => {
    if (!bulkText.trim()) {
      toast.error("请粘贴代理节点或 Clash proxies 片段");
      return;
    }
    setImportingBulk(true);
    try {
      const res = await riddleApi.importProxies({ raw_text: bulkText.trim() });
      toast.success(`批量导入完成：新增 ${res.added} 个节点`);
      setBulkText("");
      setBulkDialogOpen(false);
      await load();
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImportingBulk(false);
    }
  };

  const handleProbeAll = async () => {
    setProbingAll(true);
    try {
      const res = await riddleApi.probeAllProxies();
      toast.success(`全池检测完成：${res.alive} / ${res.tested} 节点可用`);
      await load();
    } catch (err) {
      toast.error(`检测失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingAll(false);
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          {showHeader ? <h1 className="font-semibold text-xl tracking-tight">{t("代理池")}</h1> : null}
          <label className="flex items-center gap-1.5 text-xs">
            <Switch
              checked={settings.global_enabled}
              onCheckedChange={(v) =>
                void riddleApi.saveProxySettings({ global_enabled: v }).then((r) => {
                  setSettings(r.settings);
                  toast.success(v ? "代理池已启用" : "代理池已停用（回退直连）");
                })
              }
            />
            <span className="text-muted-foreground">{settings.global_enabled ? "已启用" : "已停用"}</span>
          </label>
          <Badge variant={settings.global_enabled && proxies.length > 0 ? "default" : "secondary"}>
            {proxies.length === 0 ? "空池（直连）" : `${usableCount}/${proxies.length} 可用`}
          </Badge>
          {deadCount > 0 ? <Badge variant="destructive">{deadCount} 个熔断</Badge> : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={settings.strategy}
            onValueChange={(v) =>
              void riddleApi.saveProxySettings({ strategy: v }).then((r) => setSettings(r.settings))
            }
          >
            <SelectTrigger className="h-8 w-40 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="round_robin">轮询（均衡出口）</SelectItem>
              <SelectItem value="least_fail">最低延迟优先</SelectItem>
            </SelectContent>
          </Select>

          <Button
            size="sm"
            variant="outline"
            disabled={probingAll || proxies.length === 0}
            onClick={() => void handleProbeAll()}
          >
            {probingAll ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Activity className="mr-1.5 size-3.5" />}
            一键检测
          </Button>
          <Button size="sm" variant="outline" onClick={() => setSubDialogOpen(true)}>
            <Download className="mr-1.5 size-3.5" /> 订阅导入
          </Button>
          <Button size="sm" onClick={() => setBulkDialogOpen(true)}>
            <ClipboardPaste className="mr-1.5 size-3.5" /> 批量导入
          </Button>
        </div>
      </div>

      {proxies.length === 0 ? (
        <div className="flex min-h-[220px] flex-col items-center justify-center gap-3 rounded-xl border border-dashed bg-card p-8 text-center">
          <p className="font-medium text-sm">代理池暂无节点</p>
          <p className="max-w-md text-muted-foreground text-xs">
            支持拉取 Clash YAML / Base64 订阅链接，或批量粘贴 `http://` / `socks5://` 节点；连续失败节点自动熔断冷却。
          </p>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={() => setSubDialogOpen(true)}>
              <Download className="mr-1.5 size-3.5" /> 远程订阅导入
            </Button>
            <Button size="sm" onClick={() => setBulkDialogOpen(true)}>
              <Plus className="mr-1.5 size-3.5" /> 粘贴节点导入
            </Button>
          </div>
        </div>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>节点标签 / 地址</TableHead>
                  <TableHead>延迟 / 出口 IP</TableHead>
                  <TableHead>请求 / 失败</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {proxies.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="font-mono text-xs">
                      <div className="font-medium">{p.label}</div>
                      <div className="text-[11px] text-muted-foreground">{p.masked_url}</div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {p.last_latency_ms > 0 ? `${p.last_latency_ms}ms` : "—"}
                      {p.last_exit_ip ? ` · ${p.last_exit_ip}` : ""}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {p.total_requests} / {p.total_failures}
                    </TableCell>
                    <TableCell>
                      {p.circuit_open ? (
                        <Badge variant="outline" className="border-destructive/50 text-destructive text-[11px]">
                          已熔断
                        </Badge>
                      ) : p.last_latency_ms > 0 && !p.last_error ? (
                        <Badge
                          variant="outline"
                          className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400 text-[11px]"
                        >
                          正常
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-muted-foreground text-[11px]">
                          待检测
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="space-x-1 text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 text-xs"
                        onClick={() => void riddleApi.probeProxy(p.id).then(load)}
                      >
                        测速
                      </Button>
                      {p.circuit_open ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 text-xs"
                          onClick={() => void riddleApi.manageProxy(p.id, "reset_breaker").then(load)}
                        >
                          恢复
                        </Button>
                      ) : null}
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 text-destructive"
                        onClick={() => void riddleApi.manageProxy(p.id, "delete").then(load)}
                      >
                        <Trash2 className="size-3.5" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Subscription Import Dialog */}
      <Dialog open={subDialogOpen} onOpenChange={setSubDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>导入 Clash / Base64 代理订阅</DialogTitle>
            <DialogDescription>
              自动拉取并解析订阅中的 HTTP / HTTPS / SOCKS5 节点并去重入池。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2 py-2">
            <Label className="text-xs">远程订阅 URL</Label>
            <Input
              className="font-mono text-xs"
              placeholder="https://example.com/api/v1/client/subscribe?token=..."
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSubDialogOpen(false)}>
              取消
            </Button>
            <Button disabled={importingSub} onClick={() => void handleImportSub()}>
              {importingSub ? "拉取解析中…" : "拉取并导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Bulk Paste Import Dialog */}
      <Dialog open={bulkDialogOpen} onOpenChange={setBulkDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>批量粘贴导入代理节点</DialogTitle>
            <DialogDescription>
              支持每行一条 `http://user:pass@ip:port`、`socks5://ip:port` 或 Clash YAML `proxies:` 片段。
            </DialogDescription>
          </DialogHeader>
          <Textarea
            rows={7}
            className="font-mono text-xs"
            placeholder={"http://127.0.0.1:7890\nsocks5://127.0.0.1:1080"}
            value={bulkText}
            onChange={(e) => setBulkText(e.target.value)}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setBulkDialogOpen(false)}>
              取消
            </Button>
            <Button disabled={importingBulk} onClick={() => void handleBulkImport()}>
              {importingBulk ? "导入中…" : "确认导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. OOB Relay & Host Environment View (Status Card + Sheet Drawer + Doctor Table)
// ══════════════════════════════════════════════════════════════════════════════

const OOB_MODE_LABELS: Record<string, string> = {
  local: "本机直连（Local）",
  public_url: "公网域名反代",
  ssh_tunnel: "SSH 反向隧道托管",
};

export function OobAndHostEnvView({ showHeader = true }: { showHeader?: boolean }) {
  const t = useT();
  const [oob, setOob] = React.useState<OOBRelaySettings | null>(null);
  const [editOobOpen, setEditOobOpen] = React.useState(false);
  const [draftOob, setDraftOob] = React.useState<OOBRelaySettings | null>(null);
  const [savingOob, setSavingOob] = React.useState(false);
  const [testingOob, setTestingOob] = React.useState(false);
  const [tunnelBusy, setTunnelBusy] = React.useState(false);
  const [doctor, setDoctor] = React.useState<ToolchainDoctorReport | null>(null);
  const [scanningDoctor, setScanningDoctor] = React.useState(false);

  const load = React.useCallback(async () => {
    const [oRes, dRes] = await Promise.allSettled([
      riddleApi.getOobRelaySettings(),
      riddleApi.getToolchainDoctor(false),
    ]);
    if (oRes.status === "fulfilled") setOob(oRes.value);
    if (dRes.status === "fulfilled") setDoctor(dRes.value);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const openOobDrawer = () => {
    if (!oob) return;
    setDraftOob({ ...oob });
    setEditOobOpen(true);
  };

  const handleSaveOob = async () => {
    if (!draftOob) return;
    setSavingOob(true);
    try {
      const res = await riddleApi.saveOobRelaySettings(draftOob);
      setOob(res.settings);
      setEditOobOpen(false);
      toast.success(`回连出口已更新：${res.settings.effective_base_url}`);
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingOob(false);
    }
  };

  const handleTunnelAction = async (action: "start" | "stop") => {
    setTunnelBusy(true);
    try {
      const res = await riddleApi.manageOobTunnel(action);
      if (!res.ok) toast.error(res.error || "隧道操作失败");
      else toast.success(action === "start" ? `SSH 隧道已启动 (PID ${res.pid})` : "SSH 隧道已停止");
      await load();
    } finally {
      setTunnelBusy(false);
    }
  };

  const handleSelfTest = async () => {
    setTestingOob(true);
    try {
      const res = await riddleApi.selfTestOobCallback();
      if (res.ok) toast.success(`回环自检通过 · 已收到回调 ${res.callback_url}`);
      else toast.error(`回环未命中：${res.error || "请检查公网映射或隧道连通"}`);
    } finally {
      setTestingOob(false);
    }
  };

  const groupedDoctor = React.useMemo(() => {
    const groups = new Map<string, ToolchainDoctorReport["items"]>();
    for (const item of doctor?.items ?? []) {
      const cat = item.category || "通用环境";
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat)!.push(item);
    }
    return Array.from(groups.entries());
  }, [doctor]);

  return (
    <div className="flex flex-1 flex-col gap-5">
      {showHeader ? (
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("回连中继与宿主环境")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("公网 OOB 带外验证回连出口托管，以及宿主安全工具二进制体检清单")}
          </p>
        </div>
      ) : null}

      {/* Clean OOB Summary Card (Zero Inline Inputs) */}
      {oob ? (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <CardTitle className="flex items-center gap-2 text-base">
                  <RadioTower className="size-4" /> 带外回连出口配置（OOB / 反连中继）
                </CardTitle>
                <CardDescription>
                  决定无回显 SSRF / RCE 探针的回调目标地址；智能体生成带外载荷时自动按此出口组装。
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" disabled={testingOob} onClick={() => void handleSelfTest()}>
                  {testingOob ? (
                    <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="mr-1.5 size-3.5 text-emerald-600" />
                  )}
                  回环自检
                </Button>
                {oob.mode === "ssh_tunnel" ? (
                  oob.tunnel_running ? (
                    <Button
                      size="sm"
                      variant="outline"
                      className="text-destructive"
                      disabled={tunnelBusy}
                      onClick={() => void handleTunnelAction("stop")}
                    >
                      停止隧道 (PID {oob.tunnel_pid})
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={tunnelBusy}
                      onClick={() => void handleTunnelAction("start")}
                    >
                      启动 SSH 隧道
                    </Button>
                  )
                ) : null}
                <Button size="sm" onClick={openOobDrawer}>
                  <Settings2 className="mr-1.5 size-3.5" /> 修改出口配置
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">当前出口形态</div>
                <div className="mt-1 font-medium text-sm">{OOB_MODE_LABELS[oob.mode] ?? oob.mode}</div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">当前生效回调基址</div>
                <code className="mt-1 block truncate font-mono text-xs">{oob.effective_base_url}</code>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">中转隧道状态</div>
                <div className="mt-1 flex items-center gap-2 text-sm">
                  {oob.mode !== "ssh_tunnel" ? (
                    <span className="text-muted-foreground text-xs">无需托管进程</span>
                  ) : oob.tunnel_running ? (
                    <Badge variant="outline" className="border-emerald-500/50 text-emerald-600">
                      运行中 · PID {oob.tunnel_pid}
                    </Badge>
                  ) : (
                    <Badge variant="secondary">未启动</Badge>
                  )}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* Clean Host Toolchain Doctor Card */}
      {doctor ? (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base">宿主工具体检</CardTitle>
                <CardDescription>
                  系统里有这些工具，智能体就能直接调用；可用 <b>{doctor.installed_count}</b> / {doctor.total}
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={scanningDoctor}
                onClick={async () => {
                  setScanningDoctor(true);
                  try {
                    setDoctor(await riddleApi.getToolchainDoctor(true));
                    toast.success("已刷新宿主工具体检结果");
                  } finally {
                    setScanningDoctor(false);
                  }
                }}
              >
                <RefreshCw className={cn("mr-1.5 size-3.5", scanningDoctor && "animate-spin")} /> 刷新
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            {groupedDoctor.map(([cat, items]) => {
              const okCount = items.filter((x) => x.installed).length;
              return (
                <div key={cat} className="rounded-lg border">
                  <div className="flex items-center justify-between border-b bg-muted/20 px-3.5 py-2 text-xs">
                    <span className="font-medium">{cat}</span>
                    <span className="text-muted-foreground">
                      {okCount}/{items.length} 可用
                    </span>
                  </div>
                  <Table>
                    <TableBody>
                      {items.map((it) => (
                        <TableRow key={it.id}>
                          <TableCell className="w-40 font-mono font-medium text-xs">{it.name}</TableCell>
                          <TableCell className="text-muted-foreground text-xs">{it.purpose || "—"}</TableCell>
                          <TableCell className="font-mono text-muted-foreground text-xs">
                            {it.version || it.path || "—"}
                          </TableCell>
                          <TableCell className="w-24 text-right">
                            {it.installed ? (
                              <Badge className="text-[10px]">可用</Badge>
                            ) : (
                              <Badge variant="outline" className="text-muted-foreground text-[10px]">
                                未安装
                              </Badge>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : null}

      {/* OOB Config Drawer */}
      <Sheet open={editOobOpen} onOpenChange={setEditOobOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>配置带外回连出口</SheetTitle>
            <SheetDescription>选择本机直连、公网域名反代或由平台托管 SSH 反向隧道</SheetDescription>
          </SheetHeader>
          {draftOob ? (
            <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
              <div className="grid gap-1.5">
                <Label className="text-xs">出口形态</Label>
                <Select
                  value={draftOob.mode}
                  onValueChange={(v) => setDraftOob((prev) => (prev ? { ...prev, mode: v } : prev))}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="local">direct · 本机直连可达</SelectItem>
                    <SelectItem value="public_url">manual · 已有公网域名 / FRP 转发</SelectItem>
                    <SelectItem value="ssh_tunnel">ssh · 公网中转机 SSH 隧道托管</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {draftOob.mode === "public_url" ? (
                <div className="grid gap-1.5">
                  <Label className="text-xs">公网回连基础 URL</Label>
                  <Input
                    className="font-mono text-xs"
                    placeholder="https://oob.example.com"
                    value={draftOob.public_base_url}
                    onChange={(e) => setDraftOob({ ...draftOob, public_base_url: e.target.value })}
                  />
                </div>
              ) : null}

              {draftOob.mode === "ssh_tunnel" ? (
                <>
                  <div className="grid gap-1.5">
                    <Label className="text-xs">公网中转机地址（IP 或域名）</Label>
                    <Input
                      className="font-mono text-xs"
                      placeholder="1.2.3.4"
                      value={draftOob.ssh_host}
                      onChange={(e) => setDraftOob({ ...draftOob, ssh_host: e.target.value })}
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div className="grid gap-1.5">
                      <Label className="text-xs">SSH 用户</Label>
                      <Input
                        className="font-mono text-xs"
                        placeholder="root"
                        value={draftOob.ssh_user}
                        onChange={(e) => setDraftOob({ ...draftOob, ssh_user: e.target.value })}
                      />
                    </div>
                    <div className="grid gap-1.5">
                      <Label className="text-xs">远端映射端口</Label>
                      <Input
                        type="number"
                        className="font-mono text-xs"
                        value={draftOob.remote_bind_port}
                        onChange={(e) =>
                          setDraftOob({ ...draftOob, remote_bind_port: Number(e.target.value) || 18899 })
                        }
                      />
                    </div>
                  </div>
                  <div className="grid gap-1.5">
                    <Label className="text-xs">SSH 私钥路径（可选）</Label>
                    <Input
                      className="font-mono text-xs"
                      placeholder="~/.ssh/id_ed25519"
                      value={draftOob.ssh_key_path}
                      onChange={(e) => setDraftOob({ ...draftOob, ssh_key_path: e.target.value })}
                    />
                  </div>
                </>
              ) : null}

              <div className="pt-2">
                <Button disabled={savingOob} onClick={() => void handleSaveOob()}>
                  <Save className="mr-1.5 size-4" /> 保存配置
                </Button>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// 5. Combined Tab Wrapper (kept for /system/settings?tab=extensions compatibility)
// ══════════════════════════════════════════════════════════════════════════════

export function ExtensionsConfigTab() {
  return (
    <Tabs defaultValue="mcp" className="space-y-4">
      <TabsList className="h-auto flex-wrap">
        <TabsTrigger value="mcp">
          <Plug className="mr-1.5 size-3.5" /> MCP
        </TabsTrigger>
        <TabsTrigger value="tools">
          <Wrench className="mr-1.5 size-3.5" /> 工具
        </TabsTrigger>
        <TabsTrigger value="proxies">代理池</TabsTrigger>
        <TabsTrigger value="oob">
          <RadioTower className="mr-1.5 size-3.5" /> 回连与宿主环境
        </TabsTrigger>
      </TabsList>

      <TabsContent value="mcp">
        <McpHubView showHeader={false} />
      </TabsContent>
      <TabsContent value="tools">
        <ToolsHubView showHeader={false} />
      </TabsContent>
      <TabsContent value="proxies">
        <ProxyPoolHubView showHeader={false} />
      </TabsContent>
      <TabsContent value="oob">
        <OobAndHostEnvView showHeader={false} />
      </TabsContent>
    </Tabs>
  );
}
