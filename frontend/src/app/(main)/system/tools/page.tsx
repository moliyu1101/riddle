"use client";

import * as React from "react";
import {
  Boxes,
  Brain,
  Code2,
  Cpu,
  GitBranch,
  Globe,
  KeyRound,
  Layers,
  Loader2,
  Play,
  Plug,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  Trash2,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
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
import { riddleApi, type UnifiedToolCatalogItem } from "@/lib/riddle-api";
import { type AtomicPrimitiveItem, v3Api } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

const PRIMITIVE_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  http_client: Globe,
  browser_runtime: Layers,
  sandbox_exec: Cpu,
  oob_channel: Radio,
  code_analyzer: Code2,
  asset_discover: Search,
  evidence_graph: GitBranch,
  memory_recall: Brain,
  ticket_control: Boxes,
  submit_candidate: ShieldCheck,
  mcp_invoke: Plug,
  task_control: KeyRound,
};

export default function ToolsDirectoryPage() {
  const [primitives, setPrimitives] = React.useState<AtomicPrimitiveItem[]>([]);
  const [tools, setTools] = React.useState<UnifiedToolCatalogItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [sourceFilter, setSourceFilter] = React.useState<"all" | "builtin" | "forged" | "custom">("all");
  const [search, setSearch] = React.useState("");
  const [selectedName, setSelectedName] = React.useState<string | null>(null);

  const [overrideDesc, setOverrideDesc] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [createMode, setCreateMode] = React.useState<"paste" | "manual">("paste");
  const [pasteRequest, setPasteRequest] = React.useState("");
  const [newName, setNewName] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newKind, setNewKind] = React.useState<"http_template" | "command_template" | "python_script">("http_template");
  const [newSpec, setNewSpec] = React.useState('{\n  "method": "GET",\n  "url": "{{url}}"\n}');
  const [newSchema, setNewSchema] = React.useState('{\n  "type": "object",\n  "properties": {\n    "url": { "type": "string" }\n  },\n  "required": ["url"]\n}');

  const [testArgs, setTestArgs] = React.useState("{}");
  const [testResult, setTestResult] = React.useState<string>("");
  const [testing, setTesting] = React.useState(false);

  const loadTools = React.useCallback(async () => {
    setLoading(true);
    try {
      const [res, primRes] = await Promise.all([
        riddleApi.getUnifiedToolCatalog(),
        v3Api.listEnginePrimitives().catch(() => ({ ok: true, count: 0, items: [] as AtomicPrimitiveItem[] })),
      ]);
      const items = res.items ?? [];
      setTools(items);
      setPrimitives(primRes.items ?? []);
      if (items.length > 0 && !selectedName) setSelectedName(items[0].name);
    } catch (err) {
      toast.error(`加载工具目录失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [selectedName]);

  React.useEffect(() => {
    void loadTools();
  }, [loadTools]);

  const isForgedTool = (t: UnifiedToolCatalogItem): boolean => {
    const spec = (t as unknown as { template_spec?: Record<string, unknown> }).template_spec;
    return t.source === "custom" && spec?.origin === "agent_forged";
  };

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return tools.filter((t) => {
      if (sourceFilter === "forged" && !isForgedTool(t)) return false;
      if (sourceFilter === "builtin" && t.source !== "builtin") return false;
      if (sourceFilter === "custom" && t.source !== "custom") return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q)
      );
    });
  }, [tools, sourceFilter, search]);

  const activeTool = tools.find((t) => t.name === selectedName) ?? null;

  React.useEffect(() => {
    if (activeTool) {
      setOverrideDesc(activeTool.description || "");
      setTestResult("");
    }
  }, [activeTool]);

  const handleToggleEnabled = async (tool: UnifiedToolCatalogItem, next: boolean) => {
    try {
      if (tool.source === "builtin") {
        await riddleApi.saveBuiltinToolOverride(tool.name, { enabled: next });
      } else if (tool.id) {
        await riddleApi.toggleCustomTool(tool.id);
      }
      toast.success(next ? `已启用 ${tool.name}` : `已停用 ${tool.name}`);
      await loadTools();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSaveOverride = async () => {
    if (!activeTool || activeTool.source !== "builtin") return;
    setSaving(true);
    try {
      await riddleApi.saveBuiltinToolOverride(activeTool.name, { custom_description: overrideDesc.trim() });
      toast.success("已保存工具描述覆写");
      await loadTools();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleResetOverride = async () => {
    if (!activeTool || activeTool.source !== "builtin") return;
    setSaving(true);
    try {
      await riddleApi.saveBuiltinToolOverride(activeTool.name, { reset: true });
      toast.success("已恢复默认定义");
      await loadTools();
    } finally {
      setSaving(false);
    }
  };

  const handleCreateFromPaste = async () => {
    const raw = pasteRequest.trim().replace(/[\\^]\s*\r?\n\s*/g, " ");
    if (!raw) {
      toast.error("请粘贴 cURL 命令或原始 HTTP 请求");
      return;
    }
    try {
      let method = "GET";
      let url = "";
      const headers: Record<string, string> = {};
      if (/^curl(?:\.exe)?\s+/i.test(raw)) {
        const mMethod = raw.match(/(?:-X|--request)\s+['"]?([A-Z]+)['"]?/i);
        if (mMethod) method = mMethod[1].toUpperCase();
        const mUrl = raw.match(/(https?:\/\/[^\s'"<>\\]+)/i);
        if (mUrl) url = mUrl[1];
        for (const mH of raw.matchAll(/(?:-H|--header)\s+(?:"([^"]+)"|'([^']+)')/gi)) {
          const line = (mH[1] || mH[2] || "").trim();
          const idx = line.indexOf(":");
          if (idx > 0) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
        if (/-d\s|--data/i.test(raw) && method === "GET") method = "POST";
      } else {
        const lines = pasteRequest.trim().replace(/\r\n/g, "\n").split("\n");
        const mStart = lines[0].match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP/i);
        if (!mStart) throw new Error("未识别到 cURL 或标准 HTTP 请求行");
        method = mStart[1].toUpperCase();
        const path = mStart[2];
        let host = "";
        for (const ln of lines.slice(1)) {
          if (!ln.trim()) break;
          const idx = ln.indexOf(":");
          if (idx <= 0) continue;
          const k = ln.slice(0, idx).trim();
          const v = ln.slice(idx + 1).trim();
          if (k.toLowerCase() === "host") host = v;
          else headers[k] = v;
        }
        url = path.startsWith("http") ? path : `https://${host}${path}`;
      }
      if (!url) throw new Error("未能提取目标 URL");
      const slug = (() => {
        try {
          const segs = new URL(url).pathname.split("/").filter(Boolean);
          const clean = (segs[segs.length - 1] || "probe").toLowerCase().replace(/[^a-z0-9_]/g, "_");
          return /^[a-z]/.test(clean) ? clean.slice(0, 32) : `tool_${clean.slice(0, 26)}`;
        } catch {
          return `http_probe_${Date.now().toString(36).slice(-4)}`;
        }
      })();
      const finalName = newName.trim() || slug;
      await riddleApi.upsertCustomTool({
        name: finalName,
        description: newDesc.trim() || `从 ${method} 请求自动生成`,
        exec_kind: "http_template",
        parameters_schema: { type: "object", properties: { base_url: { type: "string", description: "目标根地址（可选覆写）" } } },
        template_spec: { method, url, headers },
        enabled: true,
      });
      toast.success(`已自动生成工具 ${finalName}`);
      setCreateOpen(false);
      setPasteRequest("");
      setNewName("");
      setNewDesc("");
      await loadTools();
    } catch (err) {
      toast.error(`生成失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateCustom = async () => {
    if (!newName.trim()) {
      toast.error("请输入工具名称");
      return;
    }
    try {
      const template_spec = JSON.parse(newSpec);
      const parameters_schema = JSON.parse(newSchema);
      await riddleApi.upsertCustomTool({
        name: newName.trim(),
        description: newDesc.trim() || newName.trim(),
        exec_kind: newKind,
        parameters_schema,
        template_spec,
        enabled: true,
      });
      toast.success(`已创建自定义工具 ${newName.trim()}`);
      setCreateOpen(false);
      setNewName("");
      setNewDesc("");
      await loadTools();
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleTestRun = async () => {
    if (!activeTool || activeTool.source !== "custom") return;
    setTesting(true);
    try {
      const args = JSON.parse(testArgs || "{}");
      const res = await riddleApi.testRunCustomTool({
        tool_id_or_name: activeTool.id || activeTool.name,
        arguments: args,
      });
      setTestResult(JSON.stringify(res, null, 2));
    } catch (err) {
      setTestResult(`Error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTesting(false);
    }
  };

  return (
    <WorkspacePage
      title="原语与工具"
      badge="12 PRIMITIVES"
      description="12 个正交原子原语调度执行，统一管理内置工具覆写与自定义扩展工具。"
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => void loadTools()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 新建自定义工具
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
        {primitives.map((p) => {
          const Icon = PRIMITIVE_ICONS[p.name] ?? Wrench;
          return (
            <div
              key={p.name}
              className={cn(
                "flex flex-col gap-1.5 rounded-lg border px-3 py-2 text-xs transition-colors",
                p.enabled ? "border-border/75 bg-card" : "border-border/40 bg-muted/30 opacity-65",
              )}
            >
              <div className="flex items-center justify-between gap-1.5">
                <div className="flex min-w-0 items-center gap-1.5">
                  <Icon className="size-3.5 shrink-0 text-primary" />
                  <span className="truncate font-mono font-medium text-[11px]">{p.name}</span>
                </div>
                <Switch
                  checked={p.enabled}
                  onCheckedChange={async (checked) => {
                    await v3Api.updateEnginePrimitive(p.name, { enabled: checked, custom_description: p.custom_description });
                    toast.success(checked ? `已启用 ${p.name}` : `已停用 ${p.name}`);
                    await loadTools();
                  }}
                />
              </div>
              <div className="flex items-center justify-between text-[10px] text-muted-foreground tabular-nums">
                <span>调用 {p.stats?.calls ?? 0}</span>
                <span>{Math.round((p.stats?.success_rate ?? 1) * 100)}%</span>
              </div>
            </div>
          );
        })}
      </div>

      <SplitPane
        className="min-h-[520px] lg:grid-cols-[minmax(300px,380px)_minmax(0,1fr)]"
        left={
          <>
            <div className="shrink-0 space-y-2 border-b border-border/70 bg-muted/15 p-3">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索工具名或分类…" className="h-8 bg-background pl-8 text-xs" />
              </div>
              <div className="flex items-center gap-1 rounded-lg bg-muted/50 p-0.5 text-[11px]">
                {(["all", "builtin", "forged", "custom"] as const).map((k) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setSourceFilter(k)}
                    className={cn(
                      "flex-1 rounded-md px-2 py-1 font-medium transition-colors",
                      sourceFilter === k ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {k === "all" ? `全部` : k === "builtin" ? "内置" : k === "forged" ? "自造" : "自定义"}
                  </button>
                ))}
              </div>
            </div>

            <div className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
              {loading ? (
                <div className="py-12 text-center text-xs text-muted-foreground">加载中…</div>
              ) : filtered.length === 0 ? (
                <div className="p-6">
                  <EmptyCanvas icon={Wrench} title="无匹配工具" />
                </div>
              ) : (
                filtered.map((t) => (
                  <button
                    key={t.name}
                    type="button"
                    onClick={() => setSelectedName(t.name)}
                    className={cn(
                      "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                      selectedName === t.name ? "bg-primary/8" : "hover:bg-muted/40",
                    )}
                  >
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-mono font-semibold text-xs">{t.name}</span>
                      <Badge variant={isForgedTool(t) ? "default" : t.source === "custom" ? "secondary" : "outline"} className="ml-auto h-4 px-1 text-[9px]">
                        {isForgedTool(t) ? "AI 自造" : t.source === "custom" ? "自定义" : t.category || "内置"}
                      </Badge>
                    </div>
                    <div className="line-clamp-1 text-[11px] text-muted-foreground">{t.description}</div>
                  </button>
                ))
              )}
            </div>
          </>
        }
        right={
          !activeTool ? (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
              选择左侧工具查看参数 Schema 与覆写设置。
            </div>
          ) : (
            <div className="space-y-5 overflow-y-auto p-5 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/70 pb-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono font-semibold text-base">{activeTool.name}</h2>
                    <Badge variant={activeTool.source === "custom" ? "default" : "secondary"} className="text-[10px]">
                      {activeTool.source === "custom" ? "自定义工具" : "内置工具"}
                    </Badge>
                    {activeTool.locked_core ? (
                      <Badge variant="outline" className="text-[10px]">核心锁定</Badge>
                    ) : null}
                    {activeTool.has_override ? (
                      <Badge variant="outline" className="border-primary/40 text-primary text-[10px]">已覆写</Badge>
                    ) : null}
                  </div>
                  <div className="text-muted-foreground">{activeTool.description}</div>
                </div>
                <div className="flex items-center gap-3">
                  <label className="flex cursor-pointer items-center gap-2 text-xs">
                    <span className="text-muted-foreground">{activeTool.enabled ? "已启用" : "已停用"}</span>
                    <Switch
                      checked={activeTool.enabled}
                      disabled={activeTool.locked_core}
                      onCheckedChange={(v) => void handleToggleEnabled(activeTool, v)}
                    />
                  </label>
                  {activeTool.source === "custom" && activeTool.id ? (
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-8 text-destructive"
                      onClick={async () => {
                        if (!window.confirm(`删除自定义工具 ${activeTool.name}？`)) return;
                        await riddleApi.deleteCustomTool(activeTool.id!);
                        toast.success("已删除");
                        setSelectedName(null);
                        await loadTools();
                      }}
                    >
                      <Trash2 className="size-4" />
                    </Button>
                  ) : null}
                </div>
              </div>

              {/* Parameters Schema */}
              <div className="space-y-2">
                <h3 className="font-semibold text-sm">参数定义</h3>
                {activeTool.parameters.length === 0 ? (
                  <p className="text-muted-foreground">无显式参数</p>
                ) : (
                  <div className="divide-y divide-border/60 rounded-xl border border-border/80">
                    {activeTool.parameters.map((param) => (
                      <div key={param.name} className="grid grid-cols-[140px_70px_1fr] items-start gap-2 px-3.5 py-2">
                        <span className="font-mono font-medium">
                          {param.name}
                          {param.required ? <span className="ml-0.5 text-rose-500">*</span> : null}
                        </span>
                        <span className="font-mono text-[11px] text-muted-foreground">{param.type}</span>
                        <span className="text-muted-foreground">{param.description || "—"}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {activeTool.source === "builtin" ? (
                <div className="space-y-2.5 rounded-xl border border-border/80 bg-muted/15 p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-semibold text-xs">工具描述覆写</h3>
                    {activeTool.has_override ? (
                      <Button size="sm" variant="ghost" className="h-7 gap-1 text-xs" onClick={() => void handleResetOverride()}>
                        <RotateCcw className="size-3" /> 恢复默认
                      </Button>
                    ) : null}
                  </div>
                  <Textarea rows={3} className="bg-background text-xs" value={overrideDesc} onChange={(e) => setOverrideDesc(e.target.value)} />
                  <Button size="sm" className="h-7 gap-1 text-xs" disabled={saving} onClick={() => void handleSaveOverride()}>
                    <Save className="size-3" /> 保存覆写
                  </Button>
                </div>
              ) : (
                <div className="space-y-2.5 rounded-xl border border-border/80 bg-muted/15 p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-semibold text-xs">在线试运行</h3>
                    <Button size="sm" className="h-7 gap-1 text-xs" disabled={testing} onClick={() => void handleTestRun()}>
                      {testing ? <Loader2 className="size-3 animate-spin" /> : <Play className="size-3" />} 执行
                    </Button>
                  </div>
                  <Textarea rows={3} className="bg-background font-mono text-[11px]" value={testArgs} onChange={(e) => setTestArgs(e.target.value)} />
                  {testResult ? (
                    <pre className="max-h-48 overflow-auto rounded-lg border bg-background p-3 font-mono text-[11px]">
                      {testResult}
                    </pre>
                  ) : null}
                </div>
              )}
            </div>
          )
        }
      />

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>新建自定义工具</DialogTitle>
            <DialogDescription>直接粘贴 cURL 或原始 HTTP 请求自动生成工具，无需手写 JSON Schema。</DialogDescription>
          </DialogHeader>
          <Tabs value={createMode} onValueChange={(v) => setCreateMode(v as "paste" | "manual")} className="space-y-3">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="paste" className="text-xs">粘贴 cURL / 请求（推荐）</TabsTrigger>
              <TabsTrigger value="manual" className="text-xs">模板 JSON / Python</TabsTrigger>
            </TabsList>
            <TabsContent value="paste" className="space-y-2.5 text-xs">
              <Textarea
                rows={7}
                className="font-mono text-[11px] leading-relaxed"
                placeholder={"直接粘贴 Copy as cURL 或 Burp 原始 HTTP 请求：\n\ncurl 'https://app.example.com/api/info' -H 'X-Token: xxx'"}
                value={pasteRequest}
                onChange={(e) => setPasteRequest(e.target.value)}
              />
              <div className="grid grid-cols-2 gap-2.5">
                <Input className="font-mono text-xs" placeholder="工具名（可选，自动生成）" value={newName} onChange={(e) => setNewName(e.target.value)} />
                <Input className="text-xs" placeholder="用途说明（可选）" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
              </div>
            </TabsContent>
            <TabsContent value="manual" className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <Label className="text-xs">工具名称 *</Label>
                  <Input className="font-mono text-xs" placeholder="my_probe" value={newName} onChange={(e) => setNewName(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">执行类型</Label>
                  <Select
                    value={newKind}
                    onValueChange={(v) => {
                      const kind = v as "http_template" | "command_template" | "python_script";
                      setNewKind(kind);
                      if (kind === "python_script") {
                        setNewSpec(
                          '{\n  "script": "import json, os\\nargs = json.loads(os.environ.get(\\"RIDDLE_TOOL_ARGS\\", \\"{}\\"))\\nprint(json.dumps({\\"ok\\": True, \\"echo\\": args}))"\n}',
                        );
                        setNewSchema('{\n  "type": "object",\n  "properties": {\n    "input": { "type": "string" }\n  }\n}');
                      } else if (kind === "command_template") {
                        setNewSpec('{\n  "command": "curl -sI {{url}}"\n}');
                      } else {
                        setNewSpec('{\n  "method": "GET",\n  "url": "{{url}}"\n}');
                      }
                    }}
                  >
                    <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http_template">HTTP 模板</SelectItem>
                      <SelectItem value="command_template">命令模板</SelectItem>
                      <SelectItem value="python_script">Python 脚本（AST 审计）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">描述</Label>
                <Input className="text-xs" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">模板定义 (JSON)</Label>
                <Textarea rows={4} className="font-mono text-[11px]" value={newSpec} onChange={(e) => setNewSpec(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">参数 Schema (JSON)</Label>
                <Textarea rows={4} className="font-mono text-[11px]" value={newSchema} onChange={(e) => setNewSchema(e.target.value)} />
              </div>
            </TabsContent>
          </Tabs>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>取消</Button>
            <Button onClick={() => void (createMode === "paste" ? handleCreateFromPaste() : handleCreateCustom())}>创建工具</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
