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
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type UnifiedToolCatalogItem } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const PRIMITIVES = [
  { name: "http_client", label: "HTTP 请求引擎", icon: Globe },
  { name: "browser_runtime", label: "浏览器运行时", icon: Layers },
  { name: "sandbox_exec", label: "隔离执行沙箱", icon: Cpu },
  { name: "oob_channel", label: "带外回连通道", icon: Radio },
  { name: "code_analyzer", label: "源码污点分析", icon: Code2 },
  { name: "asset_discover", label: "资产与指纹侦察", icon: Search },
  { name: "evidence_graph", label: "可修订证据图", icon: GitBranch },
  { name: "memory_recall", label: "经验记忆检索", icon: Brain },
  { name: "ticket_control", label: "蜂群协同控制", icon: Boxes },
  { name: "submit_candidate", label: "候选盲测提交", icon: ShieldCheck },
  { name: "mcp_invoke", label: "外部 MCP 调用", icon: Plug },
  { name: "task_control", label: "策略与状态读取", icon: KeyRound },
];

export default function ToolsDirectoryPage() {
  const [tools, setTools] = React.useState<UnifiedToolCatalogItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [sourceFilter, setSourceFilter] = React.useState<"all" | "builtin" | "custom">("all");
  const [search, setSearch] = React.useState("");
  const [selectedName, setSelectedName] = React.useState<string | null>(null);

  const [overrideDesc, setOverrideDesc] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newKind, setNewKind] = React.useState<"http_template" | "command_template">("http_template");
  const [newSpec, setNewSpec] = React.useState('{\n  "method": "GET",\n  "url": "{{url}}"\n}');
  const [newSchema, setNewSchema] = React.useState('{\n  "type": "object",\n  "properties": {\n    "url": { "type": "string" }\n  },\n  "required": ["url"]\n}');

  const [testArgs, setTestArgs] = React.useState("{}");
  const [testResult, setTestResult] = React.useState<string>("");
  const [testing, setTesting] = React.useState(false);

  const loadTools = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await riddleApi.getUnifiedToolCatalog();
      const items = res.items ?? [];
      setTools(items);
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

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return tools.filter((t) => {
      if (sourceFilter !== "all" && t.source !== sourceFilter) return false;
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
        {PRIMITIVES.map((p) => (
          <div key={p.name} className="flex items-center gap-2 rounded-lg border border-border/75 bg-card px-3 py-2 text-xs">
            <p.icon className="size-3.5 shrink-0 text-primary" />
            <div className="min-w-0">
              <div className="truncate font-medium">{p.label}</div>
              <div className="truncate font-mono text-[10px] text-muted-foreground">{p.name}</div>
            </div>
          </div>
        ))}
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
                {(["all", "builtin", "custom"] as const).map((k) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setSourceFilter(k)}
                    className={cn(
                      "flex-1 rounded-md px-2 py-1 font-medium transition-colors",
                      sourceFilter === k ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {k === "all" ? `全部 (${tools.length})` : k === "builtin" ? "内置" : "自定义"}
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
                      <Badge variant={t.source === "custom" ? "default" : "outline"} className="ml-auto h-4 px-1 text-[9px]">
                        {t.source === "custom" ? "自定义" : t.category || "内置"}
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
            <DialogDescription>支持 HTTP 模板或受控命令模板，保存后自动暴露给引擎调用。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className="text-xs">工具名称 *</Label>
                <Input className="font-mono text-xs" placeholder="my_probe" value={newName} onChange={(e) => setNewName(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">执行类型</Label>
                <Select value={newKind} onValueChange={(v) => setNewKind(v as "http_template" | "command_template")}>
                  <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="http_template">HTTP 模板</SelectItem>
                    <SelectItem value="command_template">命令模板</SelectItem>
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
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>取消</Button>
            <Button onClick={() => void handleCreateCustom()}>创建工具</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
