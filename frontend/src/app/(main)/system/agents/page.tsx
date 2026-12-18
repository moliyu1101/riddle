"use client";

import * as React from "react";
import Link from "next/link";
import {
  Bot,
  Code2,
  GitBranch,
  History,
  Plus,
  RotateCcw,
  Save,
  Search,
  Trash2,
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
  AlertDialogTrigger,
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type AgentAssemblyChainResponse,
  type AgentProfileDetail,
  type AgentProfileItem,
  type MCPServerItem,
  type SkillPackageItem,
  type UnifiedToolCatalogItem,
  riddleApi,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

const EFFORT_LABELS: Record<string, string> = {
  "": "跟随默认",
  low: "Low · 快速低耗",
  medium: "Medium · 均衡",
  high: "High · 深度推理",
};

function AgentGridCard({
  agent,
  onOpen,
  onOpenChain,
  onDeleted,
}: {
  agent: AgentProfileItem;
  onOpen: () => void;
  onOpenChain: () => void;
  onDeleted: () => void;
}) {
  return (
    <div className="group relative flex flex-col gap-2 rounded-lg border p-4 transition-colors hover:border-primary/50">
      <button type="button" onClick={onOpen} className="flex flex-col gap-2 text-left">
        <div className="flex flex-wrap items-center gap-2 pr-12">
          <Bot className="size-4 shrink-0 text-muted-foreground" />
          <span className="font-medium text-sm">{agent.name}</span>
          <span className="font-mono text-muted-foreground text-xs">{agent.key}</span>
          {agent.builtin ? (
            <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
              内置
            </Badge>
          ) : (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              自定义
            </Badge>
          )}
          {agent.has_custom_prompt ? (
            <Badge variant="outline" className="border-primary/40 px-1.5 py-0 text-[10px] text-primary">
              独立提示词
            </Badge>
          ) : null}
        </div>

        <p className="line-clamp-2 min-h-8 text-muted-foreground text-xs leading-relaxed">
          {agent.description || "（无描述）"}
        </p>

        <div className="flex flex-wrap gap-1.5 text-[10px] text-muted-foreground">
          <span className="rounded border px-1.5 py-0.5">MCP {agent.mcp_count}</span>
          <span className="rounded border px-1.5 py-0.5">Skill {agent.skill_count}</span>
          <span className="rounded border px-1.5 py-0.5">工具 {agent.tool_count}</span>
          {agent.reasoning_effort ? (
            <span className="rounded border px-1.5 py-0.5 font-mono">思考 {agent.reasoning_effort}</span>
          ) : null}
        </div>
      </button>

      <Button
        variant="ghost"
        size="icon"
        title="查看全链路装配"
        className={cn(
          "absolute top-2 size-7 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100",
          agent.builtin ? "right-2" : "right-9",
        )}
        onClick={(e) => {
          e.stopPropagation();
          onOpenChain();
        }}
      >
        <GitBranch className="size-3.5" />
      </Button>

      {!agent.builtin ? (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              title="删除自定义 Agent"
              className="absolute top-2 right-2 size-7 text-muted-foreground opacity-0 transition-opacity hover:text-destructive group-hover:opacity-100"
              onClick={(e) => e.stopPropagation()}
            >
              <Trash2 className="size-3.5" />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除 Agent「{agent.name}」？</AlertDialogTitle>
              <AlertDialogDescription>
                将一并移除该智能体的独立提示词、版本记录与工具挂载配置。此操作不可撤销。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction
                onClick={async () => {
                  await riddleApi.deleteCustomAgent(agent.key);
                  toast.success(`已删除 Agent「${agent.name}」`);
                  onDeleted();
                }}
              >
                删除
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}
    </div>
  );
}

export default function AgentsAssemblyPage() {
  const t = useT();
  const [agents, setAgents] = React.useState<AgentProfileItem[]>([]);
  const [skills, setSkills] = React.useState<SkillPackageItem[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServerItem[]>([]);
  const [toolCatalog, setToolCatalog] = React.useState<UnifiedToolCatalogItem[]>([]);

  // Active Agent Editor Sheet
  const [editingKey, setEditingKey] = React.useState<string | null>(null);
  const [detail, setDetail] = React.useState<AgentProfileDetail | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [toolFilter, setToolFilter] = React.useState("");

  // Draft State inside Sheet
  const [draftName, setDraftName] = React.useState("");
  const [draftDesc, setDraftDesc] = React.useState("");
  const [draftPromptMode, setDraftPromptMode] = React.useState("append");
  const [draftCustomPrompt, setDraftCustomPrompt] = React.useState("");
  const [draftModelOverride, setDraftModelOverride] = React.useState("");
  const [draftEffort, setDraftEffort] = React.useState("");
  const [draftMaxTurns, setDraftMaxTurns] = React.useState(0);
  const [draftTimeoutSec, setDraftTimeoutSec] = React.useState(600);
  const [draftBoundSkills, setDraftBoundSkills] = React.useState<string[]>([]);
  const [draftBoundMcps, setDraftBoundMcps] = React.useState<string[]>([]);
  const [draftDisabledTools, setDraftDisabledTools] = React.useState<string[]>([]);
  const [draftCustomTools, setDraftCustomTools] = React.useState<string[]>([]);

  // Gate-Flow Chain Sheet
  const [chainOpen, setChainOpen] = React.useState(false);
  const [chainAgentKey, setChainAgentKey] = React.useState<string>("worker");
  const [chainData, setChainData] = React.useState<AgentAssemblyChainResponse | null>(null);
  const [loadingChain, setLoadingChain] = React.useState(false);

  // Create Agent Dialog
  const [createOpen, setCreateOpen] = React.useState(false);
  const [newKey, setNewKey] = React.useState("");
  const [newName, setNewName] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    const [agRes, skRes, mcpRes, tlRes] = await Promise.allSettled([
      riddleApi.listAgentProfiles(),
      riddleApi.listSkillPackages(),
      riddleApi.listMCPServers(),
      riddleApi.getUnifiedToolCatalog(),
    ]);
    if (agRes.status === "fulfilled") setAgents(agRes.value.items ?? []);
    if (skRes.status === "fulfilled") setSkills(skRes.value.items ?? []);
    if (mcpRes.status === "fulfilled") setMcpServers(mcpRes.value.items ?? []);
    if (tlRes.status === "fulfilled") setToolCatalog(tlRes.value.items ?? []);
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const hydrateDraft = (d: AgentProfileDetail) => {
    setDetail(d);
    setDraftName(d.name);
    setDraftDesc(d.description);
    setDraftPromptMode(d.prompt_mode || "append");
    setDraftCustomPrompt(d.custom_prompt || "");
    setDraftModelOverride(d.llm_model_override || "");
    setDraftEffort(d.reasoning_effort || "");
    setDraftMaxTurns(d.max_turns || 0);
    setDraftTimeoutSec(d.timeout_sec || 600);
    setDraftBoundSkills(d.bound_skills || []);
    setDraftBoundMcps(
      (d.bound_mcps || []).includes("*") ? mcpServers.map((m) => m.id) : d.bound_mcps || [],
    );
    setDraftDisabledTools(d.disabled_tools || []);
    const allCustomRaw = toolCatalog
      .filter((t) => t.source === "custom")
      .map((t) => t.raw_name || t.name.replace(/^custom_/, ""));
    setDraftCustomTools((d.custom_tools || []).includes("*") ? allCustomRaw : d.custom_tools || []);
  };

  const openAgentEditor = async (agentKey: string) => {
    setEditingKey(agentKey);
    try {
      const d = await riddleApi.getAgentProfileDetail(agentKey);
      hydrateDraft(d);
    } catch (err) {
      toast.error(`读取配置失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSaveAgent = async () => {
    if (!editingKey) return;
    setSaving(true);
    try {
      const res = await riddleApi.updateAgentProfile(editingKey, {
        name: draftName.trim(),
        description: draftDesc.trim(),
        prompt_mode: draftPromptMode,
        custom_prompt: draftCustomPrompt,
        llm_model_override: draftModelOverride.trim(),
        reasoning_effort: draftEffort,
        max_turns: draftMaxTurns,
        timeout_sec: draftTimeoutSec,
        bound_skills: draftBoundSkills,
        bound_mcps: draftBoundMcps,
        disabled_tools: draftDisabledTools,
        custom_tools: draftCustomTools,
      });
      hydrateDraft(res.agent);
      await loadAll();
      toast.success(`已保存「${res.agent.name}」配置`);
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const openChainView = async (agentKey: string) => {
    setChainAgentKey(agentKey);
    setChainOpen(true);
    setLoadingChain(true);
    try {
      setChainData(await riddleApi.getAgentAssemblyChain(agentKey));
    } finally {
      setLoadingChain(false);
    }
  };

  const handleCreateAgent = async () => {
    const cleanKey = newKey.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]*$/.test(cleanKey) || !newName.trim()) {
      toast.error("Key 需小写字母开头（仅含小写字母/数字/下划线），且名称不能为空");
      return;
    }
    setCreating(true);
    try {
      const res = await riddleApi.createCustomAgent({
        key: cleanKey,
        name: newName.trim(),
        description: newDesc.trim(),
        bound_skills: ["web-api-hunting"],
      });
      toast.success(`已创建 Agent「${res.agent.name}」`);
      setCreateOpen(false);
      setNewKey("");
      setNewName("");
      setNewDesc("");
      await loadAll();
      void openAgentEditor(res.agent.key);
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreating(false);
    }
  };

  const filteredTools = React.useMemo(() => {
    const q = toolFilter.trim().toLowerCase();
    if (!q) return toolCatalog;
    return toolCatalog.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [toolCatalog, toolFilter]);

  return (
    <div className="flex flex-1 flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Agent")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("内置智能体的提示词/资源绑定，以及自定义会话智能体的创建与管理")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void openChainView("worker")}>
            <GitBranch className="mr-1.5 size-3.5" /> 全链路
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 新建 Agent
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Agent 清单</CardTitle>
          <CardDescription>共 {agents.length} 个 · 点击卡片打开配置抽屉</CardDescription>
        </CardHeader>
        <CardContent>
          {agents.length === 0 ? (
            <p className="py-8 text-center text-muted-foreground text-sm">（暂无 Agent）</p>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {agents.map((ag) => (
                <AgentGridCard
                  key={ag.key}
                  agent={ag}
                  onOpen={() => void openAgentEditor(ag.key)}
                  onOpenChain={() => void openChainView(ag.key)}
                  onDeleted={() => void loadAll()}
                />
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create Custom Agent Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>新建自定义 Agent</DialogTitle>
            <DialogDescription>创建会话与专职智能体；Key 用于内部标识，创建后即可配置提示词与工具。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3.5 py-2">
            <div className="grid gap-1.5">
              <Label className="text-xs">Key</Label>
              <Input
                className="font-mono text-xs"
                placeholder="如 api_fuzzer"
                value={newKey}
                onChange={(e) => setNewKey(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">名称</Label>
              <Input
                className="text-xs"
                placeholder="如 接口模糊测试助手"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">描述</Label>
              <Textarea
                rows={2}
                className="text-xs"
                placeholder="一句话说明该 Agent 的职责"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button disabled={creating} onClick={() => void handleCreateAgent()}>
              创建
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Right-Side 4-Tab Agent Editor Sheet */}
      <Sheet open={Boolean(editingKey)} onOpenChange={(o) => !o && setEditingKey(null)}>
        <SheetContent
          side="right"
          className="flex w-full flex-col gap-0 p-0 sm:w-[46vw] sm:min-w-[480px] sm:max-w-[46vw]"
        >
          <SheetHeader className="border-b px-5 py-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
              <div>
                <SheetTitle className="flex items-center gap-2 text-base">
                  <span>{detail?.name || editingKey}</span>
                  <span className="font-mono font-normal text-muted-foreground text-xs">{editingKey}</span>
                </SheetTitle>
                <SheetDescription>{detail?.description || "提示词、参数、可见资源与工具绑定"}</SheetDescription>
              </div>
              {editingKey ? (
                <Button variant="outline" size="sm" onClick={() => void openChainView(editingKey)}>
                  <GitBranch className="mr-1.5 size-3.5" /> 全链路
                </Button>
              ) : null}
            </div>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-5 py-4">
            <Tabs defaultValue="prompt" className="space-y-4">
              <TabsList className="grid w-full grid-cols-4">
                <TabsTrigger value="prompt">提示词</TabsTrigger>
                <TabsTrigger value="skills">Skill（{draftBoundSkills.length}）</TabsTrigger>
                <TabsTrigger value="mcp">MCP（{draftBoundMcps.length}）</TabsTrigger>
                <TabsTrigger value="tools">工具</TabsTrigger>
              </TabsList>

              <TabsContent value="prompt" className="space-y-4">
                <div className="grid grid-cols-2 gap-3">
                  <div className="grid gap-1.5">
                    <Label className="text-xs">名称</Label>
                    <Input className="text-xs" value={draftName} onChange={(e) => setDraftName(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label className="text-xs">思考强度（Effort）</Label>
                    <Select
                      value={draftEffort || "inherit"}
                      onValueChange={(v) => setDraftEffort(v === "inherit" ? "" : v)}
                    >
                      <SelectTrigger className="text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="inherit">{EFFORT_LABELS[""]}</SelectItem>
                        <SelectItem value="low">{EFFORT_LABELS.low}</SelectItem>
                        <SelectItem value="medium">{EFFORT_LABELS.medium}</SelectItem>
                        <SelectItem value="high">{EFFORT_LABELS.high}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-3">
                  <div className="grid gap-1.5">
                    <Label className="text-xs">指定模型（可选）</Label>
                    <Input
                      className="font-mono text-xs"
                      placeholder="留空继承全局"
                      value={draftModelOverride}
                      onChange={(e) => setDraftModelOverride(e.target.value)}
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label className="text-xs">最大轮数（0=自适应）</Label>
                    <Input
                      type="number"
                      className="text-xs"
                      value={draftMaxTurns}
                      onChange={(e) => setDraftMaxTurns(Number(e.target.value) || 0)}
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label className="text-xs">超时（秒）</Label>
                    <Input
                      type="number"
                      className="text-xs"
                      value={draftTimeoutSec}
                      onChange={(e) => setDraftTimeoutSec(Number(e.target.value) || 600)}
                    />
                  </div>
                </div>

                <div className="grid gap-1.5">
                  <Label className="text-xs">描述</Label>
                  <Input className="text-xs" value={draftDesc} onChange={(e) => setDraftDesc(e.target.value)} />
                </div>

                <div className="space-y-2 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Label className="text-xs">独立提示词模式</Label>
                    <div className="flex gap-1.5">
                      {[
                        { id: "append", label: "追加" },
                        { id: "prepend", label: "前置" },
                        { id: "replace", label: "替换" },
                      ].map((m) => (
                        <Button
                          key={m.id}
                          type="button"
                          size="sm"
                          variant={draftPromptMode === m.id ? "default" : "outline"}
                          className="h-7 px-2.5 text-xs"
                          onClick={() => setDraftPromptMode(m.id)}
                        >
                          {m.label}
                        </Button>
                      ))}
                    </div>
                  </div>
                  <Textarea
                    rows={9}
                    className="font-mono text-xs leading-relaxed"
                    placeholder="留空则保持内置基础提示词…"
                    value={draftCustomPrompt}
                    onChange={(e) => setDraftCustomPrompt(e.target.value)}
                  />
                </div>

                {detail?.versions && detail.versions.length > 0 ? (
                  <div className="space-y-2 rounded-lg border p-3">
                    <div className="flex items-center gap-1.5 font-medium text-xs">
                      <History className="size-3.5" /> 历史版本
                    </div>
                    <div className="max-h-36 space-y-1.5 overflow-y-auto">
                      {detail.versions.map((v) => (
                        <div key={v.id} className="flex items-center justify-between rounded border px-2.5 py-1.5 text-xs">
                          <span className="truncate text-muted-foreground">
                            <b className="font-mono text-foreground">v{v.version_num}</b> · {v.prompt_mode} ·{" "}
                            {v.custom_prompt.length} 字
                          </span>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-6 px-2 text-xs"
                            onClick={async () => {
                              if (!editingKey) return;
                              const res = await riddleApi.rollbackAgentPromptVersion(editingKey, v.id);
                              hydrateDraft(res.agent);
                              await loadAll();
                              toast.success("已回滚至所选版本");
                            }}
                          >
                            <RotateCcw className="mr-1 size-3" /> 回滚
                          </Button>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </TabsContent>

              <TabsContent value="skills" className="space-y-2">
                {skills.map((sk) => {
                  const checked = draftBoundSkills.includes(sk.name);
                  return (
                    <label
                      key={sk.name}
                      className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border p-3 text-xs hover:bg-muted/40"
                    >
                      <div>
                        <div className="font-mono font-medium">{sk.name}</div>
                        <div className="mt-0.5 text-muted-foreground">{sk.description || sk.title}</div>
                      </div>
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(v) =>
                          setDraftBoundSkills((prev) =>
                            v === true ? Array.from(new Set([...prev, sk.name])) : prev.filter((x) => x !== sk.name),
                          )
                        }
                      />
                    </label>
                  );
                })}
              </TabsContent>

              <TabsContent value="mcp" className="space-y-2">
                {mcpServers.length === 0 ? (
                  <p className="rounded-lg border border-dashed p-6 text-center text-muted-foreground text-xs">
                    暂无 MCP 服务器，可前往 <Link href="/system/mcp" className="text-primary underline">MCP 页面</Link> 添加。
                  </p>
                ) : (
                  mcpServers.map((m) => {
                    const checked = draftBoundMcps.includes(m.id);
                    return (
                      <label
                        key={m.id}
                        className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border p-3 text-xs hover:bg-muted/40"
                      >
                        <div>
                          <div className="flex items-center gap-2 font-mono font-medium">
                            <span>{m.name}</span>
                            <Badge variant="outline" className="uppercase text-[10px]">
                              {m.transport}
                            </Badge>
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">{m.endpoint}</div>
                        </div>
                        <Checkbox
                          checked={checked}
                          onCheckedChange={(v) =>
                            setDraftBoundMcps((prev) =>
                              v === true ? Array.from(new Set([...prev, m.id])) : prev.filter((x) => x !== m.id),
                            )
                          }
                        />
                      </label>
                    );
                  })
                )}
              </TabsContent>

              <TabsContent value="tools" className="space-y-3">
                <div className="relative">
                  <Search className="pointer-events-none absolute top-2.5 left-2.5 size-3.5 text-muted-foreground" />
                  <Input
                    className="h-8 pl-8 text-xs"
                    placeholder="筛选工具…"
                    value={toolFilter}
                    onChange={(e) => setToolFilter(e.target.value)}
                  />
                </div>
                <div className="max-h-[400px] space-y-1.5 overflow-y-auto pr-1">
                  {filteredTools.map((t) => {
                    const isBuiltin = t.source === "builtin";
                    const rawCustom = t.raw_name || t.name.replace(/^custom_/, "");
                    const checked = isBuiltin
                      ? !draftDisabledTools.includes(t.name)
                      : draftCustomTools.includes(rawCustom);
                    return (
                      <label
                        key={t.name}
                        className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border px-3 py-2 text-xs hover:bg-muted/40"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 font-mono font-medium">
                            <Code2 className="size-3.5 text-muted-foreground" />
                            <span>{t.name}</span>
                          </div>
                          <p className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">{t.description}</p>
                        </div>
                        <Checkbox
                          disabled={t.locked_core}
                          checked={checked}
                          onCheckedChange={(v) => {
                            if (isBuiltin) {
                              setDraftDisabledTools((prev) =>
                                v === true ? prev.filter((x) => x !== t.name) : [...prev, t.name],
                              );
                            } else {
                              setDraftCustomTools((prev) =>
                                v === true ? [...prev, rawCustom] : prev.filter((x) => x !== rawCustom),
                              );
                            }
                          }}
                        />
                      </label>
                    );
                  })}
                </div>
              </TabsContent>
            </Tabs>
          </div>

          <Separator />
          <div className="flex items-center gap-2 p-4">
            <Button size="sm" disabled={saving} onClick={() => void handleSaveAgent()}>
              <Save className="mr-1.5 size-3.5" /> {saving ? "保存中…" : "保存"}
            </Button>
          </div>
        </SheetContent>
      </Sheet>

      {/* Gate-Flow Full Assembly Chain Sheet */}
      <Sheet open={chainOpen} onOpenChange={setChainOpen}>
        <SheetContent
          side="right"
          className="flex w-full flex-col gap-0 p-0 sm:w-[46vw] sm:min-w-[480px] sm:max-w-[46vw]"
        >
          <SheetHeader className="border-b px-5 py-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
              <div>
                <SheetTitle className="flex items-center gap-2 text-base">
                  <GitBranch className="size-4" /> 全链路装配透视图
                </SheetTitle>
                <SheetDescription>只读预览真实进入模型的提示词段落、Token 估算与可见资源</SheetDescription>
              </div>
              <Select value={chainAgentKey} onValueChange={(k) => void openChainView(k)}>
                <SelectTrigger className="h-8 w-48 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {agents.map((a) => (
                    <SelectItem key={a.key} value={a.key}>
                      {a.name} ({a.key})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </SheetHeader>

          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
            {loadingChain || !chainData ? (
              <div className="py-16 text-center text-muted-foreground">正在加载装配链路…</div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="rounded-lg border p-2.5">
                    <div className="text-[11px] text-muted-foreground">模型</div>
                    <div className="mt-0.5 truncate font-mono font-medium">
                      {chainData.llm_resolution.model_override}
                    </div>
                  </div>
                  <div className="rounded-lg border p-2.5">
                    <div className="text-[11px] text-muted-foreground">Effort</div>
                    <div className="mt-0.5 font-mono font-medium uppercase">
                      {chainData.llm_resolution.reasoning_effort}
                    </div>
                  </div>
                  <div className="rounded-lg border p-2.5">
                    <div className="text-[11px] text-muted-foreground">预估系统提示词</div>
                    <div className="mt-0.5 font-mono font-medium">~{chainData.estimated_prompt_tokens} tokens</div>
                  </div>
                  <div className="rounded-lg border p-2.5">
                    <div className="text-[11px] text-muted-foreground">挂载资源</div>
                    <div className="mt-0.5 font-mono font-medium">
                      {chainData.active_skills.length}S · {chainData.active_mcps.length}M ·{" "}
                      {chainData.active_tools.length}T
                    </div>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {chainData.segments.map((seg) => (
                    <div
                      key={seg.id}
                      className={cn(
                        "rounded-lg border p-3",
                        seg.id === "terminal_guard_tail" && "border-emerald-500/50 bg-emerald-500/5",
                        seg.gated && "border-dashed opacity-60",
                      )}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-medium">{seg.title}</span>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {seg.status} · {seg.chars} chars
                        </span>
                      </div>
                      <pre className="mt-2 whitespace-pre-wrap rounded bg-muted/40 p-2 font-mono text-[11px] text-muted-foreground">
                        {seg.preview}
                      </pre>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
