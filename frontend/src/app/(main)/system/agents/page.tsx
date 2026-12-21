"use client";

import * as React from "react";
import Link from "next/link";
import {
  Boxes,
  Brain,
  Code2,
  Cpu,
  ExternalLink,
  GitBranch,
  Globe,
  History,
  KeyRound,
  Layers,
  Loader2,
  Plug,
  Radio,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
  type MCPServerItem,
  type SkillPackageItem,
  type UnifiedToolCatalogItem,
  riddleApi,
} from "@/lib/riddle-api";
import { v3Api, type SwarmOverviewResponse } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

const EFFORT_LABELS: Record<string, string> = {
  "": "跟随默认",
  low: "Low · 快速低耗",
  medium: "Medium · 均衡",
  high: "High · 深度推理",
};

const ATOMIC_PRIMITIVES: Array<{ name: string; label: string; desc: string; icon: React.ComponentType<{ className?: string }> }> = [
  { name: "http_client", label: "HTTP 请求引擎", desc: "支持单包、双角色越权差分与 Barrier 同步竞态，零明文凭据代注。", icon: Globe },
  { name: "browser_runtime", label: "浏览器运行时", desc: "Playwright 交互渲染与 SPA XHR / GraphQL / WS 契约自动采集。", icon: Layers },
  { name: "sandbox_exec", label: "隔离执行沙箱", desc: "容器化 Shell / Python 验证与逆向脚本执行。", icon: Cpu },
  { name: "oob_channel", label: "带外回连通道", desc: "DNS / HTTP / SMTP 令牌生成与异步回连断言。", icon: Radio },
  { name: "code_analyzer", label: "源码污点分析", desc: "Python AST 污点溯源 + 可选 Semgrep 路由与鉴权审计。", icon: Code2 },
  { name: "asset_discover", label: "资产与指纹侦察", desc: "统一空间测绘、子域发现与组件指纹识别。", icon: Search },
  { name: "evidence_graph", label: "可修订证据图", desc: "版本化事实断言、冲突级联作废与零明文能力注册。", icon: GitBranch },
  { name: "memory_recall", label: "经验记忆检索", desc: "前置条件核验的跨任务向量经验召回。", icon: Brain },
  { name: "ticket_control", label: "蜂群协同控制", desc: "按预算裂变子任务、广播信息素与 WAF 限流避让。", icon: Boxes },
  { name: "submit_candidate", label: "候选盲测提交", desc: "触发异源空白同伴工蜂独立复现与负对照校验。", icon: ShieldCheck },
  { name: "mcp_invoke", label: "外部 MCP 调用", desc: "受出站与注入防火墙保护的外部 MCP 工具扩展。", icon: Plug },
  { name: "task_control", label: "策略与状态读取", desc: "读取任务授权边界、目标进度与待处理项。", icon: KeyRound },
];

export default function EngineCapabilitiesPage() {
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [profile, setProfile] = React.useState<AgentProfileDetail | null>(null);
  const [skills, setSkills] = React.useState<SkillPackageItem[]>([]);
  const [mcps, setMcps] = React.useState<MCPServerItem[]>([]);
  const [tools, setTools] = React.useState<UnifiedToolCatalogItem[]>([]);
  const [swarm, setSwarm] = React.useState<SwarmOverviewResponse | null>(null);

  // Unified global policy state (no hardcoded roles!)
  const [promptMode, setPromptMode] = React.useState<"append" | "prepend" | "replace">("append");
  const [customPrompt, setCustomPrompt] = React.useState("");
  const [modelOverride, setModelOverride] = React.useState("");
  const [reasoningEffort, setReasoningEffort] = React.useState("");
  const [maxTurns, setMaxTurns] = React.useState(0);
  const [timeoutSec, setTimeoutSec] = React.useState(600);
  const [boundSkills, setBoundSkills] = React.useState<string[]>([]);
  const [boundMcps, setBoundMcps] = React.useState<string[]>(["*"]);
  const [disabledTools, setDisabledTools] = React.useState<string[]>([]);
  const [toolSearch, setToolSearch] = React.useState("");

  // Read-only chain projection drawer
  const [chainOpen, setChainOpen] = React.useState(false);
  const [chainLoading, setChainLoading] = React.useState(false);
  const [chainData, setChainData] = React.useState<AgentAssemblyChainResponse | null>(null);

  const hydrateProfile = (d: AgentProfileDetail) => {
    setProfile(d);
    const pm = d.prompt_mode;
    setPromptMode(pm === "prepend" || pm === "replace" ? pm : "append");
    setCustomPrompt(d.custom_prompt || "");
    setModelOverride(d.llm_model_override || "");
    setReasoningEffort(d.reasoning_effort || "");
    setMaxTurns(Number(d.max_turns || 0));
    setTimeoutSec(Number(d.timeout_sec || 600));
    setBoundSkills(d.bound_skills ?? []);
    setBoundMcps(d.bound_mcps ?? ["*"]);
    setDisabledTools(d.disabled_tools ?? []);
  };

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [profRes, skRes, mcpRes, toolRes, swRes] = await Promise.allSettled([
        riddleApi.getAgentProfileDetail("worker"),
        riddleApi.listSkillPackages(),
        riddleApi.listMCPServers(),
        riddleApi.getUnifiedToolCatalog(),
        v3Api.getSwarmOverview(),
      ]);
      if (profRes.status === "fulfilled") hydrateProfile(profRes.value);
      if (skRes.status === "fulfilled") setSkills(skRes.value.items ?? []);
      if (mcpRes.status === "fulfilled") setMcps(mcpRes.value.items ?? []);
      if (toolRes.status === "fulfilled") setTools(toolRes.value.items ?? []);
      if (swRes.status === "fulfilled") setSwarm(swRes.value);
    } catch (err) {
      toast.error(`加载引擎配置失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSave = async () => {
    setSaving(true);
    try {
      const patch = {
        prompt_mode: promptMode,
        custom_prompt: customPrompt,
        llm_model_override: modelOverride.trim(),
        reasoning_effort: reasoningEffort,
        max_turns: Math.max(0, Number(maxTurns) || 0),
        timeout_sec: Math.max(60, Number(timeoutSec) || 600),
        bound_skills: boundSkills,
        bound_mcps: boundMcps,
        disabled_tools: disabledTools,
      };
      // Persist unified policy to both autonomous execution ("worker") and interactive command ("assistant")
      const [wRes] = await Promise.all([
        riddleApi.updateAgentProfile("worker", patch),
        riddleApi.updateAgentProfile("assistant", patch).catch(() => null),
      ]);
      hydrateProfile(wRes.agent);
      toast.success("已保存全局统一引擎配置（作用于全平台自主蜂群与 AI 指挥台）");
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleOpenChain = async () => {
    setChainOpen(true);
    setChainLoading(true);
    try {
      setChainData(await riddleApi.getAgentAssemblyChain("worker"));
    } catch (err) {
      toast.error(`读取全链路透视失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setChainLoading(false);
    }
  };

  const handleRollback = async (versionId: number) => {
    try {
      const res = await riddleApi.rollbackAgentPromptVersion("worker", versionId);
      hydrateProfile(res.agent);
      toast.success("已回滚全局补充准则到历史版本");
    } catch (err) {
      toast.error(`回滚失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const toggleSkill = (name: string) => {
    setBoundSkills((prev) => (prev.includes(name) ? prev.filter((x) => x !== name) : [...prev, name]));
  };

  const toggleMcp = (id: string) => {
    setBoundMcps((prev) => {
      if (prev.includes("*")) {
        return mcps.map((m) => m.id).filter((x) => x !== id);
      }
      return prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id];
    });
  };

  const toggleTool = (name: string) => {
    setDisabledTools((prev) => (prev.includes(name) ? prev.filter((x) => x !== name) : [...prev, name]));
  };

  const allMcpsSelected = boundMcps.includes("*");
  const filteredTools = React.useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    return tools.filter((t) => !q || t.name.toLowerCase().includes(q) || (t.description || "").toLowerCase().includes(q));
  }, [tools, toolSearch]);

  const enabledToolCount = Math.max(0, tools.length - disabledTools.length);

  return (
    <div className="ops-fade-in flex flex-1 flex-col gap-5">
      {/* Role-Free Engine Header */}
      <section className="ops-hero rounded-2xl px-6 py-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="border-primary/40 bg-primary/10 font-mono text-[10px] text-primary">
                RIDDLE 1.0
              </Badge>
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                <span className="ops-pulse-dot" aria-hidden />
                无预设角色 · 同质蜂群统一驱动
              </span>
            </div>
            <h1 className="font-semibold text-2xl tracking-tight">引擎与能力</h1>
            <p className="max-w-2xl text-muted-foreground text-sm">
              不再拆分固定专家角色。全局使用统一 Super-Agent 与同质蜂群工蜂，按目标动态组合 12 个原子原语、技能包与 MCP 扩展。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" className="gap-1.5" onClick={() => void handleOpenChain()}>
              <GitBranch className="size-3.5" />
              全链路透视
            </Button>
            <Button size="sm" className="gap-1.5 shadow-sm" onClick={() => void handleSave()} disabled={saving || loading}>
              {saving ? <Loader2 className="size-3.5 animate-spin" /> : <Save className="size-3.5" />}
              保存全局配置
            </Button>
          </div>
        </div>
      </section>

      {/* Compact Runtime Capability Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="ops-surface rounded-xl p-3.5">
          <div className="text-xs text-muted-foreground">原子原语</div>
          <div className="ops-kpi-value mt-1 font-semibold text-xl">12 个</div>
        </div>
        <div className="ops-surface rounded-xl p-3.5">
          <div className="text-xs text-muted-foreground">底层可用工具</div>
          <div className="ops-kpi-value mt-1 font-semibold text-xl">
            {enabledToolCount} <span className="font-normal text-xs text-muted-foreground">/ {tools.length}</span>
          </div>
        </div>
        <div className="ops-surface rounded-xl p-3.5">
          <div className="text-xs text-muted-foreground">已挂载技能 / MCP</div>
          <div className="ops-kpi-value mt-1 font-semibold text-xl">
            {boundSkills.length} <span className="font-normal text-xs text-muted-foreground">技能 ·</span>{" "}
            {allMcpsSelected ? mcps.length : boundMcps.length} <span className="font-normal text-xs text-muted-foreground">MCP</span>
          </div>
        </div>
        <div className="ops-surface rounded-xl p-3.5">
          <div className="text-xs text-muted-foreground">蜂群并发上限</div>
          <div className="ops-kpi-value mt-1 font-semibold text-xl">
            {swarm?.budget.max_active_bees ?? 6} <span className="font-normal text-xs text-muted-foreground">工蜂 · 深度 {swarm?.budget.max_fission_depth ?? 3}</span>
          </div>
        </div>
      </div>

      {/* Unified Configuration Tabs */}
      <Tabs defaultValue="policy" className="space-y-4">
        <TabsList className="w-fit">
          <TabsTrigger value="policy" className="gap-1.5 text-xs">
            <Brain className="size-3.5" /> 全局引擎策略
          </TabsTrigger>
          <TabsTrigger value="primitives" className="gap-1.5 text-xs">
            <Boxes className="size-3.5" /> 12 原子原语与工具
          </TabsTrigger>
          <TabsTrigger value="extensions" className="gap-1.5 text-xs">
            <Sparkles className="size-3.5" /> 技能包与 MCP 挂载
          </TabsTrigger>
        </TabsList>

        <TabsContent value="policy" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">运行参数与全局补充准则</CardTitle>
                <CardDescription className="text-xs">
                  单份配置统一生效于 AI 指挥台与所有自主蜂群工蜂，无需按角色重复维护。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="space-y-1.5">
                    <Label className="text-xs">思考强度</Label>
                    <Select value={reasoningEffort || "default"} onValueChange={(v) => setReasoningEffort(v === "default" ? "" : v)}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {Object.entries(EFFORT_LABELS).map(([k, label]) => (
                          <SelectItem key={k || "default"} value={k || "default"}>
                            {label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-xs">模型覆盖（可选）</Label>
                    <Input
                      className="h-8 text-xs"
                      placeholder="留空继承全局主力模型"
                      value={modelOverride}
                      onChange={(e) => setModelOverride(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-xs">单工蜂轮次上限</Label>
                    <Input
                      type="number"
                      min={0}
                      max={60}
                      className="h-8 text-xs tabular-nums"
                      value={maxTurns}
                      onChange={(e) => setMaxTurns(Number(e.target.value))}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-xs">单任务超时 (秒)</Label>
                    <Input
                      type="number"
                      min={60}
                      max={3600}
                      className="h-8 text-xs tabular-nums"
                      value={timeoutSec}
                      onChange={(e) => setTimeoutSec(Number(e.target.value))}
                    />
                  </div>
                </div>

                <Separator />

                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Label className="text-xs">全局补充策略 / 准则（可选）</Label>
                    <Select value={promptMode} onValueChange={(v) => setPromptMode(v as "append" | "prepend" | "replace")}>
                      <SelectTrigger className="h-7 w-36 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="append">追加到内核后</SelectItem>
                        <SelectItem value="prepend">前置注入</SelectItem>
                        <SelectItem value="replace">完全替换</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <Textarea
                    rows={7}
                    value={customPrompt}
                    onChange={(e) => setCustomPrompt(e.target.value)}
                    placeholder="例如：优先验证业务越权与未授权敏感接口；报告输出遵循 EduSRC 审核口径。"
                    className="font-mono text-xs leading-relaxed"
                  />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-1.5 text-base">
                  <History className="size-4 text-muted-foreground" /> 策略版本历史
                </CardTitle>
                <CardDescription className="text-xs">每次修改自动留档，支持一键回滚</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                {(profile?.versions ?? []).length === 0 ? (
                  <div className="flex h-32 items-center justify-center rounded-lg border border-dashed text-xs text-muted-foreground">
                    暂无历史修改记录。
                  </div>
                ) : (
                  (profile?.versions ?? []).slice(0, 8).map((v) => (
                    <div key={v.id} className="space-y-1.5 rounded-lg border bg-muted/20 p-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          v{v.version_num} · {v.prompt_mode}
                        </Badge>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-6 gap-1 px-2 text-[11px]"
                          onClick={() => void handleRollback(v.id)}
                        >
                          <RotateCcw className="size-3" /> 回滚
                        </Button>
                      </div>
                      <p className="line-clamp-2 font-mono text-[11px] text-muted-foreground">
                        {v.custom_prompt || "（空）"}
                      </p>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="primitives" className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {ATOMIC_PRIMITIVES.map((p) => {
              const Icon = p.icon;
              return (
                <div key={p.name} className="ops-card-interactive rounded-xl p-4">
                  <div className="flex items-center gap-2">
                    <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                      <Icon className="size-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="truncate font-medium text-sm">{p.label}</div>
                      <div className="font-mono text-[11px] text-muted-foreground">{p.name}</div>
                    </div>
                  </div>
                  <p className="mt-2.5 text-xs leading-relaxed text-muted-foreground">{p.desc}</p>
                </div>
              );
            })}
          </div>

          <Card>
            <CardHeader className="flex flex-col gap-2 pb-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="flex items-center gap-1.5 text-base">
                  <Wrench className="size-4 text-muted-foreground" /> 底层工具开关（{enabledToolCount}/{tools.length}）
                </CardTitle>
                <CardDescription className="text-xs">勾选启用底层原子实现；禁用项不会暴露给引擎</CardDescription>
              </div>
              <div className="relative w-full sm:w-60">
                <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                <Input
                  value={toolSearch}
                  onChange={(e) => setToolSearch(e.target.value)}
                  placeholder="检索工具名或描述…"
                  className="h-8 pl-8 text-xs"
                />
              </div>
            </CardHeader>
            <CardContent className="grid max-h-[420px] grid-cols-1 gap-2 overflow-y-auto sm:grid-cols-2 lg:grid-cols-3">
              {filteredTools.map((t) => {
                const enabled = !disabledTools.includes(t.name);
                return (
                  <label
                    key={t.name}
                    className={cn(
                      "flex cursor-pointer items-start gap-2.5 rounded-lg border p-2.5 text-xs transition-colors",
                      enabled ? "border-border hover:border-primary/40" : "border-border/50 bg-muted/30 opacity-70",
                    )}
                  >
                    <Checkbox checked={enabled} onCheckedChange={() => toggleTool(t.name)} className="mt-0.5" />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-mono font-medium">{t.name}</span>
                        <Badge variant="outline" className="px-1 py-0 text-[9px]">{t.source}</Badge>
                      </div>
                      <p className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">{t.description}</p>
                    </div>
                  </label>
                );
              })}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="extensions" className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">技能包挂载</CardTitle>
                <CardDescription className="text-xs">按需为全局引擎提供方法论与领域知识</CardDescription>
              </div>
              <Button variant="ghost" size="sm" className="h-7 gap-1 text-xs" asChild>
                <Link href="/system/skills">
                  管理技能 <ExternalLink className="size-3" />
                </Link>
              </Button>
            </CardHeader>
            <CardContent className="space-y-2">
              {skills.length === 0 ? (
                <div className="rounded-lg border border-dashed p-6 text-center text-xs text-muted-foreground">暂无技能包。</div>
              ) : (
                skills.map((s) => (
                  <label key={s.name} className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs hover:border-primary/40">
                    <Checkbox checked={boundSkills.includes(s.name)} onCheckedChange={() => toggleSkill(s.name)} className="mt-0.5" />
                    <div className="min-w-0 flex-1">
                      <div className="font-medium">{s.title || s.name}</div>
                      <div className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">{s.description}</div>
                    </div>
                  </label>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">外部 MCP 扩展</CardTitle>
                <CardDescription className="text-xs">
                  {allMcpsSelected ? "当前默认挂载全部已启用 MCP 服务" : `已选 ${boundMcps.length} 个 MCP 服务`}
                </CardDescription>
              </div>
              <Button variant="ghost" size="sm" className="h-7 gap-1 text-xs" asChild>
                <Link href="/system/mcp">
                  管理 MCP <ExternalLink className="size-3" />
                </Link>
              </Button>
            </CardHeader>
            <CardContent className="space-y-2">
              <label className="flex cursor-pointer items-center gap-2 rounded-lg border bg-muted/25 p-2.5 text-xs font-medium">
                <Checkbox
                  checked={allMcpsSelected}
                  onCheckedChange={(checked) => setBoundMcps(checked ? ["*"] : [])}
                />
                <span>默认自动挂载全部已启用 MCP 服务</span>
              </label>
              {mcps.map((m) => (
                <label key={m.id} className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs hover:border-primary/40">
                  <Checkbox
                    checked={allMcpsSelected || boundMcps.includes(m.id)}
                    onCheckedChange={() => toggleMcp(m.id)}
                    className="mt-0.5"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{m.name}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">{m.transport}</div>
                  </div>
                </label>
              ))}
              {mcps.length === 0 && (
                <div className="rounded-lg border border-dashed p-6 text-center text-xs text-muted-foreground">暂无外部 MCP 服务。</div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Read-only Assembly Chain Drawer */}
      <Sheet open={chainOpen} onOpenChange={setChainOpen}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-[540px]">
          <SheetHeader>
            <SheetTitle>全局引擎全链路透视</SheetTitle>
            <SheetDescription>查看最终注入模型的提示词分段与 Token 估算</SheetDescription>
          </SheetHeader>
          <div className="mt-4 space-y-3 text-xs">
            {chainLoading ? (
              <div className="flex items-center gap-2 py-8 text-muted-foreground">
                <Loader2 className="size-4 animate-spin" /> 正在分析装配链路…
              </div>
            ) : chainData ? (
              <>
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded-lg border bg-muted/20 p-3">
                    <div className="text-muted-foreground">预估字符</div>
                    <div className="font-mono font-semibold text-base">{chainData.estimated_prompt_chars}</div>
                  </div>
                  <div className="rounded-lg border bg-muted/20 p-3">
                    <div className="text-muted-foreground">预估 Token</div>
                    <div className="font-mono font-semibold text-base">{chainData.estimated_prompt_tokens}</div>
                  </div>
                </div>
                {chainData.segments.map((seg) => (
                  <div key={seg.id} className="space-y-1 rounded-lg border p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-medium">{seg.title}</span>
                      <Badge variant="outline" className="font-mono text-[10px]">{seg.chars} chars</Badge>
                    </div>
                    <p className="line-clamp-3 font-mono text-[11px] text-muted-foreground">{seg.preview || "（空）"}</p>
                  </div>
                ))}
              </>
            ) : null}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
