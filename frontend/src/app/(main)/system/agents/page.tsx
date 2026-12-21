"use client";

import * as React from "react";
import Link from "next/link";
import {
  Boxes,
  Brain,
  ExternalLink,
  Hammer,
  Loader2,
  Plug,
  RefreshCw,
  RotateCcw,
  Save,
  Sparkles,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type MCPServerItem, type SkillPackageItem, riddleApi } from "@/lib/riddle-api";
import { type AtomicPrimitiveItem, type GlobalEnginePolicy, v3Api } from "@/lib/v3-api";

export default function EngineCapabilitiesPage() {
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [policy, setPolicy] = React.useState<GlobalEnginePolicy | null>(null);
  const [primitives, setPrimitives] = React.useState<AtomicPrimitiveItem[]>([]);
  const [skills, setSkills] = React.useState<SkillPackageItem[]>([]);
  const [mcps, setMcps] = React.useState<MCPServerItem[]>([]);

  // Editable policy fields
  const [promptMode, setPromptMode] = React.useState<"append" | "prepend" | "replace">("append");
  const [customPrompt, setCustomPrompt] = React.useState("");
  const [reasoningEffort, setReasoningEffort] = React.useState<"auto" | "low" | "medium" | "high">("auto");
  const [maxRounds, setMaxRounds] = React.useState(12);
  const [maxActiveBees, setMaxActiveBees] = React.useState(6);
  const [maxFissionDepth, setMaxFissionDepth] = React.useState(3);
  const [maxTokenBudget, setMaxTokenBudget] = React.useState(500000);
  const [autoEvolve, setAutoEvolve] = React.useState(true);
  const [autoToolForge, setAutoToolForge] = React.useState(true);
  const [autoTierRouting, setAutoTierRouting] = React.useState(true);
  const [activeSkills, setActiveSkills] = React.useState<string[]>([]);
  const [activeMcps, setActiveMcps] = React.useState<string[]>(["*"]);

  const hydrate = (p: GlobalEnginePolicy) => {
    setPolicy(p);
    setPromptMode(p.prompt_mode);
    setCustomPrompt(p.custom_prompt);
    setReasoningEffort(p.reasoning_effort);
    setMaxRounds(p.max_rounds_per_bee);
    setMaxActiveBees(p.max_active_bees);
    setMaxFissionDepth(p.max_fission_depth);
    setMaxTokenBudget(p.max_token_budget);
    setAutoEvolve(p.auto_evolve_enabled);
    setAutoToolForge(p.auto_tool_forge_enabled);
    setAutoTierRouting(p.auto_tier_routing_enabled);
    setActiveSkills(p.active_skills ?? []);
    setActiveMcps(p.active_mcps && p.active_mcps.length > 0 ? p.active_mcps : ["*"]);
  };

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [polRes, primRes, skRes, mcpRes] = await Promise.allSettled([
        v3Api.getEnginePolicy(),
        v3Api.listEnginePrimitives(),
        riddleApi.listSkillPackages(),
        riddleApi.listMCPServers(),
      ]);
      if (polRes.status === "fulfilled") hydrate(polRes.value.policy);
      if (primRes.status === "fulfilled") setPrimitives(primRes.value.items ?? []);
      if (skRes.status === "fulfilled") setSkills(skRes.value.items ?? []);
      if (mcpRes.status === "fulfilled") setMcps(mcpRes.value.items ?? []);
    } catch (err) {
      toast.error(`加载引擎策略失败：${err instanceof Error ? err.message : String(err)}`);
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
      const res = await v3Api.updateEnginePolicy({
        prompt_mode: promptMode,
        custom_prompt: customPrompt,
        reasoning_effort: reasoningEffort,
        max_rounds_per_bee: Math.max(2, Math.min(40, Number(maxRounds) || 12)),
        max_active_bees: Math.max(1, Math.min(32, Number(maxActiveBees) || 6)),
        max_fission_depth: Math.max(0, Math.min(6, Number(maxFissionDepth) || 3)),
        max_token_budget: Math.max(1000, Number(maxTokenBudget) || 500000),
        auto_evolve_enabled: autoEvolve,
        auto_tool_forge_enabled: autoToolForge,
        auto_tier_routing_enabled: autoTierRouting,
        active_skills: activeSkills,
        active_mcps: activeMcps,
      });
      hydrate(res.policy);
      toast.success("已保存全局自治引擎策略（实时作用于全部蜂群工蜂与 AI 指挥台）");
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePrimitive = async (item: AtomicPrimitiveItem, enabled: boolean) => {
    try {
      await v3Api.updateEnginePrimitive(item.name, { enabled, custom_description: item.custom_description });
      toast.success(enabled ? `已启用原语 ${item.name}` : `已停用原语 ${item.name}`);
      const res = await v3Api.listEnginePrimitives();
      setPrimitives(res.items ?? []);
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const enabledPrimitives = primitives.filter((p) => p.enabled).length;
  const totalCalls = primitives.reduce((acc, p) => acc + (p.stats?.calls ?? 0), 0);
  const allMcpsSelected = activeMcps.includes("*");

  return (
    <WorkspacePage
      title="全局自治策略"
      badge="ZERO-ROLE ENGINE"
      description="单一策略源统一驱动 Super-Agent 与同质 Swarm 蜂群。人类仅设定红线与上限，其余演进、分层路由与工具锻造全部自动运行。"
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
          <Button size="sm" onClick={() => void handleSave()} disabled={saving || loading}>
            {saving ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Save className="mr-1.5 size-3.5" />}
            保存策略
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "启用原子原语", value: `${enabledPrimitives} / ${primitives.length || 12}`, hint: `累计调度 ${totalCalls} 次` },
          { label: "蜂群并发 / 裂变深度", value: `${maxActiveBees} · D${maxFissionDepth}`, hint: `单蜂上限 ${maxRounds} 轮` },
          { label: "单任务 Token 预算", value: maxTokenBudget.toLocaleString(), hint: "≥80% 自动降级 Fast 档" },
          {
            label: "自主闭环开关",
            value: `${[autoEvolve, autoToolForge, autoTierRouting].filter(Boolean).length} / 3`,
            hint: "进化 · 造具 · 分层路由",
            accentClass: autoEvolve && autoToolForge && autoTierRouting ? "text-emerald-500" : undefined,
          },
        ]}
      />

      <Tabs defaultValue="policy" className="space-y-4">
        <TabsList className="w-fit">
          <TabsTrigger value="policy" className="gap-1.5 text-xs">
            <Brain className="size-3.5" /> 自治开关与预算
          </TabsTrigger>
          <TabsTrigger value="primitives" className="gap-1.5 text-xs">
            <Boxes className="size-3.5" /> 原子原语运行时
          </TabsTrigger>
          <TabsTrigger value="extensions" className="gap-1.5 text-xs">
            <Plug className="size-3.5" /> 技能与 MCP 策略
          </TabsTrigger>
        </TabsList>

        <TabsContent value="policy" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* Autonomous Switches */}
            <div className="space-y-3 rounded-2xl border border-border/80 bg-card p-5">
              <div>
                <h3 className="font-semibold text-sm">全自动进化闭环</h3>
                <p className="mt-0.5 text-xs text-muted-foreground">默认全部开启，减少人工介入</p>
              </div>
              <div className="space-y-3 pt-1 text-xs">
                <label className="flex items-start justify-between gap-3 rounded-xl border border-border/70 p-3">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 font-medium">
                      <Sparkles className="size-3.5 text-primary" /> 持续蒸馏与自进化
                    </div>
                    <p className="text-[11px] text-muted-foreground">盲测后自动沉淀正/负/绕过经验，低效自动淘汰，跨目标自动晋升技能。</p>
                  </div>
                  <Switch checked={autoEvolve} onCheckedChange={setAutoEvolve} />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-border/70 p-3">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 font-medium">
                      <Hammer className="size-3.5 text-primary" /> 自主工具锻造 (Tool-Forge)
                    </div>
                    <p className="text-[11px] text-muted-foreground">沙箱脚本经 AST 安全审计与回放验证后，自动入库供全蜂群复用。</p>
                  </div>
                  <Switch checked={autoToolForge} onCheckedChange={setAutoToolForge} />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-border/70 p-3">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 font-medium">
                      <Zap className="size-3.5 text-primary" /> 自动能力分层模型路由
                    </div>
                    <p className="text-[11px] text-muted-foreground">免配置自动按 Fast / Standard / Deep / Vision 分层调度与熔断。</p>
                  </div>
                  <Switch checked={autoTierRouting} onCheckedChange={setAutoTierRouting} />
                </label>
              </div>
            </div>

            {/* Ceilings & Directives */}
            <div className="space-y-4 rounded-2xl border border-border/80 bg-card p-5 lg:col-span-2">
              <div>
                <h3 className="font-semibold text-sm">蜂群边界与全局准则</h3>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  新建任务 Mandate 默认继承下列上限，保存后立即对运行中的蜂群生效。
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">推理强度</Label>
                  <Select value={reasoningEffort} onValueChange={(v) => setReasoningEffort(v as GlobalEnginePolicy["reasoning_effort"])}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">Auto 自动</SelectItem>
                      <SelectItem value="low">Low 极速</SelectItem>
                      <SelectItem value="medium">Medium 均衡</SelectItem>
                      <SelectItem value="high">High 深度</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">最大并发蜂</Label>
                  <Input type="number" min={1} max={32} className="h-8 text-xs tabular-nums" value={maxActiveBees} onChange={(e) => setMaxActiveBees(Number(e.target.value))} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">最大裂变深度</Label>
                  <Input type="number" min={0} max={6} className="h-8 text-xs tabular-nums" value={maxFissionDepth} onChange={(e) => setMaxFissionDepth(Number(e.target.value))} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">单蜂最大轮次</Label>
                  <Input type="number" min={2} max={40} className="h-8 text-xs tabular-nums" value={maxRounds} onChange={(e) => setMaxRounds(Number(e.target.value))} />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-muted-foreground">Token 预算</Label>
                  <Input type="number" min={1000} step={50000} className="h-8 text-xs tabular-nums" value={maxTokenBudget} onChange={(e) => setMaxTokenBudget(Number(e.target.value))} />
                </div>
              </div>

              <div className="space-y-2 pt-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label className="text-xs font-medium">全局补充策略 / 红线（注入 SwarmBee 系统提示词）</Label>
                  <div className="flex items-center gap-2">
                    <Select value={promptMode} onValueChange={(v) => setPromptMode(v as GlobalEnginePolicy["prompt_mode"])}>
                      <SelectTrigger className="h-7 w-32 text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="append">追加到内核后</SelectItem>
                        <SelectItem value="prepend">前置注入</SelectItem>
                        <SelectItem value="replace">完全替换</SelectItem>
                      </SelectContent>
                    </Select>
                    <Button variant="ghost" size="sm" className="h-7 gap-1 px-2 text-xs" onClick={() => { setCustomPrompt(""); setPromptMode("append"); }}>
                      <RotateCcw className="size-3" /> 清空
                    </Button>
                  </div>
                </div>
                <Textarea
                  rows={6}
                  className="font-mono text-xs leading-relaxed"
                  placeholder="可选。例如：优先核验业务越权与未授权敏感接口；遇 403/429 自动降速并换代理。"
                  value={customPrompt}
                  onChange={(e) => setCustomPrompt(e.target.value)}
                />
                {policy?.updated_at ? (
                  <div className="text-[11px] text-muted-foreground">最近更新：{policy.updated_at}</div>
                ) : null}
              </div>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="primitives" className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {primitives.map((p) => (
              <div key={p.name} className="flex flex-col justify-between gap-3 rounded-2xl border border-border/80 bg-card p-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono font-semibold text-xs">{p.name}</div>
                    </div>
                    <Switch checked={p.enabled} onCheckedChange={(v) => void handleTogglePrimitive(p, v)} />
                  </div>
                  <p className="line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">{p.description}</p>
                </div>
                <div className="flex items-center justify-between border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
                  <span className="tabular-nums">调用 {p.stats.calls} · 成功率 {Math.round(p.stats.success_rate * 100)}%</span>
                  <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">{p.stats.avg_ms} ms</Badge>
                </div>
              </div>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="extensions" className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-border/80 bg-card p-5">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-semibold text-sm">活跃技能包</h3>
                <p className="text-xs text-muted-foreground">留空时由引擎按目标指纹自动召回</p>
              </div>
              <Button variant="ghost" size="sm" className="h-7 gap-1 text-xs" asChild>
                <Link href="/system/skills">自进化技能库 <ExternalLink className="size-3" /></Link>
              </Button>
            </div>
            <div className="max-h-72 space-y-1.5 overflow-y-auto">
              {skills.length === 0 ? (
                <div className="rounded-lg border border-dashed p-6 text-center text-xs text-muted-foreground">暂无技能包</div>
              ) : (
                skills.map((s) => (
                  <label key={s.name} className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-border/70 p-2.5 text-xs hover:bg-muted/30">
                    <Checkbox
                      checked={activeSkills.includes(s.name)}
                      onCheckedChange={() =>
                        setActiveSkills((prev) => (prev.includes(s.name) ? prev.filter((x) => x !== s.name) : [...prev, s.name]))
                      }
                      className="mt-0.5"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{s.title || s.name}</div>
                      <div className="line-clamp-1 text-[11px] text-muted-foreground">{s.description}</div>
                    </div>
                  </label>
                ))
              )}
            </div>
          </div>

          <div className="space-y-3 rounded-2xl border border-border/80 bg-card p-5">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-semibold text-sm">外部 MCP 挂载策略</h3>
                <p className="text-xs text-muted-foreground">默认自动挂载全部已启用 MCP 服务</p>
              </div>
              <Button variant="ghost" size="sm" className="h-7 gap-1 text-xs" asChild>
                <Link href="/system/mcp">MCP 扩展 <ExternalLink className="size-3" /></Link>
              </Button>
            </div>
            <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-border/70 bg-muted/25 p-2.5 text-xs font-medium">
              <Checkbox checked={allMcpsSelected} onCheckedChange={(c) => setActiveMcps(c ? ["*"] : [])} />
              <span>默认自动挂载全部已启用 MCP 服务</span>
            </label>
            <div className="max-h-60 space-y-1.5 overflow-y-auto">
              {mcps.map((m) => (
                <label key={m.id} className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-border/70 p-2.5 text-xs hover:bg-muted/30">
                  <Checkbox
                    checked={allMcpsSelected || activeMcps.includes(m.id)}
                    onCheckedChange={() =>
                      setActiveMcps((prev) => {
                        if (prev.includes("*")) return mcps.map((x) => x.id).filter((x) => x !== m.id);
                        return prev.includes(m.id) ? prev.filter((x) => x !== m.id) : [...prev, m.id];
                      })
                    }
                    className="mt-0.5"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{m.name}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{m.transport}</div>
                  </div>
                </label>
              ))}
              {mcps.length === 0 ? (
                <div className="rounded-lg border border-dashed p-6 text-center text-xs text-muted-foreground">暂无外部 MCP 服务</div>
              ) : null}
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
