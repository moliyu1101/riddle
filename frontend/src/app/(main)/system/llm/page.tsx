"use client";

import * as React from "react";
import {
  Activity,
  Brain,
  Loader2,
  PlugZap,
  Plus,
  RotateCcw,
  Save,
  Sparkles,
  Star,
  Trash2,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { type RiddleSettingsResponse, riddleApi } from "@/lib/riddle-api";
import { type ModelTierProfileItem, v3Api } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

const TIER_LABELS: Record<string, { label: string; desc: string }> = {
  fast: { label: "极速档 Fast", desc: "分诊/摘要 · 预算≥80%自动降级" },
  standard: { label: "标准档 Standard", desc: "常规探测与多步分析" },
  deep: { label: "深度档 Deep", desc: "盲测复核/复杂利用链/白盒审计" },
  vision: { label: "视觉档 Vision", desc: "页面截图与验证码识别" },
};

interface PoolProviderItem {
  name: string;
  base_url: string;
  api_key: string;
  api_key_set?: boolean;
  key_ref?: string;
  model: string;
  protocol: string;
  weight: number;
  enabled: boolean;
}

const PROTOCOL_SHORT: Record<string, string> = {
  anthropic_messages: "ANTHROPIC",
  openai_chat: "OPENAI",
  auto: "AUTO",
};

function inferTitle(model: string, baseUrl: string): string {
  const m = model.toLowerCase();
  if (m.includes("claude")) return "Claude 主端点";
  if (m.includes("deepseek")) return "DeepSeek 主端点";
  if (m.includes("gpt") || m.includes("o1") || m.includes("o3")) return "OpenAI 主端点";
  if (m.includes("qwen")) return "Qwen 主端点";
  if (m.includes("gemini")) return "Gemini 主端点";
  if (baseUrl) {
    try {
      return new URL(baseUrl).hostname;
    } catch {}
  }
  return "主力模型端点";
}

export default function LlmPoolPage() {
  const [settings, setSettings] = React.useState<RiddleSettingsResponse | null>(null);
  const [presets, setPresets] = React.useState<Array<Record<string, unknown>>>([]);
  const [healthSnap, setHealthSnap] = React.useState<Record<string, unknown> | null>(null);
  const [saving, setSaving] = React.useState(false);

  const [mode, setMode] = React.useState<"single" | "pool">("single");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [model, setModel] = React.useState("");
  const [fallbackModels, setFallbackModels] = React.useState("");
  const [protocol, setProtocol] = React.useState("auto");
  const [temperature, setTemperature] = React.useState(0.2);
  const [providers, setProviders] = React.useState<PoolProviderItem[]>([]);
  const [testingTarget, setTestingTarget] = React.useState<string | null>(null);

  const [drawerTarget, setDrawerTarget] = React.useState<"primary" | "new" | number | null>(null);
  const [formName, setFormName] = React.useState("");
  const [formBaseUrl, setFormBaseUrl] = React.useState("");
  const [formProtocol, setFormProtocol] = React.useState("auto");
  const [formApiKey, setFormApiKey] = React.useState("");
  const [formModel, setFormModel] = React.useState("");
  const [formFallbacks, setFormFallbacks] = React.useState("");
  const [formTemp, setFormTemp] = React.useState(0.2);
  const [formWeight, setFormWeight] = React.useState(1);
  const [formEnabled, setFormEnabled] = React.useState(true);
  const [probedModels, setProbedModels] = React.useState<string[]>([]);
  const [probingModels, setProbingModels] = React.useState(false);
  const [deleteProviderIdx, setDeleteProviderIdx] = React.useState<number | null>(null);
  const [modelTiers, setModelTiers] = React.useState<ModelTierProfileItem[]>([]);
  const [probingTiers, setProbingTiers] = React.useState(false);

  const loadModelTiers = React.useCallback(async () => {
    try {
      const res = await v3Api.listModelTiers();
      setModelTiers(res.items ?? []);
    } catch {}
  }, []);

  React.useEffect(() => {
    void loadModelTiers();
  }, [loadModelTiers]);

  const loadAll = React.useCallback(async () => {
    const [sRes, pRes, hRes] = await Promise.allSettled([
      riddleApi.getSettings(),
      riddleApi.getLlmPresets(),
      riddleApi.getProviderHealth(),
    ]);
    if (sRes.status === "fulfilled") {
      const s = sRes.value;
      setSettings(s);
      setMode(s.llm.mode === "pool" ? "pool" : "single");
      setBaseUrl(s.llm.base_url || "");
      setModel(s.llm.model || "");
      setFallbackModels((s.llm.models || []).filter((m) => m && m !== s.llm.model).join(", "));
      setProtocol(s.llm.protocol || "auto");
      setTemperature(typeof s.llm.temperature === "number" ? s.llm.temperature : 0.2);
      const rawProviders = (s.llm.providers || []) as Array<Record<string, unknown>>;
      setProviders(
        rawProviders.map((item, idx) => ({
          name: String(item.name ?? `备用端点 ${idx + 1}`),
          base_url: String(item.base_url ?? ""),
          api_key: "",
          api_key_set: Boolean(item.api_key_set ?? item.api_key),
          key_ref: String(item.key_ref ?? ""),
          model: String(item.model ?? ""),
          protocol: String(item.protocol ?? "auto"),
          weight: Number(item.weight ?? 1),
          enabled: item.enabled !== false,
        })),
      );
    }
    if (pRes.status === "fulfilled") setPresets(pRes.value.presets ?? []);
    if (hRes.status === "fulfilled") setHealthSnap(hRes.value);
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openDrawer = (target: "primary" | "new" | number) => {
    setDrawerTarget(target);
    setProbedModels([]);
    if (target === "primary") {
      setFormName(inferTitle(model, baseUrl));
      setFormBaseUrl(baseUrl);
      setFormProtocol(protocol);
      setFormApiKey("");
      setFormModel(model);
      setFormFallbacks(fallbackModels);
      setFormTemp(temperature);
      setFormWeight(1);
      setFormEnabled(true);
    } else if (target === "new") {
      setFormName(`备用端点 ${providers.length + 1}`);
      setFormBaseUrl(baseUrl || "https://api.openai.com/v1");
      setFormProtocol("auto");
      setFormApiKey("");
      setFormModel("");
      setFormFallbacks("");
      setFormTemp(0.2);
      setFormWeight(1);
      setFormEnabled(true);
    } else {
      const p = providers[target];
      if (!p) return;
      setFormName(p.name);
      setFormBaseUrl(p.base_url);
      setFormProtocol(p.protocol || "auto");
      setFormApiKey("");
      setFormModel(p.model);
      setFormFallbacks("");
      setFormTemp(temperature);
      setFormWeight(p.weight || 1);
      setFormEnabled(p.enabled);
    }
  };

  const persistProviders = async (nextProviders: PoolProviderItem[], nextMode = mode) => {
    await riddleApi.putSettings({
      llm: {
        mode: nextMode,
        base_url: baseUrl,
        model,
        protocol,
        temperature,
        providers: nextProviders.map((p) => ({
          name: p.name.trim() || "端点",
          base_url: p.base_url.trim(),
          ...(p.api_key.trim() ? { api_key: p.api_key.trim() } : {}),
          ...(p.key_ref ? { key_ref: p.key_ref } : {}),
          model: p.model.trim(),
          protocol: p.protocol,
          weight: p.weight,
          enabled: p.enabled,
        })),
      },
    });
  };

  const handleSaveDrawer = async () => {
    if (!formModel.trim()) {
      toast.error("请填写模型名");
      return;
    }
    setSaving(true);
    try {
      if (drawerTarget === "primary") {
        const fbList = formFallbacks.split(/[\r\n,，]+/).map((s) => s.trim()).filter(Boolean);
        const mergedModels = [formModel.trim(), ...fbList.filter((m) => m !== formModel.trim())];
        const llmPayload: Record<string, unknown> = {
          mode,
          base_url: formBaseUrl.trim(),
          model: formModel.trim(),
          models: mergedModels,
          protocol: formProtocol,
          temperature: formTemp,
        };
        if (formApiKey.trim()) llmPayload.api_key = formApiKey.trim();
        await riddleApi.putSettings({ llm: llmPayload });
        toast.success("已保存主力模型端点");
      } else if (drawerTarget === "new") {
        await persistProviders(
          [
            ...providers,
            {
              name: formName.trim() || `端点 ${providers.length + 1}`,
              base_url: formBaseUrl.trim(),
              api_key: formApiKey.trim(),
              model: formModel.trim(),
              protocol: formProtocol,
              weight: formWeight || 1,
              enabled: formEnabled,
            },
          ],
          mode,
        );
        toast.success("已添加模型端点");
      } else if (typeof drawerTarget === "number") {
        await persistProviders(
          providers.map((p, idx) =>
            idx === drawerTarget
              ? {
                  ...p,
                  name: formName.trim() || p.name,
                  base_url: formBaseUrl.trim(),
                  api_key: formApiKey.trim(),
                  model: formModel.trim(),
                  protocol: formProtocol,
                  weight: formWeight || 1,
                  enabled: formEnabled,
                }
              : p,
          ),
          mode,
        );
        toast.success("已更新模型端点");
      }
      setDrawerTarget(null);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleQuickTest = async (id: string, payload: Record<string, unknown>, label: string) => {
    if (testingTarget) return;
    setTestingTarget(id);
    try {
      const res = await riddleApi.testLlm(payload);
      if (res.ok) toast.success(`「${label}」连通性通过`);
      else toast.error(`「${label}」失败：${String(res.error ?? "异常")}`);
    } catch (err) {
      toast.error(`测试失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTestingTarget(null);
    }
  };

  const togglePoolMode = async (enablePool: boolean) => {
    const nextMode = enablePool ? "pool" : "single";
    setMode(nextMode);
    try {
      await persistProviders(providers, nextMode);
      toast.success(enablePool ? "已启用多端点轮询与故障转移" : "已切换为单一主力模式");
      await loadAll();
    } catch (err) {
      toast.error(`切换失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const healthProviders = Array.isArray(healthSnap?.providers)
    ? (healthSnap.providers as Array<Record<string, unknown>>)
    : [];
  const singleHealthObj =
    ((healthSnap?.single as Record<string, unknown> | undefined)?.health as Record<string, unknown> | undefined) || {};
  const singleHealthRef = String((healthSnap?.single as Record<string, unknown> | undefined)?.health_ref ?? "");
  const primaryKeySet = Boolean(settings?.llm?.api_key_set);
  const primaryTripped = singleHealthObj.status === "cooldown" || singleHealthObj.status === "failed";
  const healthyPoolCount = providers.filter((_, idx) => {
    const hObj = ((healthProviders[idx]?.health as Record<string, unknown>) || {});
    return hObj.status !== "cooldown" && hObj.status !== "failed";
  }).length;

  return (
    <WorkspacePage
      title="统一模型池"
      description="所有引擎与对话共享同一模型端点池，支持多端点加权轮询、熔断冷却与自动故障转移。"
      actions={
        <>
          <div className="flex items-center gap-2 rounded-lg border border-border/75 bg-card px-3 py-1.5 text-xs">
            <Zap className={cn("size-3.5", mode === "pool" ? "text-emerald-500" : "text-muted-foreground")} />
            <span className="font-medium">{mode === "pool" ? "轮询池模式" : "单端点模式"}</span>
            <Switch checked={mode === "pool"} onCheckedChange={(v) => void togglePoolMode(v)} />
          </div>
          <Button size="sm" onClick={() => openDrawer("new")}>
            <Plus className="mr-1.5 size-3.5" /> 添加端点
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "调度模式", value: mode === "pool" ? "Pool" : "Single", icon: Zap, hint: mode === "pool" ? "按权重自动分流与容灾" : "始终使用星标主端点" },
          { label: "主力模型", value: model || "未配置", icon: Brain, accentClass: primaryKeySet ? "text-primary" : "text-amber-500", hint: primaryKeySet ? `温度 ${temperature}` : "请配置 API Key" },
          { label: "备用端点", value: providers.length, icon: PlugZap, hint: `健康可用 ${healthyPoolCount} 个` },
          {
            label: "熔断状态",
            value: primaryTripped ? "冷却中" : primaryKeySet ? "正常" : "待配置",
            icon: Activity,
            accentClass: primaryTripped ? "text-rose-500" : primaryKeySet ? "text-emerald-500" : undefined,
            hint: "自动感知限流与异常",
          },
        ]}
      />

      {/* Zero-config Automatic Capability-Tiered Pool */}
      <div className="rounded-xl border border-border/80 bg-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Sparkles className="size-4 text-primary" />
              <h3 className="font-semibold text-sm">自动能力分层池（免人工配路由）</h3>
            </div>
            <p className="mt-0.5 text-[11px] text-muted-foreground">
              只需填入可用 API Key，引擎自动测绘延迟与能力并编入四档；任务 Token 消耗 ≥80% 时非盲测任务自动降级 Fast 档保底。
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            className="h-7 gap-1.5 text-xs"
            disabled={probingTiers}
            onClick={async () => {
              setProbingTiers(true);
              try {
                const res = await v3Api.probeModelTiers();
                setModelTiers(res.items ?? []);
                toast.success(`已完成 ${res.probed} 个节点自动能力测绘与分层`);
              } catch (err) {
                toast.error(`自动测绘失败：${err instanceof Error ? err.message : String(err)}`);
              } finally {
                setProbingTiers(false);
              }
            }}
          >
            {probingTiers ? <Loader2 className="size-3 animate-spin" /> : <Activity className="size-3" />}
            重新自动测绘
          </Button>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {(["fast", "standard", "deep", "vision"] as const).map((tier) => {
            const matched = modelTiers.filter((m) => m.auto_tier === tier);
            const meta = TIER_LABELS[tier];
            return (
              <div key={tier} className="rounded-lg border border-border/70 bg-muted/15 p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{meta.label}</span>
                  <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">{matched.length}</Badge>
                </div>
                <div className="text-[10px] text-muted-foreground">{meta.desc}</div>
                {matched.length > 0 ? (
                  <div className="space-y-1 pt-1">
                    {matched.slice(0, 2).map((m) => (
                      <div key={m.endpoint_id} className="flex items-center justify-between font-mono text-[10px]">
                        <span className={cn("truncate", m.circuit_open && "text-destructive line-through")}>{m.model_name}</span>
                        <span className="shrink-0 text-muted-foreground tabular-nums">{m.latency_ms}ms</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="pt-1 text-[10px] text-muted-foreground/70">自动回退相邻可用档</div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {/* Primary Active Card */}
        <div
          role="button"
          tabIndex={0}
          onClick={() => openDrawer("primary")}
          onKeyDown={(e) => e.key === "Enter" && openDrawer("primary")}
          className="flex cursor-pointer flex-col justify-between gap-4 rounded-xl border border-primary/40 bg-primary/4 p-4 transition-all hover:border-primary/65 hover:shadow-xs"
        >
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <Star className="size-4 shrink-0 fill-amber-400 text-amber-400" />
              <span className="truncate font-semibold text-sm">{inferTitle(model, baseUrl)}</span>
              <Badge variant="outline" className="ml-auto font-mono text-[10px]">
                {PROTOCOL_SHORT[protocol] ?? protocol}
              </Badge>
            </div>
            <div className="truncate font-mono text-xs text-foreground/85">{model || "点击配置主力模型"}</div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
              <Badge
                variant="outline"
                className={cn(
                  "text-[10px]",
                  !primaryKeySet
                    ? "text-muted-foreground"
                    : primaryTripped
                      ? "border-destructive/50 text-destructive"
                      : "border-emerald-500/45 text-emerald-600 dark:text-emerald-400",
                )}
              >
                {!primaryKeySet ? "未配 Key" : primaryTripped ? "已熔断" : "在线"}
              </Badge>
              <span>温度 {temperature}</span>
              {fallbackModels ? <span>含同商灾备</span> : null}
            </div>
          </div>

          <div className="flex items-center gap-2 border-t border-border/60 pt-3" onClick={(e) => e.stopPropagation()}>
            <Button size="sm" variant="outline" className="h-7 flex-1 text-xs" onClick={() => openDrawer("primary")}>
              编辑配置
            </Button>
            {primaryTripped ? (
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                onClick={async () => {
                  await riddleApi.resetProviderHealth(singleHealthRef);
                  toast.success("已解除熔断");
                  await loadAll();
                }}
              >
                <RotateCcw className="mr-1 size-3" /> 恢复
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="secondary"
              className="h-7 text-xs"
              disabled={testingTarget === "primary"}
              onClick={() =>
                void handleQuickTest(
                  "primary",
                  { base_url: baseUrl || undefined, model: model || undefined, protocol, temperature },
                  inferTitle(model, baseUrl),
                )
              }
            >
              {testingTarget === "primary" ? <Loader2 className="mr-1 size-3 animate-spin" /> : <PlugZap className="mr-1 size-3" />}
              测试
            </Button>
          </div>
        </div>

        {/* Pool Member Cards */}
        {providers.map((p, idx) => {
          const hp = healthProviders[idx];
          const hObj = (hp?.health as Record<string, unknown>) || {};
          const hRef = String(hp?.health_ref ?? "");
          const tripped = hObj.status === "cooldown" || hObj.status === "failed" || hObj.status === "unhealthy";
          return (
            <div
              key={`${p.name}-${idx}`}
              role="button"
              tabIndex={0}
              onClick={() => openDrawer(idx)}
              onKeyDown={(e) => e.key === "Enter" && openDrawer(idx)}
              className={cn(
                "flex cursor-pointer flex-col justify-between gap-4 rounded-xl border border-border/80 bg-card p-4 transition-all hover:border-primary/40 hover:shadow-xs",
                !p.enabled && "opacity-60",
              )}
            >
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <Star className="size-4 shrink-0 text-muted-foreground" />
                  <span className="truncate font-semibold text-sm">{p.name}</span>
                  <Badge variant="outline" className="ml-auto font-mono text-[10px]">
                    {PROTOCOL_SHORT[p.protocol] ?? p.protocol}
                  </Badge>
                </div>
                <div className="truncate font-mono text-xs text-muted-foreground">{p.model || "未填模型"}</div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                  <Badge
                    variant="outline"
                    className={cn(
                      "text-[10px]",
                      !p.api_key_set
                        ? "text-muted-foreground"
                        : tripped
                          ? "border-destructive/50 text-destructive"
                          : "border-emerald-500/45 text-emerald-600 dark:text-emerald-400",
                    )}
                  >
                    {!p.api_key_set ? "未配 Key" : tripped ? "已熔断" : "在线"}
                  </Badge>
                  <span>权重 {p.weight}</span>
                  {!p.enabled ? <span>已停用</span> : null}
                </div>
              </div>

              <div className="flex items-center gap-1.5 border-t border-border/60 pt-3" onClick={(e) => e.stopPropagation()}>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 flex-1 text-xs"
                  onClick={async () => {
                    await riddleApi.putSettings({
                      llm: { mode, base_url: p.base_url, model: p.model, protocol: p.protocol, temperature },
                    });
                    toast.success(`已设为主端点：${p.name}`);
                    await loadAll();
                  }}
                >
                  设为主端点
                </Button>
                {tripped ? (
                  <Button
                    size="icon"
                    variant="outline"
                    className="size-7"
                    title="解除熔断"
                    onClick={async () => {
                      await riddleApi.resetProviderHealth(hRef);
                      await loadAll();
                    }}
                  >
                    <RotateCcw className="size-3" />
                  </Button>
                ) : null}
                <Button
                  size="sm"
                  variant="secondary"
                  className="h-7 text-xs"
                  disabled={testingTarget === `p_${idx}`}
                  onClick={() =>
                    void handleQuickTest(
                      `p_${idx}`,
                      { base_url: p.base_url, key_ref: p.key_ref || undefined, model: p.model, protocol: p.protocol },
                      p.name,
                    )
                  }
                >
                  {testingTarget === `p_${idx}` ? <Loader2 className="size-3 animate-spin" /> : "测试"}
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-7 text-destructive"
                  onClick={() => setDeleteProviderIdx(idx)}
                >
                  <Trash2 className="size-3.5" />
                </Button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Add / Edit Sheet */}
      <Sheet open={drawerTarget !== null} onOpenChange={(o) => !o && setDrawerTarget(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>
              {drawerTarget === "new" ? "添加模型端点" : drawerTarget === "primary" ? "编辑主力端点" : `编辑 ${formName}`}
            </SheetTitle>
            <SheetDescription>支持 OpenAI 兼容与 Anthropic Messages 协议，点击预设可快速填入。</SheetDescription>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            {presets.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {presets.map((p, idx) => (
                  <Button
                    key={String(p.id ?? idx)}
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                    onClick={() => {
                      if (typeof p.name === "string" && drawerTarget === "new") setFormName(p.name);
                      if (typeof p.base_url === "string" && p.base_url) setFormBaseUrl(p.base_url);
                      if (typeof p.protocol === "string" && p.protocol) setFormProtocol(p.protocol);
                      const rec = Array.isArray(p.models) ? (p.models as string[]) : [];
                      if (typeof p.default_model === "string" && p.default_model) setFormModel(p.default_model);
                      else if (rec[0]) setFormModel(rec[0]);
                      if (rec.length > 0) setProbedModels(rec);
                    }}
                  >
                    {String(p.name ?? p.label ?? p.id)}
                  </Button>
                ))}
              </div>
            ) : null}

            {drawerTarget !== "primary" ? (
              <div className="space-y-1">
                <Label className="text-xs">端点名称</Label>
                <Input className="text-xs" value={formName} onChange={(e) => setFormName(e.target.value)} />
              </div>
            ) : null}

            <div className="grid grid-cols-3 gap-2.5">
              <div className="col-span-2 space-y-1">
                <Label className="text-xs">API Base URL</Label>
                <Input className="font-mono text-xs" placeholder="https://api.openai.com/v1" value={formBaseUrl} onChange={(e) => setFormBaseUrl(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">协议</Label>
                <Select value={formProtocol} onValueChange={setFormProtocol}>
                  <SelectTrigger className="text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动</SelectItem>
                    <SelectItem value="openai_chat">OpenAI</SelectItem>
                    <SelectItem value="anthropic_messages">Anthropic</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1">
              <Label className="text-xs">API Key</Label>
              <Input
                type="password"
                placeholder={
                  (drawerTarget === "primary" && primaryKeySet) ||
                  (typeof drawerTarget === "number" && providers[drawerTarget]?.api_key_set)
                    ? "留空保持现有密钥不变"
                    : "sk-..."
                }
                value={formApiKey}
                onChange={(e) => setFormApiKey(e.target.value)}
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label className="text-xs">模型名</Label>
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  className="h-auto p-0 text-xs"
                  disabled={probingModels}
                  onClick={async () => {
                    setProbingModels(true);
                    try {
                      const res = await riddleApi.probeLlmModels({
                        base_url: formBaseUrl.trim() || undefined,
                        api_key: formApiKey.trim() || undefined,
                        protocol: formProtocol,
                        model: formModel.trim() || undefined,
                      });
                      setProbedModels(res.models ?? []);
                      if (res.models?.length) toast.success(`发现 ${res.models.length} 个模型`);
                      else toast.error(res.error || "未获取到模型列表");
                    } finally {
                      setProbingModels(false);
                    }
                  }}
                >
                  {probingModels ? "探测中…" : "拉取可用模型"}
                </Button>
              </div>
              <Input className="font-mono text-xs" value={formModel} onChange={(e) => setFormModel(e.target.value)} placeholder="deepseek-chat / claude-sonnet-4-5" />
              {probedModels.length > 0 ? (
                <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto rounded-lg border bg-muted/20 p-2">
                  {probedModels.slice(0, 30).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setFormModel(m)}
                      className={cn(
                        "rounded border px-2 py-0.5 font-mono text-[10px]",
                        formModel === m ? "border-primary bg-primary text-primary-foreground" : "bg-background hover:border-primary/40",
                      )}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>

            {drawerTarget === "primary" ? (
              <div className="grid grid-cols-3 gap-2.5">
                <div className="col-span-2 space-y-1">
                  <Label className="text-xs">同商灾备模型（逗号分隔）</Label>
                  <Input className="font-mono text-xs" value={formFallbacks} onChange={(e) => setFormFallbacks(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">温度</Label>
                    <button
                      type="button"
                      className="text-[11px] text-primary hover:underline"
                      onClick={async () => {
                        const r = await riddleApi.recommendTemperature(formModel.trim(), "hunt");
                        if (typeof r.temperature === "number") {
                          setFormTemp(r.temperature);
                          toast.success(`推荐温度 ${r.temperature}`);
                        }
                      }}
                    >
                      <Sparkles className="mr-0.5 inline size-3" /> 推荐
                    </button>
                  </div>
                  <Input type="number" step="0.1" min={0} max={2} value={formTemp} onChange={(e) => setFormTemp(Number(e.target.value))} />
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-between gap-4">
                <div className="w-32 space-y-1">
                  <Label className="text-xs">轮询权重</Label>
                  <Input type="number" min={1} max={20} value={formWeight} onChange={(e) => setFormWeight(Number(e.target.value) || 1)} />
                </div>
                <label className="mt-4 flex items-center gap-2 text-xs">
                  <Switch checked={formEnabled} onCheckedChange={setFormEnabled} />
                  <span>启用参与轮询</span>
                </label>
              </div>
            )}
          </div>

          <div className="flex items-center justify-between border-t p-4">
            <Button
              size="sm"
              variant="outline"
              disabled={testingTarget === "drawer"}
              onClick={() =>
                void handleQuickTest(
                  "drawer",
                  {
                    base_url: formBaseUrl.trim() || undefined,
                    api_key: formApiKey.trim() || undefined,
                    model: formModel.trim() || undefined,
                    protocol: formProtocol,
                    temperature: formTemp,
                  },
                  formName || formModel || "草稿",
                )
              }
            >
              <PlugZap className="mr-1.5 size-3.5" /> 测试连通
            </Button>
            <Button size="sm" disabled={saving} onClick={() => void handleSaveDrawer()}>
              <Save className="mr-1.5 size-3.5" /> 保存
            </Button>
          </div>
        </SheetContent>
      </Sheet>

      <AlertDialog open={deleteProviderIdx !== null} onOpenChange={(o) => !o && setDeleteProviderIdx(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除端点「{deleteProviderIdx !== null ? providers[deleteProviderIdx]?.name : ""}」？</AlertDialogTitle>
            <AlertDialogDescription>移除后不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={async () => {
                if (deleteProviderIdx === null) return;
                await persistProviders(providers.filter((_, i) => i !== deleteProviderIdx), mode);
                setDeleteProviderIdx(null);
                toast.success("已删除端点");
                await loadAll();
              }}
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </WorkspacePage>
  );
}
