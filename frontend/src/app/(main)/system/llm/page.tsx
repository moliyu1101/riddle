"use client";

import * as React from "react";
import {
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { type FusionConfigState, type RiddleSettingsResponse, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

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

const PROTOCOL_BADGE_CLS: Record<string, string> = {
  anthropic_messages: "border-orange-500/40 text-orange-600 dark:text-orange-400",
  openai_chat: "border-emerald-500/40 text-emerald-600 dark:text-emerald-400",
  auto: "border-sky-500/40 text-sky-600 dark:text-sky-400",
};

const PROTOCOL_SHORT: Record<string, string> = {
  anthropic_messages: "ANTHROPIC",
  openai_chat: "OPENAI",
  auto: "AUTO",
};

const ROLE_CARDS = [
  {
    id: "planner",
    title: "Planner · 战略规划",
    desc: "负责目标拆解、攻击面优先级调度与多轮探索路线规划，推荐高推理能力模型。",
  },
  {
    id: "worker",
    title: "Worker · 自主渗透执行",
    desc: "高频调用工具（HTTP / Shell / 浏览器）执行侦察、验证与深挖，推荐工具调用稳定的模型。",
  },
  {
    id: "reviewer",
    title: "Reviewer · AI 复核验证",
    desc: "负责漏洞复现确认、危害定级、去重与打回深挖指令，推荐严谨、低幻觉模型。",
  },
  {
    id: "judge",
    title: "Judge · 安全拦截裁决",
    desc: "对命中高危规则的命令做窄视野安全判官裁决，推荐高指令遵循的轻量快速模型。",
  },
];

function inferPrimaryTitle(model: string, baseUrl: string): string {
  const m = model.toLowerCase();
  if (m.includes("claude")) return "Claude 主力配置";
  if (m.includes("deepseek")) return "DeepSeek 主力配置";
  if (m.includes("gpt") || m.includes("o1") || m.includes("o3")) return "OpenAI 主力配置";
  if (m.includes("qwen")) return "Qwen 主力配置";
  if (m.includes("gemini")) return "Gemini 主力配置";
  if (baseUrl) {
    try {
      return new URL(baseUrl).hostname;
    } catch {}
  }
  return "默认激活配置";
}

export default function LlmAndRoutingPage() {
  const t = useT();
  const [settings, setSettings] = React.useState<RiddleSettingsResponse | null>(null);
  const [fusionCfg, setFusionCfg] = React.useState<FusionConfigState | null>(null);
  const [presets, setPresets] = React.useState<Array<Record<string, unknown>>>([]);
  const [healthSnap, setHealthSnap] = React.useState<Record<string, unknown> | null>(null);
  const [saving, setSaving] = React.useState(false);

  // Core LLM State
  const [mode, setMode] = React.useState<"single" | "pool">("single");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [model, setModel] = React.useState("");
  const [fallbackModels, setFallbackModels] = React.useState("");
  const [protocol, setProtocol] = React.useState("auto");
  const [temperature, setTemperature] = React.useState(0.2);
  const [providers, setProviders] = React.useState<PoolProviderItem[]>([]);

  // Quick Test State on Cards
  const [testingTarget, setTestingTarget] = React.useState<string | null>(null);

  // Profile Drawer State ("primary" | number index in providers | "new" | null)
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

  // Pool Failover Drawer State
  const [poolDrawerOpen, setPoolDrawerOpen] = React.useState(false);

  // Delete Pool Provider Alert
  const [deleteProviderIdx, setDeleteProviderIdx] = React.useState<number | null>(null);

  // Role Routing State + Edit Dialog
  const [roleRoutingEnabled, setRoleRoutingEnabled] = React.useState(true);
  const [roleModels, setRoleModels] = React.useState<Record<string, string>>({
    planner: "",
    worker: "",
    reviewer: "",
    judge: "",
  });
  const [editingRoleId, setEditingRoleId] = React.useState<string | null>(null);
  const [roleDraftModel, setRoleDraftModel] = React.useState("");

  const loadAll = React.useCallback(async () => {
    const [sRes, fRes, pRes, hRes] = await Promise.allSettled([
      riddleApi.getSettings(),
      riddleApi.getFusionConfig(),
      riddleApi.getLlmPresets(),
      riddleApi.getProviderHealth(),
    ]);
    if (sRes.status === "fulfilled") {
      const s = sRes.value;
      setSettings(s);
      setMode(s.llm.mode === "pool" ? "pool" : "single");
      setBaseUrl(s.llm.base_url || "");
      setModel(s.llm.model || "");
      const extras = (s.llm.models || []).filter((m) => m && m !== s.llm.model);
      setFallbackModels(extras.join(", "));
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
    if (fRes.status === "fulfilled") {
      const cfg = fRes.value.config;
      setFusionCfg(cfg);
      setRoleRoutingEnabled(Boolean(cfg.role_routing_enabled));
      setRoleModels({
        planner: cfg.role_models?.planner ?? "",
        worker: cfg.role_models?.worker ?? "",
        reviewer: cfg.role_models?.reviewer ?? "",
        judge: cfg.role_models?.judge ?? "",
      });
    }
    if (pRes.status === "fulfilled") setPresets(pRes.value.presets ?? []);
    if (hRes.status === "fulfilled") setHealthSnap(hRes.value);
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openProfileDrawer = (target: "primary" | "new" | number) => {
    setDrawerTarget(target);
    setProbedModels([]);
    if (target === "primary") {
      setFormName(inferPrimaryTitle(model, baseUrl));
      setFormBaseUrl(baseUrl);
      setFormProtocol(protocol);
      setFormApiKey("");
      setFormModel(model);
      setFormFallbacks(fallbackModels);
      setFormTemp(temperature);
      setFormWeight(1);
      setFormEnabled(true);
    } else if (target === "new") {
      setFormName(`备用配置 ${providers.length + 1}`);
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

  const applyPresetInDrawer = (p: Record<string, unknown>) => {
    if (typeof p.name === "string" && drawerTarget === "new") setFormName(p.name);
    if (typeof p.base_url === "string" && p.base_url) setFormBaseUrl(p.base_url);
    if (typeof p.protocol === "string" && p.protocol) setFormProtocol(p.protocol);
    const recModels = Array.isArray(p.models) ? (p.models as string[]) : [];
    if (typeof p.default_model === "string" && p.default_model) setFormModel(p.default_model);
    else if (recModels[0]) setFormModel(recModels[0]);
    if (recModels.length > 0) setProbedModels(recModels);
    toast.success(`已填入预设：${String(p.name ?? p.label ?? p.id)}`);
  };

  const handleProbeModelsInDrawer = async () => {
    setProbingModels(true);
    try {
      const res = await riddleApi.probeLlmModels({
        base_url: formBaseUrl.trim() || undefined,
        api_key: formApiKey.trim() || undefined,
        protocol: formProtocol,
        model: formModel.trim() || undefined,
      });
      const list = res.models ?? [];
      if (list.length > 0) {
        setProbedModels(list);
        toast.success(`发现 ${list.length} 个可用模型`);
      } else {
        toast.error(res.error || "未能拉取模型列表，请手动输入模型名");
      }
    } finally {
      setProbingModels(false);
    }
  };

  const persistProvidersList = async (nextProviders: PoolProviderItem[], nextMode = mode) => {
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
        const fbList = formFallbacks
          .split(/[\r\n,，]+/)
          .map((s) => s.trim())
          .filter(Boolean);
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
        toast.success("已保存主力模型配置");
      } else if (drawerTarget === "new") {
        const nextList: PoolProviderItem[] = [
          ...providers,
          {
            name: formName.trim() || `配置 ${providers.length + 1}`,
            base_url: formBaseUrl.trim(),
            api_key: formApiKey.trim(),
            model: formModel.trim(),
            protocol: formProtocol,
            weight: formWeight || 1,
            enabled: formEnabled,
          },
        ];
        await persistProvidersList(nextList, mode);
        toast.success("已添加模型配置");
      } else if (typeof drawerTarget === "number") {
        const nextList = providers.map((p, idx) =>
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
        );
        await persistProvidersList(nextList, mode);
        toast.success("已更新模型配置");
      }
      setDrawerTarget(null);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleActivateProvider = async (idx: number) => {
    const p = providers[idx];
    if (!p) return;
    setSaving(true);
    try {
      await riddleApi.putSettings({
        llm: {
          mode,
          base_url: p.base_url,
          model: p.model,
          protocol: p.protocol,
          temperature,
        },
      });
      toast.success(`已切换激活模型：${p.name} (${p.model})`);
      await loadAll();
    } catch (err) {
      toast.error(`切换失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleQuickTest = async (id: string, payload: Record<string, unknown>, label: string) => {
    if (testingTarget) return;
    setTestingTarget(id);
    try {
      const res = await riddleApi.testLlm(payload);
      if (res.ok) {
        toast.success(`「${label}」连通与工具调用探测通过`);
      } else {
        toast.error(`「${label}」测试失败：${String(res.error ?? "连接或认证异常")}`);
      }
    } catch (err) {
      toast.error(`测试出错：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTestingTarget(null);
    }
  };

  const togglePoolMode = async (enablePool: boolean) => {
    const nextMode = enablePool ? "pool" : "single";
    setMode(nextMode);
    try {
      await persistProvidersList(providers, nextMode);
      toast.success(enablePool ? "已开启多配置轮询与故障转移" : "已关闭轮询（仅使用星标激活配置）");
      await loadAll();
    } catch (err) {
      toast.error(`切换失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const toggleRoleRouting = async (v: boolean) => {
    setRoleRoutingEnabled(v);
    try {
      await riddleApi.putFusionConfig({ role_routing_enabled: v, role_models: roleModels });
      toast.success(v ? "已启用四角色分层路由" : "已关闭分层路由（全部继承主力配置）");
    } catch (err) {
      setRoleRoutingEnabled(!v);
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const saveSingleRoleOverride = async () => {
    if (!editingRoleId) return;
    const nextRoles = { ...roleModels, [editingRoleId]: roleDraftModel.trim() };
    setRoleModels(nextRoles);
    setSaving(true);
    try {
      await riddleApi.putFusionConfig({ role_routing_enabled: roleRoutingEnabled, role_models: nextRoles });
      toast.success("已更新角色模型路由");
      setEditingRoleId(null);
      await loadAll();
    } finally {
      setSaving(false);
    }
  };

  const healthProviders = Array.isArray(healthSnap?.providers)
    ? (healthSnap.providers as Array<Record<string, unknown>>)
    : [];
  const singleHealthObj =
    ((healthSnap?.single as Record<string, unknown> | undefined)?.health as Record<string, unknown> | undefined) || {};
  const singleHealthRef = String((healthSnap?.single as Record<string, unknown> | undefined)?.health_ref ?? "");

  // Live 1s countdown ticker when any endpoint has an active cooldown_remaining_sec
  const [snapLoadedAt, setSnapLoadedAt] = React.useState(() => Date.now());
  const [nowMs, setNowMs] = React.useState(() => Date.now());

  React.useEffect(() => {
    setSnapLoadedAt(Date.now());
    setNowMs(Date.now());
  }, [healthSnap]);

  const anyCooldown = React.useMemo(() => {
    if (Number(singleHealthObj.cooldown_remaining_sec ?? 0) > 0) return true;
    return healthProviders.some((hp) => {
      const h = (hp.health as Record<string, unknown>) || {};
      return Number(h.cooldown_remaining_sec ?? 0) > 0;
    });
  }, [singleHealthObj, healthProviders]);

  React.useEffect(() => {
    if (!anyCooldown) return;
    const t = setInterval(() => {
      const cur = Date.now();
      setNowMs(cur);
      if (cur - snapLoadedAt > 15_000) void loadAll();
    }, 1000);
    return () => clearInterval(t);
  }, [anyCooldown, snapLoadedAt, loadAll]);

  const remainLabel = (rawSec: unknown): string => {
    const base = Number(rawSec ?? 0);
    const elapsed = Math.max(0, Math.floor((nowMs - snapLoadedAt) / 1000));
    const rem = Math.max(0, base - elapsed);
    if (rem <= 0) return "";
    return rem < 60 ? `${rem}s` : `${Math.ceil(rem / 60)}min`;
  };

  const primaryTripped =
    singleHealthObj.status === "cooldown" || singleHealthObj.status === "failed";
  const primaryCooldownStr = remainLabel(singleHealthObj.cooldown_remaining_sec);

  const primaryKeySet = Boolean(settings?.llm?.api_key_set);
  const candidateModelPills = React.useMemo(() => {
    const s = new Set<string>();
    if (model) s.add(model);
    for (const m of settings?.llm?.models ?? []) if (m) s.add(m);
    for (const p of providers) if (p.model) s.add(p.model);
    return Array.from(s);
  }, [model, settings, providers]);

  return (
    <div className="flex flex-1 flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("LLM")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("全 Agent 共享的格式 / 模型 / 轮询配置。点击卡片编辑，星标为当前激活配置。")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setPoolDrawerOpen(true)}>
            <Zap className="mr-1 size-3.5" /> 轮询配置
            {mode === "pool" ? (
              <Badge
                variant="outline"
                className="ml-1 border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
              >
                已开启
              </Badge>
            ) : null}
          </Button>
          <Button size="sm" variant="outline" onClick={() => openProfileDrawer("new")}>
            <Plus className="mr-1 size-3.5" /> 新建
          </Button>
        </div>
      </div>

      <Tabs defaultValue="profiles" className="flex-1 space-y-4">
        <TabsList>
          <TabsTrigger value="profiles">模型配置</TabsTrigger>
          <TabsTrigger value="routing">
            <Brain className="mr-1.5 size-3.5" /> 四角色分层路由
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Clean Profile Cards Grid (Zero Raw Inputs on Page) */}
        <TabsContent value="profiles">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {/* Primary Active Card */}
            <Card
              role="button"
              tabIndex={0}
              onClick={() => openProfileDrawer("primary")}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  openProfileDrawer("primary");
                }
              }}
              className="cursor-pointer gap-0 border-amber-400/50 bg-amber-400/5 py-4 outline-none transition-colors hover:border-foreground/30"
            >
              <CardContent className="grid gap-2.5 px-4">
                <div className="flex items-start gap-2">
                  <Star className="mt-0.5 size-4 shrink-0 fill-amber-400 text-amber-400" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate font-medium text-sm">{inferPrimaryTitle(model, baseUrl)}</span>
                      <Badge
                        variant="outline"
                        className={cn("uppercase text-[10px]", PROTOCOL_BADGE_CLS[protocol] ?? PROTOCOL_BADGE_CLS.auto)}
                      >
                        {PROTOCOL_SHORT[protocol] ?? protocol}
                      </Badge>
                      <Badge
                        variant="outline"
                        className={cn(
                          "ml-auto text-[11px]",
                          !primaryKeySet
                            ? "border-muted-foreground/40 text-muted-foreground"
                            : primaryTripped
                              ? "border-destructive/50 text-destructive"
                              : "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
                        )}
                      >
                        {!primaryKeySet
                          ? "未配置 Key"
                          : primaryTripped
                            ? primaryCooldownStr
                              ? `已熔断 · ${primaryCooldownStr}`
                              : "已熔断"
                            : "正常"}
                      </Badge>
                    </div>
                    <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">
                      {model || "点击配置主力模型"}
                    </code>
                  </div>
                </div>

                <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                  {primaryKeySet && settings?.llm?.api_key ? <span>{settings.llm.api_key}</span> : null}
                  <span>温度 {temperature}</span>
                  {fallbackModels ? <span>含灾备模型</span> : null}
                </div>

                <div className="mt-1 flex gap-2" onClick={(e) => e.stopPropagation()}>
                  <Button size="sm" variant="outline" className="flex-1" disabled>
                    已激活
                  </Button>
                  {primaryTripped ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        await riddleApi.resetProviderHealth(singleHealthRef);
                        toast.success("已解除主配置熔断冷却");
                        await loadAll();
                      }}
                    >
                      <RotateCcw className="mr-1 size-3.5" /> 恢复
                    </Button>
                  ) : null}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={testingTarget === "primary"}
                    onClick={() =>
                      void handleQuickTest(
                        "primary",
                        { base_url: baseUrl || undefined, model: model || undefined, protocol, temperature },
                        inferPrimaryTitle(model, baseUrl),
                      )
                    }
                  >
                    {testingTarget === "primary" ? (
                      <Loader2 className="mr-1 size-3.5 animate-spin" />
                    ) : (
                      <PlugZap className="mr-1 size-3.5" />
                    )}
                    测试
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Additional Pool Member Cards */}
            {providers.map((p, idx) => {
              const hp = healthProviders[idx];
              const hObj = (hp?.health as Record<string, unknown>) || {};
              const hRef = String(hp?.health_ref ?? "");
              const tripped = hObj.status === "cooldown" || hObj.status === "failed" || hObj.status === "unhealthy";
              const cdStr = remainLabel(hObj.cooldown_remaining_sec);
              return (
                <Card
                  key={`${p.name}-${idx}`}
                  role="button"
                  tabIndex={0}
                  onClick={() => openProfileDrawer(idx)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openProfileDrawer(idx);
                    }
                  }}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-colors hover:border-foreground/30",
                    !p.enabled && "opacity-60",
                  )}
                >
                  <CardContent className="grid gap-2.5 px-4">
                    <div className="flex items-start gap-2">
                      <Star className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">{p.name}</span>
                          <Badge
                            variant="outline"
                            className={cn(
                              "uppercase text-[10px]",
                              PROTOCOL_BADGE_CLS[p.protocol] ?? PROTOCOL_BADGE_CLS.auto,
                            )}
                          >
                            {PROTOCOL_SHORT[p.protocol] ?? p.protocol}
                          </Badge>
                          <Badge
                            variant="outline"
                            className={cn(
                              "ml-auto text-[11px]",
                              !p.api_key_set
                                ? "border-muted-foreground/40 text-muted-foreground"
                                : tripped
                                  ? "border-destructive/50 text-destructive"
                                  : "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
                            )}
                          >
                            {!p.api_key_set
                              ? "未配置 Key"
                              : tripped
                                ? cdStr
                                  ? `已熔断 · ${cdStr}`
                                  : "已熔断"
                                : "正常"}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">
                          {p.model || "未填模型"}
                        </code>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                      <span>{p.api_key_set ? "••••••" : "待填密钥"}</span>
                      <span>权重 {p.weight}</span>
                      {!p.enabled ? <span>不参与轮询</span> : null}
                    </div>

                    <div className="mt-1 flex gap-2" onClick={(e) => e.stopPropagation()}>
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1"
                        onClick={() => void handleActivateProvider(idx)}
                      >
                        设为激活
                      </Button>
                      {tripped ? (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={async () => {
                            await riddleApi.resetProviderHealth(hRef);
                            toast.success(`已恢复「${p.name}」熔断状态`);
                            await loadAll();
                          }}
                        >
                          <RotateCcw className="mr-1 size-3.5" /> 恢复
                        </Button>
                      ) : null}
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={testingTarget === `p_${idx}`}
                        onClick={() =>
                          void handleQuickTest(
                            `p_${idx}`,
                            {
                              base_url: p.base_url,
                              key_ref: p.key_ref || undefined,
                              model: p.model,
                              protocol: p.protocol,
                            },
                            p.name,
                          )
                        }
                      >
                        {testingTarget === `p_${idx}` ? (
                          <Loader2 className="mr-1 size-3.5 animate-spin" />
                        ) : (
                          <PlugZap className="mr-1 size-3.5" />
                        )}
                        测试
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label="删除配置"
                        onClick={() => setDeleteProviderIdx(idx)}
                      >
                        <Trash2 className="size-4 text-destructive" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </TabsContent>

        {/* Tab 2: 4-Role Stratified Routing (Clickable Cards + Clean Dialog) */}
        <TabsContent value="routing" className="space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0">
              <div>
                <CardTitle className="text-base">融合四角色分层模型路由</CardTitle>
                <CardDescription>
                  点击任意角色卡片单独指定模型名；留空的角色自动继承上方星标激活模型。
                </CardDescription>
              </div>
              <Switch
                checked={roleRoutingEnabled}
                disabled={!fusionCfg}
                onCheckedChange={(v) => void toggleRoleRouting(v)}
              />
            </CardHeader>
          </Card>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {ROLE_CARDS.map((rc) => {
              const overridden = Boolean(roleModels[rc.id]?.trim());
              return (
                <Card
                  key={rc.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => {
                    setEditingRoleId(rc.id);
                    setRoleDraftModel(roleModels[rc.id] ?? "");
                  }}
                  className="cursor-pointer transition-colors hover:border-primary/50"
                >
                  <CardHeader className="pb-2">
                    <div className="flex items-center justify-between gap-2">
                      <CardTitle className="text-sm">{rc.title}</CardTitle>
                      <Badge variant={overridden ? "default" : "secondary"} className="text-[10px]">
                        {overridden ? "独立指定" : "继承激活配置"}
                      </Badge>
                    </div>
                    <CardDescription className="text-xs leading-relaxed">{rc.desc}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-1.5 text-xs">
                      <span className="text-muted-foreground">当前模型</span>
                      <code className="font-mono font-medium">
                        {roleModels[rc.id]?.trim() || model || "跟随默认"}
                      </code>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </TabsContent>
      </Tabs>

      {/* Sheet 1: Create / Edit LLM Profile Drawer */}
      <Sheet open={drawerTarget !== null} onOpenChange={(o) => !o && setDrawerTarget(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>
              {drawerTarget === "new"
                ? "新建模型配置"
                : drawerTarget === "primary"
                  ? "编辑当前激活模型配置"
                  : `编辑 ${formName}`}
            </SheetTitle>
            <SheetDescription>点选厂商预设一键填充地址与协议，粘贴 API Key 即可完成配置。</SheetDescription>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            {presets.length > 0 ? (
              <div className="grid gap-1.5">
                <Label className="text-muted-foreground text-xs">厂商预设（点击填入）</Label>
                <div className="flex flex-wrap gap-1.5">
                  {presets.map((p, idx) => (
                    <Button
                      key={String(p.id ?? idx)}
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 text-xs"
                      onClick={() => applyPresetInDrawer(p)}
                    >
                      {String(p.name ?? p.label ?? p.id)}
                    </Button>
                  ))}
                </div>
              </div>
            ) : null}

            {drawerTarget !== "primary" ? (
              <div className="grid gap-1.5">
                <Label className="text-xs">配置名称</Label>
                <Input
                  className="text-xs"
                  placeholder="如 DeepSeek 备用 / Claude Sonnet"
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                />
              </div>
            ) : null}

            <div className="grid grid-cols-3 gap-3">
              <div className="col-span-2 grid gap-1.5">
                <Label className="text-xs">API Base URL</Label>
                <Input
                  className="font-mono text-xs"
                  placeholder="https://api.openai.com/v1"
                  value={formBaseUrl}
                  onChange={(e) => setFormBaseUrl(e.target.value)}
                />
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">协议格式</Label>
                <Select value={formProtocol} onValueChange={setFormProtocol}>
                  <SelectTrigger className="text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动探测</SelectItem>
                    <SelectItem value="openai_chat">OpenAI</SelectItem>
                    <SelectItem value="anthropic_messages">Anthropic</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid gap-1.5">
              <Label className="text-xs">API Key</Label>
              <Input
                type="password"
                placeholder={
                  drawerTarget === "primary" && primaryKeySet
                    ? "留空保持现有密钥不变"
                    : typeof drawerTarget === "number" && providers[drawerTarget]?.api_key_set
                      ? "留空保持现有密钥不变"
                      : "sk-..."
                }
                value={formApiKey}
                onChange={(e) => setFormApiKey(e.target.value)}
              />
            </div>

            <div className="grid gap-1.5">
              <div className="flex items-center justify-between">
                <Label className="text-xs">模型名</Label>
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  className="h-auto p-0 text-xs"
                  disabled={probingModels}
                  onClick={() => void handleProbeModelsInDrawer()}
                >
                  {probingModels ? "拉取中…" : "在线拉取可用模型"}
                </Button>
              </div>
              <Input
                className="font-mono text-xs"
                placeholder="如 deepseek-chat / claude-sonnet-4-5 / gpt-4o"
                value={formModel}
                onChange={(e) => setFormModel(e.target.value)}
              />
              {probedModels.length > 0 ? (
                <div className="flex max-h-32 flex-wrap gap-1.5 overflow-y-auto rounded-lg border bg-muted/20 p-2">
                  {probedModels.slice(0, 30).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setFormModel(m)}
                      className={cn(
                        "rounded border px-2 py-0.5 font-mono text-[11px]",
                        formModel === m
                          ? "border-primary bg-primary text-primary-foreground"
                          : "bg-background hover:border-primary/40",
                      )}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>

            {drawerTarget === "primary" ? (
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2 grid gap-1.5">
                  <Label className="text-xs">同商灾备模型（逗号分隔，可选）</Label>
                  <Input
                    className="font-mono text-xs"
                    placeholder="如 deepseek-reasoner"
                    value={formFallbacks}
                    onChange={(e) => setFormFallbacks(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">温度</Label>
                    <button
                      type="button"
                      className="text-primary text-[11px] hover:underline"
                      onClick={async () => {
                        const r = await riddleApi.recommendTemperature(formModel.trim(), "hunt");
                        if (typeof r.temperature === "number") {
                          setFormTemp(r.temperature);
                          toast.success(`已设推荐温度 ${r.temperature}`);
                        }
                      }}
                    >
                      <Sparkles className="mr-0.5 inline size-3" />
                      推荐
                    </button>
                  </div>
                  <Input
                    type="number"
                    step="0.1"
                    min={0}
                    max={2}
                    value={formTemp}
                    onChange={(e) => setFormTemp(Number(e.target.value))}
                  />
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-between gap-4">
                <div className="grid w-32 gap-1.5">
                  <Label className="text-xs">轮询权重</Label>
                  <Input
                    type="number"
                    min={1}
                    max={20}
                    value={formWeight}
                    onChange={(e) => setFormWeight(Number(e.target.value) || 1)}
                  />
                </div>
                <label className="mt-4 flex items-center gap-2 text-xs">
                  <Switch checked={formEnabled} onCheckedChange={setFormEnabled} />
                  <span>参与轮询分流</span>
                </label>
              </div>
            )}
          </div>

          <Separator />
          <div className="flex items-center gap-2 p-4">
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
                  formName || formModel || "当前草稿",
                )
              }
            >
              <PlugZap className="mr-1.5 size-3.5" /> 测试
            </Button>
            <Button size="sm" disabled={saving} onClick={() => void handleSaveDrawer()}>
              <Save className="mr-1.5 size-3.5" /> 保存
            </Button>
          </div>
        </SheetContent>
      </Sheet>

      {/* Sheet 2: LLM Pool & Failover Drawer */}
      <Sheet open={poolDrawerOpen} onOpenChange={setPoolDrawerOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle className="flex items-center gap-2">
              <Zap className="size-4" /> LLM 轮询 · 故障转移
            </SheetTitle>
            <SheetDescription>
              开启后，并发请求按权重在多个可用配置间分流，单端点异常或限流时自动熔断冷却。
            </SheetDescription>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            <div className="flex items-center justify-between gap-4 rounded-lg border p-3.5">
              <div className="space-y-0.5">
                <Label className="text-sm">启用多端点轮询</Label>
                <p className="text-muted-foreground text-xs">关闭时始终只使用星标激活配置。</p>
              </div>
              <Switch checked={mode === "pool"} onCheckedChange={(v) => void togglePoolMode(v)} />
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label className="text-xs">轮询链成员（{providers.length + 1}）</Label>
                <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => void loadAll()}>
                  <RotateCcw className="mr-1 size-3" /> 刷新健康度
                </Button>
              </div>

              <div className="rounded-lg border p-2.5 text-xs">
                <div className="flex items-center gap-2">
                  <span className="w-5 font-mono text-muted-foreground">1</span>
                  <span className="font-medium">{inferPrimaryTitle(model, baseUrl)}</span>
                  <Badge variant="outline" className="border-amber-400/50 text-amber-500 text-[10px]">
                    激活主配置
                  </Badge>
                </div>
                <code className="mt-1 block pl-7 font-mono text-muted-foreground">{model || "—"}</code>
              </div>

              {providers.map((p, idx) => (
                <div key={idx} className={cn("rounded-lg border p-2.5 text-xs", !p.enabled && "opacity-55")}>
                  <div className="flex items-center gap-2">
                    <span className="w-5 font-mono text-muted-foreground">{p.enabled ? idx + 2 : "—"}</span>
                    <span className="font-medium">{p.name}</span>
                    {!p.enabled ? <Badge variant="outline">不参与轮询</Badge> : null}
                    <span className="ml-auto text-muted-foreground">权重 {p.weight}</span>
                  </div>
                  <code className="mt-1 block pl-7 font-mono text-muted-foreground">{p.model}</code>
                </div>
              ))}
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* Dialog: Edit Role Model Override */}
      <Dialog open={Boolean(editingRoleId)} onOpenChange={(o) => !o && setEditingRoleId(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              指定角色模型 — {ROLE_CARDS.find((r) => r.id === editingRoleId)?.title}
            </DialogTitle>
            <DialogDescription>留空并保存即恢复继承全局激活模型（{model || "默认"}）。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3 py-2">
            {candidateModelPills.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {candidateModelPills.map((m) => (
                  <Button
                    key={m}
                    type="button"
                    size="sm"
                    variant={roleDraftModel === m ? "default" : "outline"}
                    className="h-7 font-mono text-xs"
                    onClick={() => setRoleDraftModel(m)}
                  >
                    {m}
                  </Button>
                ))}
              </div>
            ) : null}
            <Input
              className="font-mono text-xs"
              placeholder={`留空继承：${model || "全局主力模型"}`}
              value={roleDraftModel}
              onChange={(e) => setRoleDraftModel(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setRoleDraftModel("");
              }}
            >
              清空（继承全局）
            </Button>
            <Button disabled={saving} onClick={() => void saveSingleRoleOverride()}>
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* AlertDialog: Delete Pool Provider */}
      <AlertDialog
        open={deleteProviderIdx !== null}
        onOpenChange={(o) => {
          if (!o) setDeleteProviderIdx(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              删除配置「{deleteProviderIdx !== null ? providers[deleteProviderIdx]?.name : ""}」？
            </AlertDialogTitle>
            <AlertDialogDescription>将该配置从端点池中移除，此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={async () => {
                if (deleteProviderIdx === null) return;
                const nextList = providers.filter((_, i) => i !== deleteProviderIdx);
                await persistProvidersList(nextList, mode);
                setDeleteProviderIdx(null);
                toast.success("已删除模型配置");
                await loadAll();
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
