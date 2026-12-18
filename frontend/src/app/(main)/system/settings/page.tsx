"use client";

import * as React from "react";
import {
  BellRing,
  Database,
  Download,
  HardDrive,
  KeyRound,
  Loader2,
  PlugZap,
  RefreshCw,
  Save,
  Send,
  Settings2,
  Shield,
  Sliders,
  Star,
  Trash2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { type FusionConfigState, type RiddleSettingsResponse, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import { ExtensionsConfigTab } from "./_components/extensions-config-tab";

const ENGINE_ORDER = ["fofa", "quake", "hunter", "zoomeye", "shodan", "censys"];

const CHANNEL_LABELS: Record<string, string> = {
  feishu: "飞书机器人",
  dingtalk: "钉钉机器人",
  wecom: "企业微信",
  telegram: "Telegram Bot",
  webhook: "通用 Webhook",
};

const FUSION_SWITCH_DEFS: Array<{ key: keyof FusionConfigState; label: string; desc: string }> = [
  { key: "evidence_gate_hard", label: "证据硬闸门", desc: "未达 L2–L4 机械凭据不自动通过" },
  { key: "scope_guard_hard", label: "范围硬守卫", desc: "非授权域外目标禁止自动写回" },
  { key: "goal_gate_enabled", label: "目标验收闸门", desc: "启用可核验任务目标与诚实终态" },
  { key: "skill_index_enabled", label: "技能渐进注入", desc: "智能体启动自动注入授权技能目录" },
  { key: "role_routing_enabled", label: "多角色分层路由", desc: "Planner/Worker/Reviewer/Judge 独立路由" },
  { key: "intel_sync_enabled", label: "CVE 时间流同步", desc: "自动同步 NVD/KEV 并按组件版本反查" },
  { key: "traffic_enabled", label: "实证流量留痕", desc: "逐请求写入 JSONL 证据链" },
  { key: "graphs_enabled", label: "双图血缘溯源", desc: "资产图 × 探索图与覆盖率计算" },
  { key: "report_enabled", label: "公文级报告导出", desc: "支持导出含封面目录的 .docx 报告" },
];

export default function RiddleSettingsPage() {
  const t = useT();
  const restoreInputRef = React.useRef<HTMLInputElement>(null);
  const [activeTab, setActiveTab] = React.useState("engines");
  const [settings, setSettings] = React.useState<RiddleSettingsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    const t = new URLSearchParams(window.location.search).get("tab");
    if (t && ["engines", "fusion", "extensions", "notify", "backup", "auth"].includes(t)) {
      setActiveTab(t);
    }
  }, []);

  // Engine Sheet State
  const [defaultEngine, setDefaultEngine] = React.useState("fofa");
  const [fofaMaxPages, setFofaMaxPages] = React.useState(20);
  const [fofaPageSize, setFofaPageSize] = React.useState(100);
  const [editingEngine, setEditingEngine] = React.useState<string | null>(null);
  const [engKeyInput, setEngKeyInput] = React.useState("");
  const [engBaseUrlInput, setEngBaseUrlInput] = React.useState("");
  const [testingEngine, setTestingEngine] = React.useState<string | null>(null);

  // Mining Defaults & Fusion Switches
  const [concurrency, setConcurrency] = React.useState(3);
  const [deepenCap, setDeepenCap] = React.useState(2);
  const [skipThreshold, setSkipThreshold] = React.useState(-10);
  const [promptVersion, setPromptVersion] = React.useState("v1");
  const [defaultsDialogOpen, setDefaultsDialogOpen] = React.useState(false);
  const [fusionDraft, setFusionDraft] = React.useState<FusionConfigState | null>(null);

  // Backup & Workdir
  const [workdirStats, setWorkdirStats] = React.useState<Record<string, unknown> | null>(null);
  const [backupStatus, setBackupStatus] = React.useState<Record<string, unknown> | null>(null);
  const [cleanupDialogOpen, setCleanupDialogOpen] = React.useState(false);
  const [retentionDays, setRetentionDays] = React.useState(7);

  // Security Token Rotation Dialog
  const [rotatingTokenRole, setRotatingTokenRole] = React.useState<
    "full_token" | "read_token" | "observer_token" | null
  >(null);
  const [tokenInput, setTokenInput] = React.useState("");

  // Notification State + Drawer
  const [notifySheetOpen, setNotifySheetOpen] = React.useState(false);
  const [notifyEnabled, setNotifyEnabled] = React.useState(false);
  const [notifyChannel, setNotifyChannel] = React.useState("feishu");
  const [notifyWebhook, setNotifyWebhook] = React.useState("");
  const [notifyWebhookSet, setNotifyWebhookSet] = React.useState(false);
  const [notifyTgToken, setNotifyTgToken] = React.useState("");
  const [notifyTgTokenSet, setNotifyTgTokenSet] = React.useState(false);
  const [notifyTgChat, setNotifyTgChat] = React.useState("");
  const [notifyConsoleUrl, setNotifyConsoleUrl] = React.useState("");
  const [notifyMinSev, setNotifyMinSev] = React.useState("高危");
  const [notifyOnFinding, setNotifyOnFinding] = React.useState(true);
  const [notifyOnIntercept, setNotifyOnIntercept] = React.useState(true);
  const [notifyOnTaskDone, setNotifyOnTaskDone] = React.useState(true);
  const [notifyHistory, setNotifyHistory] = React.useState<Array<Record<string, unknown>>>([]);
  const [testingNotify, setTestingNotify] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, wRes, bRes, nRes, nhRes] = await Promise.allSettled([
        riddleApi.getSettings(),
        riddleApi.getWorkdirStats(),
        riddleApi.getBackupStatus(),
        riddleApi.getNotifyConfig(),
        riddleApi.getNotifyHistory(20),
      ]);
      if (sRes.status === "fulfilled") {
        const s = sRes.value;
        setSettings(s);
        setFofaMaxPages(s.fofa?.max_pages ?? 20);
        setFofaPageSize(s.fofa?.page_size ?? 100);
        setDefaultEngine(s.defaults?.engine ?? "fofa");
        setConcurrency(s.defaults?.concurrency ?? 3);
        setDeepenCap(s.defaults?.deepen_cap ?? 2);
        setSkipThreshold(s.defaults?.skip_score_threshold ?? -10);
        setPromptVersion(s.defaults?.worker_prompt_version ?? "v1");
        setFusionDraft(s.defaults?.fusion ?? null);
      }
      if (wRes.status === "fulfilled") setWorkdirStats(wRes.value);
      if (bRes.status === "fulfilled") setBackupStatus(bRes.value);
      if (nRes.status === "fulfilled") {
        const nc = nRes.value.config;
        setNotifyEnabled(Boolean(nc.enabled));
        setNotifyChannel(nc.channel || "feishu");
        setNotifyWebhook("");
        setNotifyWebhookSet(Boolean(nc.webhook_url_set));
        setNotifyTgToken("");
        setNotifyTgTokenSet(Boolean(nc.telegram_bot_token_set));
        setNotifyTgChat(nc.telegram_chat_id || "");
        setNotifyConsoleUrl(nc.console_base_url || "");
        setNotifyMinSev(nc.min_severity || "高危");
        setNotifyOnFinding(nc.on_finding_accepted !== false);
        setNotifyOnIntercept(nc.on_intercept_pending !== false);
        setNotifyOnTaskDone(nc.on_task_done !== false);
      }
      if (nhRes.status === "fulfilled") setNotifyHistory(nhRes.value.items ?? []);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openEngineSheet = (name: string) => {
    const info = settings?.engines?.[name];
    setEditingEngine(name);
    setEngKeyInput("");
    setEngBaseUrlInput(info?.base_url ?? "");
  };

  const handleSetDefaultEngine = async (name: string) => {
    setDefaultEngine(name);
    try {
      await riddleApi.putSettings({ defaults: { engine: name } });
      toast.success(`已设为默认测绘引擎：${name.toUpperCase()}`);
      await loadAll();
    } catch (err) {
      toast.error(`切换失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSaveSingleEngine = async () => {
    if (!editingEngine) return;
    setSaving(true);
    try {
      const entry: { key?: string; base_url?: string } = { base_url: engBaseUrlInput.trim() };
      if (engKeyInput.trim()) entry.key = engKeyInput.trim();
      await riddleApi.putSettings({
        engines: { [editingEngine]: entry },
        fofa: {
          max_pages: fofaMaxPages,
          page_size: fofaPageSize,
          ...(editingEngine === "fofa" && engKeyInput.trim() ? { key: engKeyInput.trim() } : {}),
          ...(editingEngine === "fofa" ? { base_url: engBaseUrlInput.trim() } : {}),
        },
      });
      toast.success(`已保存 ${editingEngine.toUpperCase()} 配置`);
      setEditingEngine(null);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleQuickTestEngine = async (name: string, overrideKey?: string, overrideBaseUrl?: string) => {
    setTestingEngine(name);
    try {
      const res = await riddleApi.testEngine(name, overrideKey || undefined, overrideBaseUrl || undefined);
      if (res.ok) {
        toast.success(`${name.toUpperCase()} 连通正常 · ${res.latency_ms ?? 0}ms · 可见结果 ${res.size ?? 0}`);
      } else {
        toast.error(`${name.toUpperCase()} 连通失败：${res.error || "请检查 API Key"}`);
      }
    } catch (err) {
      toast.error(`测试出错：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setTestingEngine(null);
    }
  };

  const handleToggleFusionSwitch = async (key: keyof FusionConfigState, value: boolean) => {
    if (!fusionDraft) return;
    const next = { ...fusionDraft, [key]: value };
    setFusionDraft(next);
    try {
      await riddleApi.putFusionConfig(next);
      toast.success("已热更新融合策略开关");
    } catch (err) {
      setFusionDraft(fusionDraft);
      toast.error(`更新失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSaveDefaults = async () => {
    setSaving(true);
    try {
      await riddleApi.putSettings({
        defaults: {
          concurrency,
          deepen_cap: deepenCap,
          skip_score_threshold: skipThreshold,
          worker_prompt_version: promptVersion,
        },
      });
      toast.success("已保存全局默认挖掘参数");
      setDefaultsDialogOpen(false);
      await loadAll();
    } finally {
      setSaving(false);
    }
  };

  const handleSaveNotify = async (patch?: Partial<{ enabled: boolean }>) => {
    setSaving(true);
    try {
      await riddleApi.putNotifyConfig({
        enabled: patch?.enabled !== undefined ? patch.enabled : notifyEnabled,
        channel: notifyChannel,
        ...(notifyWebhook.trim() ? { webhook_url: notifyWebhook.trim() } : {}),
        ...(notifyTgToken.trim() ? { telegram_bot_token: notifyTgToken.trim() } : {}),
        telegram_chat_id: notifyTgChat.trim(),
        console_base_url: notifyConsoleUrl.trim(),
        min_severity: notifyMinSev,
        on_finding_accepted: notifyOnFinding,
        on_intercept_pending: notifyOnIntercept,
        on_task_done: notifyOnTaskDone,
      });
      toast.success("通知推送配置已保存");
      setNotifySheetOpen(false);
      await loadAll();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const snapshots = Array.isArray(backupStatus?.snapshots)
    ? (backupStatus.snapshots as Array<{ name: string; size_bytes?: number; created_at?: string }>)
    : [];

  return (
    <div className="flex flex-1 flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("系统配置")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("空间测绘引擎、融合治理开关、告警通知、快照备份与访问令牌。点击卡片进入编辑抽屉。")}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw className={cn("mr-1.5 size-3.5", loading && "animate-spin")} />
          刷新
        </Button>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="engines">测绘引擎</TabsTrigger>
          <TabsTrigger value="fusion">挖掘与融合开关</TabsTrigger>
          <TabsTrigger value="notify">通知推送</TabsTrigger>
          <TabsTrigger value="backup">备份与清理</TabsTrigger>
          <TabsTrigger value="auth">访问令牌</TabsTrigger>
          {activeTab === "extensions" ? <TabsTrigger value="extensions">外接总览</TabsTrigger> : null}
        </TabsList>

        {/* Tab 1: 6 Cyberspace Engines — Clean Profile Cards + Sheet Drawer */}
        <TabsContent value="engines" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {ENGINE_ORDER.map((name) => {
              const info = settings?.engines?.[name];
              const isDefault = defaultEngine === name;
              const keySet = Boolean(info?.key_set);
              return (
                <Card
                  key={name}
                  role="button"
                  tabIndex={0}
                  onClick={() => openEngineSheet(name)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openEngineSheet(name);
                    }
                  }}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-colors hover:border-foreground/30",
                    isDefault && "border-amber-400/50 bg-amber-400/5",
                  )}
                >
                  <CardContent className="grid gap-2.5 px-4">
                    <div className="flex items-start gap-2">
                      <Star
                        className={cn(
                          "mt-0.5 size-4 shrink-0",
                          isDefault ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm uppercase">{info?.display_name || name}</span>
                          <Badge
                            variant="outline"
                            className={cn(
                              "ml-auto text-[11px]",
                              keySet
                                ? "border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
                                : "border-muted-foreground/40 text-muted-foreground",
                            )}
                          >
                            {keySet ? "已配置 Key" : "未配置 Key"}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">
                          {info?.base_url || "官方默认 API 端点"}
                        </code>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                      {keySet && info?.key ? <span>{info.key}</span> : <span>点击卡片填入密钥</span>}
                      <span>
                        每页 {fofaPageSize} · 上限 {fofaMaxPages} 页
                      </span>
                    </div>

                    <div className="mt-1 flex gap-2" onClick={(e) => e.stopPropagation()}>
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1"
                        disabled={isDefault}
                        onClick={() => void handleSetDefaultEngine(name)}
                      >
                        {isDefault ? "默认引擎" : "设为默认"}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={testingEngine === name}
                        onClick={() => void handleQuickTestEngine(name)}
                      >
                        {testingEngine === name ? (
                          <Loader2 className="mr-1 size-3.5 animate-spin" />
                        ) : (
                          <PlugZap className="mr-1 size-3.5" />
                        )}
                        测试
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </TabsContent>

        {/* Tab 2: Mining Concurrency Summary + 9 Instant Switches */}
        <TabsContent value="fusion" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Sliders className="size-4" /> 全局默认挖掘调度参数
                  </CardTitle>
                  <CardDescription>新建任务时默认继承以下并发度与深挖轮次上限</CardDescription>
                </div>
                <Button size="sm" variant="outline" onClick={() => setDefaultsDialogOpen(true)}>
                  <Settings2 className="mr-1.5 size-3.5" /> 调整参数
                </Button>
              </div>
            </CardHeader>
            <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">默认并发 Worker</div>
                <div className="mt-0.5 font-semibold text-xl tabular-nums">{concurrency}</div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">深挖最大轮次</div>
                <div className="mt-0.5 font-semibold text-xl tabular-nums">{deepenCap}</div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">预筛低分跳过阈值</div>
                <div className="mt-0.5 font-semibold text-xl tabular-nums">{skipThreshold}</div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">内核提示词版本</div>
                <div className="mt-0.5 font-mono font-semibold text-lg">{promptVersion}</div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">融合治理层开关（切换即时热生效）</CardTitle>
              <CardDescription>控制证据防伪闸门、越界守卫、双图溯源与实证流量录制</CardDescription>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {FUSION_SWITCH_DEFS.map((item) => (
                <div key={item.key} className="flex items-center justify-between gap-3 rounded-lg border p-3.5">
                  <div className="space-y-0.5">
                    <div className="font-medium text-xs">{item.label}</div>
                    <div className="text-[11px] text-muted-foreground">{item.desc}</div>
                  </div>
                  <Switch
                    checked={Boolean(fusionDraft?.[item.key])}
                    onCheckedChange={(v) => void handleToggleFusionSwitch(item.key, v)}
                  />
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 3: Alert Notification — Clean Status Card + Sheet Drawer */}
        <TabsContent value="notify" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <BellRing className="size-4" /> 实时告警推送通道
                  </CardTitle>
                  <CardDescription>支持飞书、钉钉、企业微信、Telegram Bot 与通用 JSON Webhook</CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="mr-2 flex items-center gap-1.5 text-xs">
                    <Switch
                      checked={notifyEnabled}
                      onCheckedChange={(v) => {
                        setNotifyEnabled(v);
                        void handleSaveNotify({ enabled: v });
                      }}
                    />
                    <span>{notifyEnabled ? "已开启" : "已关闭"}</span>
                  </label>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={testingNotify}
                    onClick={async () => {
                      setTestingNotify(true);
                      try {
                        const res = await riddleApi.testNotify({
                          enabled: notifyEnabled,
                          channel: notifyChannel,
                          telegram_chat_id: notifyTgChat,
                          console_base_url: notifyConsoleUrl,
                          min_severity: notifyMinSev,
                        });
                        if (res.ok) toast.success(`测试告警投递成功 · ${res.latency_ms ?? 0}ms`);
                        else toast.error(`发送失败：${res.error || "请先配置推送凭据"}`);
                        const hist = await riddleApi.getNotifyHistory(20);
                        setNotifyHistory(hist.items ?? []);
                      } finally {
                        setTestingNotify(false);
                      }
                    }}
                  >
                    <Send className="mr-1.5 size-3.5" /> 测试发送
                  </Button>
                  <Button size="sm" onClick={() => setNotifySheetOpen(true)}>
                    <Settings2 className="mr-1.5 size-3.5" /> 配置通道
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">当前推送渠道</div>
                <div className="mt-1 flex items-center gap-2 font-medium text-sm">
                  <span>{CHANNEL_LABELS[notifyChannel] ?? notifyChannel}</span>
                  <Badge variant="outline" className="text-[10px]">
                    {notifyChannel === "telegram"
                      ? notifyTgTokenSet
                        ? "Bot 已配置"
                        : "未配 Token"
                      : notifyWebhookSet
                        ? "Webhook 已配置"
                        : "未配 Webhook"}
                  </Badge>
                </div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">最低推送危害等级</div>
                <div className="mt-1 font-medium text-sm">{notifyMinSev} 及以上</div>
              </div>
              <div className="rounded-lg border p-3">
                <div className="text-muted-foreground text-xs">触发事件</div>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {notifyOnFinding ? <Badge variant="secondary">漏洞确认</Badge> : null}
                  {notifyOnIntercept ? <Badge variant="secondary">命令待审批</Badge> : null}
                  {notifyOnTaskDone ? <Badge variant="secondary">任务完结</Badge> : null}
                </div>
              </div>
            </CardContent>
          </Card>

          {notifyHistory.length > 0 ? (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">近期推送记录</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1.5 text-xs">
                {notifyHistory.slice(0, 8).map((item, idx) => (
                  <div key={idx} className="flex items-center justify-between rounded border px-3 py-2">
                    <div className="flex items-center gap-2">
                      <Badge variant={item.ok ? "default" : "destructive"}>{item.ok ? "成功" : "失败"}</Badge>
                      <Badge variant="outline" className="uppercase">
                        {String(item.channel ?? "")}
                      </Badge>
                      <span>{String(item.title ?? "")}</span>
                    </div>
                    <span className="text-muted-foreground">{String(item.created_at ?? "")}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          ) : null}
        </TabsContent>

        {/* Tab 4: Workdir Cleanup & SQLite Snapshot Backup */}
        <TabsContent value="backup" className="space-y-4">
          <input
            ref={restoreInputRef}
            type="file"
            accept=".tar.gz,.tgz,.gz"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (!file) return;
              if (!window.confirm(`确定使用归档「${file.name}」恢复数据库？`)) return;
              await riddleApi.restoreBackup(file, false, true);
              toast.success("已提交恢复归档");
            }}
          />

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <HardDrive className="size-4" /> 工作空间磁盘治理
                </CardTitle>
                <CardDescription>
                  当前占用 <b>{Number(workdirStats?.total_mb ?? 0).toFixed(1)} MB</b> · 任务目录数{" "}
                  <b>{Number(workdirStats?.dir_count ?? 0)}</b>
                </CardDescription>
              </CardHeader>
              <CardContent>
                <Button variant="outline" size="sm" onClick={() => setCleanupDialogOpen(true)}>
                  <Trash2 className="mr-1.5 size-3.5 text-destructive" /> 按保留天数清理历史目录
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Database className="size-4" /> 数据库快照与迁移归档
                </CardTitle>
                <CardDescription>一键创建服务端在线快照或打包导出 `.tar.gz`</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    onClick={async () => {
                      await riddleApi.createSnapshot();
                      toast.success("已生成服务端快照");
                      await loadAll();
                    }}
                  >
                    生成服务端快照
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => void riddleApi.exportBackup(false)}>
                    <Download className="mr-1.5 size-3.5" /> 导出数据库
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => void riddleApi.exportBackup(true)}>
                    导出全量工作区
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => restoreInputRef.current?.click()}>
                    <Upload className="mr-1.5 size-3.5" /> 上传恢复归档
                  </Button>
                </div>

                {snapshots.length > 0 ? (
                  <div className="divide-y rounded-lg border text-xs">
                    {snapshots.slice(0, 5).map((s) => (
                      <div key={s.name} className="flex items-center justify-between px-3 py-1.5">
                        <span className="font-mono">{s.name}</span>
                        <Button variant="ghost" size="sm" onClick={() => void riddleApi.downloadSnapshot(s.name)}>
                          下载
                        </Button>
                      </div>
                    ))}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 5: Tri-Role Access Tokens — Clean Cards + Rotation Dialog */}
        <TabsContent value="auth" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {(
              [
                {
                  key: "full_token" as const,
                  title: "全权限令牌",
                  code: "full_token",
                  desc: "允许新建任务、修改配置、审批命令与导出全量证据",
                  set: Boolean(settings?.auth?.full_token_set),
                },
                {
                  key: "read_token" as const,
                  title: "只读审核令牌",
                  code: "read_token",
                  desc: "允许查看任务、漏洞证据与流量回放，禁止执行写操作",
                  set: Boolean(settings?.auth?.read_token_set),
                },
                {
                  key: "observer_token" as const,
                  title: "观摩脱敏令牌",
                  code: "observer_token",
                  desc: "面向大屏与观摩演示，自动脱敏凭据与敏感载荷细节",
                  set: Boolean(settings?.auth?.observer_token_set),
                },
              ]
            ).map((tk) => (
              <Card key={tk.key}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardTitle className="flex items-center gap-2 text-sm">
                      <Shield className="size-4 text-muted-foreground" /> {tk.title}
                    </CardTitle>
                    <Badge variant={tk.set ? "default" : "secondary"}>{tk.set ? "已启用" : "未设置"}</Badge>
                  </div>
                  <code className="font-mono text-muted-foreground text-xs">{tk.code}</code>
                </CardHeader>
                <CardContent className="space-y-3">
                  <p className="text-muted-foreground text-xs leading-relaxed">{tk.desc}</p>
                  <Button
                    size="sm"
                    variant="outline"
                    className="w-full"
                    onClick={() => {
                      setRotatingTokenRole(tk.key);
                      setTokenInput("");
                    }}
                  >
                    <KeyRound className="mr-1.5 size-3.5" /> {tk.set ? "轮换令牌" : "设置令牌"}
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Deep-link Compatibility Tab */}
        <TabsContent value="extensions">
          <ExtensionsConfigTab />
        </TabsContent>
      </Tabs>

      {/* Sheet 1: Engine Configuration Drawer */}
      <Sheet open={Boolean(editingEngine)} onOpenChange={(o) => !o && setEditingEngine(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle className="uppercase">
              编辑 {editingEngine ? settings?.engines?.[editingEngine]?.display_name || editingEngine : ""}
            </SheetTitle>
            <SheetDescription>密钥加密存储，留空保存则保留当前已配置的 API Key。</SheetDescription>
          </SheetHeader>
          {editingEngine ? (
            <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
              <div className="grid gap-1.5">
                <Label className="text-xs">
                  API Key / Token
                  {settings?.engines?.[editingEngine]?.key_set
                    ? `（当前已配置 ${settings.engines[editingEngine].key}）`
                    : ""}
                </Label>
                <Input
                  type="password"
                  placeholder={settings?.engines?.[editingEngine]?.key_set ? "留空保持不变" : "粘贴引擎 API Key"}
                  value={engKeyInput}
                  onChange={(e) => setEngKeyInput(e.target.value)}
                />
              </div>

              <div className="grid gap-1.5">
                <Label className="text-xs">自定义 Base URL（可选，留空用官方端点）</Label>
                <Input
                  className="font-mono text-xs"
                  placeholder="https://..."
                  value={engBaseUrlInput}
                  onChange={(e) => setEngBaseUrlInput(e.target.value)}
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label className="text-xs">每页资产数</Label>
                  <Input
                    type="number"
                    value={fofaPageSize}
                    onChange={(e) => setFofaPageSize(Number(e.target.value) || 100)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label className="text-xs">最大拉取页数</Label>
                  <Input
                    type="number"
                    value={fofaMaxPages}
                    onChange={(e) => setFofaMaxPages(Number(e.target.value) || 20)}
                  />
                </div>
              </div>

              <div className="flex gap-2 pt-2">
                <Button
                  variant="outline"
                  disabled={testingEngine === editingEngine}
                  onClick={() => void handleQuickTestEngine(editingEngine, engKeyInput.trim(), engBaseUrlInput.trim())}
                >
                  <PlugZap className="mr-1.5 size-4" /> 测试连通
                </Button>
                <Button disabled={saving} onClick={() => void handleSaveSingleEngine()}>
                  <Save className="mr-1.5 size-4" /> 保存配置
                </Button>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>

      {/* Sheet 2: Notification Channel Drawer */}
      <Sheet open={notifySheetOpen} onOpenChange={setNotifySheetOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>配置告警推送通道</SheetTitle>
            <SheetDescription>出网 Webhook 强制经过安全地址校验；密钥留空保持不变。</SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
            <div className="grid gap-1.5">
              <Label className="text-xs">通知渠道</Label>
              <Select value={notifyChannel} onValueChange={setNotifyChannel}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="feishu">飞书机器人 (Feishu)</SelectItem>
                  <SelectItem value="dingtalk">钉钉机器人 (DingTalk)</SelectItem>
                  <SelectItem value="wecom">企业微信 (WeCom)</SelectItem>
                  <SelectItem value="telegram">Telegram Bot</SelectItem>
                  <SelectItem value="webhook">通用 JSON Webhook</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {notifyChannel === "telegram" ? (
              <>
                <div className="grid gap-1.5">
                  <Label className="text-xs">Telegram Bot Token</Label>
                  <Input
                    type="password"
                    placeholder={notifyTgTokenSet ? "留空保持不变" : "123456:ABC-..."}
                    value={notifyTgToken}
                    onChange={(e) => setNotifyTgToken(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label className="text-xs">Chat ID</Label>
                  <Input
                    className="font-mono text-xs"
                    placeholder="-1001234567890"
                    value={notifyTgChat}
                    onChange={(e) => setNotifyTgChat(e.target.value)}
                  />
                </div>
              </>
            ) : (
              <div className="grid gap-1.5">
                <Label className="text-xs">Webhook URL</Label>
                <Input
                  type="password"
                  placeholder={notifyWebhookSet ? "留空保持已存 Webhook 不变" : "https://open.feishu.cn/..."}
                  value={notifyWebhook}
                  onChange={(e) => setNotifyWebhook(e.target.value)}
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-1.5">
                <Label className="text-xs">最低危害等级</Label>
                <Select value={notifyMinSev} onValueChange={setNotifyMinSev}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="严重">仅严重</SelectItem>
                    <SelectItem value="高危">高危及以上</SelectItem>
                    <SelectItem value="中危">中危及以上</SelectItem>
                    <SelectItem value="低危">全部等级</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">控制台基地址</Label>
                <Input
                  className="font-mono text-xs"
                  placeholder="http://127.0.0.1:18800"
                  value={notifyConsoleUrl}
                  onChange={(e) => setNotifyConsoleUrl(e.target.value)}
                />
              </div>
            </div>

            <div className="grid gap-2">
              <Label className="text-xs">推送事件</Label>
              <label className="flex items-center justify-between rounded-lg border p-2.5 text-xs">
                <span>AI 复核确认有效漏洞</span>
                <Switch checked={notifyOnFinding} onCheckedChange={setNotifyOnFinding} />
              </label>
              <label className="flex items-center justify-between rounded-lg border p-2.5 text-xs">
                <span>高危命令等待人工审批</span>
                <Switch checked={notifyOnIntercept} onCheckedChange={setNotifyOnIntercept} />
              </label>
              <label className="flex items-center justify-between rounded-lg border p-2.5 text-xs">
                <span>任务完成或异常熔断</span>
                <Switch checked={notifyOnTaskDone} onCheckedChange={setNotifyOnTaskDone} />
              </label>
            </div>

            <div className="pt-2">
              <Button disabled={saving} onClick={() => void handleSaveNotify()}>
                <Save className="mr-1.5 size-4" /> 保存配置
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* Dialog 1: Global Mining Concurrency Defaults */}
      <Dialog open={defaultsDialogOpen} onOpenChange={setDefaultsDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>调整全局默认挖掘参数</DialogTitle>
            <DialogDescription>新建任务时默认采用以下并发与轮次阈值。</DialogDescription>
          </DialogHeader>
          <div className="grid grid-cols-2 gap-3 py-2">
            <div className="grid gap-1.5">
              <Label className="text-xs">默认并发数</Label>
              <Input type="number" value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value) || 3)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">深挖最大轮次</Label>
              <Input type="number" value={deepenCap} onChange={(e) => setDeepenCap(Number(e.target.value) || 2)} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">低分跳过阈值</Label>
              <Input type="number" value={skipThreshold} onChange={(e) => setSkipThreshold(Number(e.target.value))} />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">提示词版本</Label>
              <Input value={promptVersion} onChange={(e) => setPromptVersion(e.target.value)} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDefaultsDialogOpen(false)}>
              取消
            </Button>
            <Button disabled={saving} onClick={() => void handleSaveDefaults()}>
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog 2: Workdir Cleanup */}
      <Dialog open={cleanupDialogOpen} onOpenChange={setCleanupDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>清理过期任务工作目录</DialogTitle>
            <DialogDescription>仅清理已结束且超过保留天数的临时解包/流量缓存目录。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-1.5 py-2">
            <Label className="text-xs">保留最近天数</Label>
            <Input
              type="number"
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value) || 0)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCleanupDialogOpen(false)}>
              取消
            </Button>
            <Button
              variant="destructive"
              onClick={async () => {
                const res = await riddleApi.cleanupWorkdir(retentionDays, false);
                toast.success(
                  `已移除 ${Number(res.removed_count ?? 0)} 个过期目录，释放 ${Number(res.reclaimed_mb ?? 0).toFixed(1)} MB`,
                );
                setCleanupDialogOpen(false);
                await loadAll();
              }}
            >
              立即清理
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog 3: Token Rotation */}
      <Dialog open={Boolean(rotatingTokenRole)} onOpenChange={(o) => !o && setRotatingTokenRole(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>设置 / 轮换 {rotatingTokenRole}</DialogTitle>
            <DialogDescription>输入新令牌并保存后立即生效。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-1.5 py-2">
            <Label className="text-xs">新令牌内容</Label>
            <Input
              type="password"
              placeholder="输入至少 12 位高强度随机令牌…"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRotatingTokenRole(null)}>
              取消
            </Button>
            <Button
              disabled={saving || !tokenInput.trim()}
              onClick={async () => {
                if (!rotatingTokenRole || !tokenInput.trim()) return;
                setSaving(true);
                try {
                  await riddleApi.putSettings({ auth: { [rotatingTokenRole]: tokenInput.trim() } });
                  toast.success("访问令牌已更新");
                  setRotatingTokenRole(null);
                  setTokenInput("");
                  await loadAll();
                } finally {
                  setSaving(false);
                }
              }}
            >
              保存令牌
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
