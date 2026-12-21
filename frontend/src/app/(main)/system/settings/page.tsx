"use client";

import * as React from "react";
import {
  BellRing,
  HardDrive,
  KeyRound,
  Loader2,
  PlugZap,
  Radar,
  RefreshCw,
  Save,
  Shield,
  Sliders,
  Star,
} from "lucide-react";
import { toast } from "sonner";

import { WorkspacePage } from "@/components/riddle-ui";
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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { type FusionConfigState, type RiddleSettingsResponse, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const ENGINE_ORDER = ["fofa", "quake", "hunter", "zoomeye", "shodan", "censys"];

const NAV_SECTIONS = [
  { id: "engines", label: "测绘引擎密钥", icon: Radar },
  { id: "fusion", label: "默认参数与开关", icon: Sliders },
  { id: "notify", label: "通知与告警", icon: BellRing },
  { id: "backup", label: "备份与清理", icon: HardDrive },
  { id: "auth", label: "访问令牌", icon: KeyRound },
] as const;

type SectionId = (typeof NAV_SECTIONS)[number]["id"];

const FUSION_SWITCH_DEFS: Array<{ key: keyof FusionConfigState; label: string; desc: string }> = [
  { key: "evidence_gate_hard", label: "证据硬闸门", desc: "未达 L2–L4 机械凭据不自动通过" },
  { key: "scope_guard_hard", label: "范围硬守卫", desc: "非授权域外目标禁止写入报告" },
  { key: "goal_gate_enabled", label: "目标验收闸门", desc: "启用可核验目标与诚实终态" },
  { key: "skill_index_enabled", label: "技能渐进注入", desc: "自动注入授权技能目录" },
  { key: "intel_sync_enabled", label: "CVE 时间流同步", desc: "同步 NVD / KEV 并自动反查" },
  { key: "traffic_enabled", label: "实证流量留痕", desc: "逐请求写入 JSONL 证据链" },
  { key: "graphs_enabled", label: "双图血缘溯源", desc: "资产图 × 探索图关联" },
  { key: "report_enabled", label: "公文级报告导出", desc: "导出含封面目录的 .docx 报告" },
];

export default function SettingsStudioPage() {
  const [section, setSection] = React.useState<SectionId>("engines");
  const [settings, setSettings] = React.useState<RiddleSettingsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const [defaultEngine, setDefaultEngine] = React.useState("fofa");
  const [fofaMaxPages, setFofaMaxPages] = React.useState(20);
  const [fofaPageSize, setFofaPageSize] = React.useState(100);
  const [editingEngine, setEditingEngine] = React.useState<string | null>(null);
  const [engKeyInput, setEngKeyInput] = React.useState("");
  const [engBaseUrlInput, setEngBaseUrlInput] = React.useState("");
  const [testingEngine, setTestingEngine] = React.useState<string | null>(null);

  const [concurrency, setConcurrency] = React.useState(3);
  const [deepenCap, setDeepenCap] = React.useState(2);
  const [fusionDraft, setFusionDraft] = React.useState<FusionConfigState | null>(null);

  const [notifyEnabled, setNotifyEnabled] = React.useState(false);
  const [notifyChannel, setNotifyChannel] = React.useState("feishu");
  const [notifyWebhook, setNotifyWebhook] = React.useState("");
  const [notifyWebhookSet, setNotifyWebhookSet] = React.useState(false);
  const [notifyTgToken, setNotifyTgToken] = React.useState("");
  const [notifyTgTokenSet, setNotifyTgTokenSet] = React.useState(false);
  const [notifyTgChat, setNotifyTgChat] = React.useState("");
  const [notifyMinSev, setNotifyMinSev] = React.useState("高危");

  const [workdirStats, setWorkdirStats] = React.useState<Record<string, unknown> | null>(null);
  const [backupStatus, setBackupStatus] = React.useState<Record<string, unknown> | null>(null);
  const [retentionDays, setRetentionDays] = React.useState(7);

  const [rotatingTokenRole, setRotatingTokenRole] = React.useState<"full_token" | "read_token" | "observer_token" | null>(null);
  const [tokenInput, setTokenInput] = React.useState("");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, wRes, bRes, nRes] = await Promise.allSettled([
        riddleApi.getSettings(),
        riddleApi.getWorkdirStats(),
        riddleApi.getBackupStatus(),
        riddleApi.getNotifyConfig(),
      ]);
      if (sRes.status === "fulfilled") {
        const s = sRes.value;
        setSettings(s);
        setFofaMaxPages(s.fofa?.max_pages ?? 20);
        setFofaPageSize(s.fofa?.page_size ?? 100);
        setDefaultEngine(s.defaults?.engine ?? "fofa");
        setConcurrency(s.defaults?.concurrency ?? 3);
        setDeepenCap(s.defaults?.deepen_cap ?? 2);
        setFusionDraft(s.defaults?.fusion ?? null);
      }
      if (wRes.status === "fulfilled") setWorkdirStats(wRes.value);
      if (bRes.status === "fulfilled") setBackupStatus(bRes.value);
      if (nRes.status === "fulfilled") {
        const nc = nRes.value.config;
        setNotifyEnabled(Boolean(nc.enabled));
        setNotifyChannel(nc.channel || "feishu");
        setNotifyWebhookSet(Boolean(nc.webhook_url_set));
        setNotifyTgTokenSet(Boolean(nc.telegram_bot_token_set));
        setNotifyTgChat(nc.telegram_chat_id || "");
        setNotifyMinSev(nc.min_severity || "高危");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const snapshots = Array.isArray(backupStatus?.snapshots)
    ? (backupStatus.snapshots as Array<{ name: string; size_bytes?: number }>)
    : [];

  return (
    <WorkspacePage
      title="系统设置"
      description="集中管理测绘引擎密钥、默认参数、告警通知、备份维护与访问令牌。"
      actions={
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw className={cn("mr-1.5 size-3.5", loading && "animate-spin")} /> 刷新
        </Button>
      }
    >
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[210px_minmax(0,1fr)]">
        {/* Linear/Vercel-style Left Section Nav */}
        <nav className="flex flex-row gap-1 overflow-x-auto lg:flex-col">
          {NAV_SECTIONS.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={cn(
                  "flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-medium transition-colors",
                  active ? "bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
                )}
              >
                <item.icon className="size-3.5 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Main Settings Panel */}
        <div className="min-w-0 space-y-5">
          {section === "engines" ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {ENGINE_ORDER.map((name) => {
                const info = settings?.engines?.[name];
                const isDefault = defaultEngine === name;
                const keySet = Boolean(info?.key_set);
                return (
                  <div
                    key={name}
                    role="button"
                    tabIndex={0}
                    onClick={() => {
                      setEditingEngine(name);
                      setEngKeyInput("");
                      setEngBaseUrlInput(info?.base_url ?? "");
                    }}
                    className={cn(
                      "flex cursor-pointer flex-col justify-between gap-3 rounded-xl border bg-card p-4 transition-all hover:border-primary/40",
                      isDefault ? "border-primary/45 bg-primary/4" : "border-border/80",
                    )}
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <Star className={cn("size-3.5", isDefault ? "fill-amber-400 text-amber-400" : "text-muted-foreground")} />
                        <span className="font-semibold text-sm uppercase">{info?.display_name || name}</span>
                        <Badge variant={keySet ? "default" : "outline"} className="ml-auto text-[10px]">
                          {keySet ? "已配" : "未配"}
                        </Badge>
                      </div>
                      <div className="truncate font-mono text-[11px] text-muted-foreground">
                        {info?.base_url || "官方默认端点"}
                      </div>
                    </div>
                    <div className="flex gap-2" onClick={(e) => e.stopPropagation()}>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 flex-1 text-xs"
                        disabled={isDefault}
                        onClick={async () => {
                          setDefaultEngine(name);
                          await riddleApi.putSettings({ defaults: { engine: name } });
                          toast.success(`默认引擎已设为 ${name.toUpperCase()}`);
                        }}
                      >
                        {isDefault ? "默认" : "设为默认"}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        className="h-7 text-xs"
                        disabled={testingEngine === name}
                        onClick={async () => {
                          setTestingEngine(name);
                          try {
                            const res = await riddleApi.testEngine(name);
                            if (res.ok) toast.success(`${name.toUpperCase()} 连通正常 (${res.latency_ms ?? 0}ms)`);
                            else toast.error(res.error || "连接失败");
                          } finally {
                            setTestingEngine(null);
                          }
                        }}
                      >
                        {testingEngine === name ? <Loader2 className="size-3 animate-spin" /> : "测试"}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}

          {section === "fusion" ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-end gap-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
                <div className="w-36 space-y-1">
                  <Label className="text-xs">默认并发数</Label>
                  <Input type="number" className="h-8 text-xs" value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value) || 3)} />
                </div>
                <div className="w-36 space-y-1">
                  <Label className="text-xs">深挖最大轮次</Label>
                  <Input type="number" className="h-8 text-xs" value={deepenCap} onChange={(e) => setDeepenCap(Number(e.target.value) || 2)} />
                </div>
                <Button
                  size="sm"
                  className="h-8"
                  onClick={async () => {
                    await riddleApi.putSettings({ defaults: { concurrency, deepen_cap: deepenCap } });
                    toast.success("已保存默认参数");
                  }}
                >
                  <Save className="mr-1.5 size-3.5" /> 保存参数
                </Button>
              </div>

              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                {FUSION_SWITCH_DEFS.map((sw) => (
                  <div key={sw.key} className="flex items-center justify-between gap-3 rounded-xl border border-border/80 bg-card p-4">
                    <div className="min-w-0">
                      <div className="font-medium text-xs">{sw.label}</div>
                      <div className="truncate text-[11px] text-muted-foreground">{sw.desc}</div>
                    </div>
                    <Switch
                      checked={Boolean(fusionDraft?.[sw.key])}
                      onCheckedChange={async (v) => {
                        if (!fusionDraft) return;
                        const next = { ...fusionDraft, [sw.key]: v };
                        setFusionDraft(next);
                        await riddleApi.putFusionConfig(next);
                        toast.success("已热更新开关");
                      }}
                    />
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {section === "notify" ? (
            <div className="space-y-4 rounded-xl border border-border/80 bg-card p-5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sm">告警推送通道</span>
                <Switch checked={notifyEnabled} onCheckedChange={setNotifyEnabled} />
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="space-y-1">
                  <Label className="text-xs">通知渠道</Label>
                  <Select value={notifyChannel} onValueChange={setNotifyChannel}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="feishu">飞书机器人</SelectItem>
                      <SelectItem value="dingtalk">钉钉机器人</SelectItem>
                      <SelectItem value="wecom">企业微信</SelectItem>
                      <SelectItem value="telegram">Telegram Bot</SelectItem>
                      <SelectItem value="webhook">通用 Webhook</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">最低告警等级</Label>
                  <Select value={notifyMinSev} onValueChange={setNotifyMinSev}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="严重">仅严重</SelectItem>
                      <SelectItem value="高危">高危及以上</SelectItem>
                      <SelectItem value="中危">中危及以上</SelectItem>
                      <SelectItem value="低危">全部等级</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              {notifyChannel === "telegram" ? (
                <div className="grid gap-3 md:grid-cols-2">
                  <Input type="password" placeholder={notifyTgTokenSet ? "留空保持 Token 不变" : "Bot Token"} value={notifyTgToken} onChange={(e) => setNotifyTgToken(e.target.value)} />
                  <Input placeholder="Chat ID" value={notifyTgChat} onChange={(e) => setNotifyTgChat(e.target.value)} />
                </div>
              ) : (
                <Input type="password" placeholder={notifyWebhookSet ? "留空保持 Webhook 不变" : "https://open.feishu.cn/..."} value={notifyWebhook} onChange={(e) => setNotifyWebhook(e.target.value)} />
              )}
              <Button
                size="sm"
                disabled={saving}
                onClick={async () => {
                  setSaving(true);
                  try {
                    await riddleApi.putNotifyConfig({
                      enabled: notifyEnabled,
                      channel: notifyChannel,
                      ...(notifyWebhook.trim() ? { webhook_url: notifyWebhook.trim() } : {}),
                      ...(notifyTgToken.trim() ? { telegram_bot_token: notifyTgToken.trim() } : {}),
                      telegram_chat_id: notifyTgChat.trim(),
                      min_severity: notifyMinSev,
                    });
                    toast.success("已保存通知配置");
                    await loadAll();
                  } finally {
                    setSaving(false);
                  }
                }}
              >
                <Save className="mr-1.5 size-3.5" /> 保存通知设置
              </Button>
            </div>
          ) : null}

          {section === "backup" ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
                <div>
                  <div className="font-semibold text-sm">工作目录清理</div>
                  <div className="text-muted-foreground">
                    目录占用：{String(workdirStats?.total_mb ?? 0)} MB · 保留最近 {retentionDays} 天
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Input type="number" className="h-8 w-20 text-xs" value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value) || 0)} />
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={async () => {
                      const res = await riddleApi.cleanupWorkdir(retentionDays, false);
                      toast.success(`已清理 ${Number(res.removed_count ?? 0)} 个目录`);
                      await loadAll();
                    }}
                  >
                    立即清理
                  </Button>
                </div>
              </div>

              <div className="space-y-2 rounded-xl border border-border/80 bg-card p-5 text-xs">
                <div className="font-semibold text-sm">数据库快照（{snapshots.length}）</div>
                {snapshots.length === 0 ? (
                  <p className="text-muted-foreground">暂无快照记录</p>
                ) : (
                  snapshots.map((snap) => (
                    <div key={snap.name} className="flex items-center justify-between rounded-lg border bg-muted/15 px-3 py-2 font-mono">
                      <span>{snap.name}</span>
                      <span className="text-muted-foreground">{snap.size_bytes ? `${(snap.size_bytes / 1024 / 1024).toFixed(1)} MB` : "—"}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          ) : null}

          {section === "auth" ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {[
                { key: "full_token" as const, title: "全权限令牌", desc: "任务管理、审批与配置写入", set: Boolean(settings?.auth?.full_token_set) },
                { key: "read_token" as const, title: "只读审核令牌", desc: "查看任务、漏洞与流量回放", set: Boolean(settings?.auth?.read_token_set) },
                { key: "observer_token" as const, title: "观摩脱敏令牌", desc: "自动脱敏凭据与载荷细节", set: Boolean(settings?.auth?.observer_token_set) },
              ].map((tk) => (
                <div key={tk.key} className="flex flex-col justify-between gap-3 rounded-xl border border-border/80 bg-card p-4 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 font-semibold">
                        <Shield className="size-3.5 text-primary" /> {tk.title}
                      </span>
                      <Badge variant={tk.set ? "default" : "secondary"} className="text-[10px]">
                        {tk.set ? "已启用" : "未设置"}
                      </Badge>
                    </div>
                    <p className="text-muted-foreground">{tk.desc}</p>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 w-full text-xs"
                    onClick={() => {
                      setRotatingTokenRole(tk.key);
                      setTokenInput("");
                    }}
                  >
                    <KeyRound className="mr-1 size-3" /> {tk.set ? "轮换令牌" : "设置令牌"}
                  </Button>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      </div>

      {/* Engine Edit Sheet */}
      <Sheet open={Boolean(editingEngine)} onOpenChange={(o) => !o && setEditingEngine(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-4 sm:max-w-md">
          <SheetHeader>
            <SheetTitle className="uppercase">{editingEngine || ""}</SheetTitle>
            <SheetDescription>留空密钥则保持现有配置不变。</SheetDescription>
          </SheetHeader>
          {editingEngine ? (
            <div className="space-y-3 text-xs">
              <div className="space-y-1">
                <Label className="text-xs">API Key / Token</Label>
                <Input type="password" value={engKeyInput} onChange={(e) => setEngKeyInput(e.target.value)} placeholder="留空保持不变" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">自定义 Base URL</Label>
                <Input className="font-mono text-xs" value={engBaseUrlInput} onChange={(e) => setEngBaseUrlInput(e.target.value)} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <Label className="text-xs">每页条数</Label>
                  <Input type="number" value={fofaPageSize} onChange={(e) => setFofaPageSize(Number(e.target.value) || 100)} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">最大页数</Label>
                  <Input type="number" value={fofaMaxPages} onChange={(e) => setFofaMaxPages(Number(e.target.value) || 20)} />
                </div>
              </div>
              <div className="flex gap-2 pt-2">
                <Button
                  variant="outline"
                  disabled={testingEngine === editingEngine}
                  onClick={async () => {
                    setTestingEngine(editingEngine);
                    try {
                      const res = await riddleApi.testEngine(editingEngine, engKeyInput.trim() || undefined, engBaseUrlInput.trim() || undefined);
                      if (res.ok) toast.success(`连通正常 (${res.latency_ms ?? 0}ms)`);
                      else toast.error(res.error || "连接失败");
                    } finally {
                      setTestingEngine(null);
                    }
                  }}
                >
                  <PlugZap className="mr-1.5 size-3.5" /> 测试
                </Button>
                <Button
                  disabled={saving}
                  onClick={async () => {
                    setSaving(true);
                    try {
                      const entry: { key?: string; base_url?: string } = { base_url: engBaseUrlInput.trim() };
                      if (engKeyInput.trim()) entry.key = engKeyInput.trim();
                      await riddleApi.putSettings({
                        engines: { [editingEngine]: entry },
                        fofa: { max_pages: fofaMaxPages, page_size: fofaPageSize },
                      });
                      toast.success("已保存");
                      setEditingEngine(null);
                      await loadAll();
                    } finally {
                      setSaving(false);
                    }
                  }}
                >
                  <Save className="mr-1.5 size-3.5" /> 保存
                </Button>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>

      <Dialog open={Boolean(rotatingTokenRole)} onOpenChange={(o) => !o && setRotatingTokenRole(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>轮换 {rotatingTokenRole}</DialogTitle>
            <DialogDescription>输入新令牌后立即生效。</DialogDescription>
          </DialogHeader>
          <Input type="password" value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} placeholder="至少 12 位随机令牌" />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRotatingTokenRole(null)}>取消</Button>
            <Button
              disabled={saving || !tokenInput.trim()}
              onClick={async () => {
                if (!rotatingTokenRole || !tokenInput.trim()) return;
                await riddleApi.putSettings({ auth: { [rotatingTokenRole]: tokenInput.trim() } });
                toast.success("令牌已更新");
                setRotatingTokenRole(null);
                await loadAll();
              }}
            >
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
