"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  AppWindow,
  BookmarkPlus,
  Bot,
  Building2,
  Check,
  ChevronRight,
  Code2,
  Cpu,
  Crosshair,
  FileArchive,
  Flag,
  Globe,
  GraduationCap,
  KeyRound,
  Layers,
  ListChecks,
  Loader2,
  Paperclip,
  Plus,
  Radar,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Target,
  Trash2,
  Wand2,
  Wrench,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  type AuthBindingInput,
  type CreateTaskCredentialInput,
  type CustomToolItem,
  type ParseAuthBatchResult,
  type ParseForbiddenOpsResult,
  type ParseQueryResult,
  type ParseTargetsResult,
  type ProgramProfile,
  type RiddleSettingsResponse,
  type RiddleTask,
  type StagedTaskAttachmentItem,
  type TaskCategory,
  type TaskTemplateItem,
  type TrackMode,
  riddleApi,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

type SrcMode = "edusrc" | "enterprise";
type TargetSourceMode = "fofa" | "manual" | "both" | "site";

interface EditableGoal {
  id: string;
  title: string;
  criteria: string;
  kind?: string;
  match?: string[];
}

interface InlineVaultRole {
  id: string;
  role_name: string;
  auth_kind: "json" | "form" | "cookie" | "bearer";
  login_url: string;
  username: string;
  password: string;
  totp_secret: string;
  cookies_or_token: string;
}

interface CreateTaskDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (task: RiddleTask) => void | Promise<void>;
  editTask?: RiddleTask | null;
  existingTasks?: RiddleTask[];
}

const CATEGORY_CARDS: Array<{
  id: TaskCategory;
  title: string;
  summary: string;
  accept: string;
  agentFlow: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: "web_src",
    title: "Web / API",
    summary: "站点、API 接口与源码挖掘",
    accept: ".zip,.json,.map,.png,.jpg,.jpeg,.webp,.txt,.yaml,.yml",
    agentFlow: "搜集智能体 / 规划智能体 → 多渗透验证智能体并发测试 → 复核智能体验证",
    icon: Globe,
  },
  {
    id: "mobile_app",
    title: "移动 APP",
    summary: "上传 .apk 自动逆向入队并挖掘",
    accept: ".apk,.zip",
    agentFlow: "逆向智能体解包提取服务端域名与 API 自动入队 → 规划与验证智能体全自动测试",
    icon: Smartphone,
  },
  {
    id: "miniprogram",
    title: "微信小程序",
    summary: "上传 .wxapkg 自动解包入队并挖掘",
    accept: ".wxapkg,.zip",
    agentFlow: "逆向智能体解包还原路由/云函数/API 自动入队 → 规划与验证智能体全自动测试",
    icon: AppWindow,
  },
  {
    id: "firmware_device",
    title: "固件与网络设备",
    summary: "上传固件自动逆向测绘，确认后验证",
    accept: ".bin,.img,.trx,.chk,.fw,.rom,.squashfs,.cpio,.tar,.gz,.tgz,.zip,.cfg,.conf",
    agentFlow: "逆向智能体提取指纹与汇点 → 测绘智能体检索公网设备汇报 → 确认范围后继续复现验证",
    icon: Cpu,
  },
];

const VULN_DIRECTION_PRESETS = [
  "SQL注入",
  "RCE",
  "未授权访问",
  "文件上传",
  "任意文件读取",
  "逻辑越权",
  "信息泄露",
  "SSRF/XXE",
  "认证绕过/弱口令",
  "反序列化",
];

const GUARD_OP_DEFS = [
  { id: "db_dump", label: "脱库/拖库/删库", hint: "拦截 sqlmap --dump / DROP" },
  { id: "db_delete", label: "删除数据", hint: "拦截 DELETE / rm -rf" },
  { id: "db_write", label: "写入/篡改数据", hint: "拦截 INSERT / UPDATE" },
  { id: "cache_clear", label: "清缓存", hint: "拦截 FLUSHALL / 清缓存" },
  { id: "cred_change", label: "改密/重置凭证", hint: "拦截改密/重置口令" },
  { id: "brute_force", label: "爆破/暴力破解", hint: "拦截 hydra / 大字典" },
  { id: "dos", label: "压测/DoS/轰炸", hint: "拦截压测与短信轰炸" },
  { id: "webshell", label: "落 webshell/后门", hint: "拦截木马与计划任务持久化" },
];

const DEFAULT_GUARD_OPS = ["db_dump", "db_delete", "dos", "webshell"];

const ENGINES = [
  { id: "fofa", label: "FOFA" },
  { id: "quake", label: "Quake" },
  { id: "hunter", label: "Hunter" },
  { id: "zoomeye", label: "ZoomEye" },
  { id: "shodan", label: "Shodan" },
  { id: "censys", label: "Censys" },
];

const QUERY_TEMPLATES: Record<SrcMode, Array<{ label: string; query: string }>> = {
  edusrc: [
    { label: "高校统一身份认证", query: 'domain="edu.cn" && title="统一身份认证"' },
    { label: "高校教务/选课系统", query: 'domain="edu.cn" && (title="教务" || body="正方教务")' },
    { label: "高校 OA / 门户", query: 'domain="edu.cn" && (title="办公" || title="OA")' },
    { label: "高校 WebVPN / SSLVPN", query: 'domain="edu.cn" && (title="WebVPN" || title="VPN")' },
  ],
  enterprise: [
    { label: "Swagger / API 文档", query: 'title="Swagger UI" || body="/v2/api-docs"' },
    { label: "Spring Boot Actuator", query: 'body="actuator" && status_code="200"' },
    { label: "企业管理后台", query: 'title="管理后台" && status_code="200"' },
    { label: "泛微 / 致远 OA", query: 'app="泛微-协同办公OA" || app="致远互联-OA"' },
  ],
};

const SOURCE_OPTIONS: Array<{
  id: TargetSourceMode;
  title: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "fofa", title: "空间测绘", desc: "按语法自动检索资产", icon: Radar },
  { id: "manual", title: "目标清单", desc: "粘贴域名 / IP / URL", icon: ListChecks },
  { id: "both", title: "测绘 + 清单", desc: "双源合并去重入队", icon: Layers },
  { id: "site", title: "单站多角色深挖", desc: "协同深挖单个站点", icon: Crosshair },
];

function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

function makeDraftId(): string {
  return `draft_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function makeEmptyRole(roleName = "user_a"): InlineVaultRole {
  return {
    id: `role_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    role_name: roleName,
    auth_kind: "json",
    login_url: "",
    username: "",
    password: "",
    totp_secret: "",
    cookies_or_token: "",
  };
}

export function CreateTaskDialog({
  open,
  onOpenChange,
  onCreated,
  editTask,
}: CreateTaskDialogProps) {
  const router = useRouter();
  const isEdit = Boolean(editTask);
  const [settings, setSettings] = React.useState<RiddleSettingsResponse | null>(null);
  const [creating, setCreating] = React.useState(false);

  const [templates, setTemplates] = React.useState<TaskTemplateItem[]>([]);
  const [selectedTemplateId, setSelectedTemplateId] = React.useState<string>("none");
  const [savingTemplate, setSavingTemplate] = React.useState(false);
  const [customTools, setCustomTools] = React.useState<CustomToolItem[]>([]);

  // 4 Categories & Core Mode
  const [taskCategory, setTaskCategory] = React.useState<TaskCategory>("web_src");
  const [name, setName] = React.useState("");
  const [taskBrief, setTaskBrief] = React.useState("");
  const [srcType, setSrcType] = React.useState<SrcMode>("enterprise");
  const [trackMode, setTrackMode] = React.useState<TrackMode>("hybrid");

  // Draft Attachment Staging (deferred to Reverse Agent on task start!)
  const draftIdRef = React.useRef<string>(makeDraftId());
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const [uploadingFiles, setUploadingFiles] = React.useState(false);
  const [attachments, setAttachments] = React.useState<StagedTaskAttachmentItem[]>([]);

  // Web / API only: Asset Sources
  const [targetSource, setTargetSource] = React.useState<TargetSourceMode>("fofa");
  const [engine, setEngine] = React.useState("fofa");
  const [fofaQuery, setFofaQuery] = React.useState("");
  const [maxPages, setMaxPages] = React.useState(20);
  const [pageSize, setPageSize] = React.useState(100);
  const [manualText, setManualText] = React.useState("");
  const [skipSiteRecon, setSkipSiteRecon] = React.useState(false);

  // Live parser states (only used when Web / API inputs are shown)
  const [queryParsed, setQueryParsed] = React.useState<ParseQueryResult | null>(null);
  const [targetsParsed, setTargetsParsed] = React.useState<ParseTargetsResult | null>(null);

  // Credentials & Advanced Settings
  const [selectedVulns, setSelectedVulns] = React.useState<string[]>([]);
  const [selectedCustomToolNames, setSelectedCustomToolNames] = React.useState<string[]>([]);
  const [enableVaultCreds, setEnableVaultCreds] = React.useState(false);
  const [vaultRoles, setVaultRoles] = React.useState<InlineVaultRole[]>([makeEmptyRole("user_a")]);
  const [batchAuthOpen, setBatchAuthOpen] = React.useState(false);
  const [authText, setAuthText] = React.useState("");
  const [authParsed, setAuthParsed] = React.useState<ParseAuthBatchResult | null>(null);

  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [concurrency, setConcurrency] = React.useState(3);
  const [deepenCap, setDeepenCap] = React.useState(3);
  const [maxTaskTokens, setMaxTaskTokens] = React.useState(0);
  const [maxTaskUsd, setMaxTaskUsd] = React.useState(0);
  const [economyModel, setEconomyModel] = React.useState("");

  const [guardOps, setGuardOps] = React.useState<string[]>(DEFAULT_GUARD_OPS);
  const [srcRules, setSrcRules] = React.useState("");
  const [rulesForbidden, setRulesForbidden] = React.useState<ParseForbiddenOpsResult | null>(null);
  const [profPlatform, setProfPlatform] = React.useState("");
  const [profHandle, setProfHandle] = React.useState("");
  const [profRps, setProfRps] = React.useState(0);
  const [profWinStart, setProfWinStart] = React.useState("");
  const [profWinEnd, setProfWinEnd] = React.useState("");
  const [profDeniedHosts, setProfDeniedHosts] = React.useState("");
  const [profDryRun, setProfDryRun] = React.useState(false);
  const [profSubprocessProxy, setProfSubprocessProxy] = React.useState(false);
  const [autoGoals, setAutoGoals] = React.useState(true);
  const [previewGoals, setPreviewGoals] = React.useState<EditableGoal[]>([]);
  const [suggestingGoals, setSuggestingGoals] = React.useState(false);
  const [startImmediately, setStartImmediately] = React.useState(true);

  const isAgentDrivenCategory =
    taskCategory === "mobile_app" || taskCategory === "miniprogram" || taskCategory === "firmware_device";

  const loadAuxiliaryCatalogs = React.useCallback(async () => {
    const [tplRes, toolsRes] = await Promise.allSettled([
      riddleApi.listTaskTemplates(),
      riddleApi.listCustomTools(false),
    ]);
    if (tplRes.status === "fulfilled") setTemplates(tplRes.value.items ?? []);
    if (toolsRes.status === "fulfilled") {
      const items = toolsRes.value.items ?? [];
      setCustomTools(items);
      if (!editTask) {
        setSelectedCustomToolNames(items.filter((t) => t.enabled).map((t) => t.name));
      }
    }
  }, [editTask]);

  const handleSelectCategory = (cat: TaskCategory) => {
    setTaskCategory(cat);
    setProfDryRun(false);
    setStartImmediately(true);
    if (cat === "mobile_app") {
      setSrcType("enterprise");
      setTrackMode("hybrid");
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "逻辑越权", "信息泄露", "SQL注入"]);
    } else if (cat === "miniprogram") {
      setSrcType("enterprise");
      setTrackMode("hybrid");
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "逻辑越权", "信息泄露"]);
    } else if (cat === "firmware_device") {
      setSrcType("enterprise");
      setTrackMode("hybrid");
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "认证绕过/弱口令", "RCE", "任意文件读取", "信息泄露"]);
    } else {
      setTargetSource("fofa");
    }
  };

  React.useEffect(() => {
    if (!open) return;
    let alive = true;
    if (!editTask) draftIdRef.current = makeDraftId();
    void loadAuxiliaryCatalogs();

    riddleApi
      .getSettings()
      .then((s) => {
        if (!alive) return;
        setSettings(s);
        if (!editTask) {
          if (s.defaults?.engine) setEngine(s.defaults.engine);
          if (s.defaults?.concurrency) setConcurrency(s.defaults.concurrency);
          if (typeof s.defaults?.deepen_cap === "number") setDeepenCap(s.defaults.deepen_cap);
          if (s.fofa?.max_pages) setMaxPages(s.fofa.max_pages);
          if (s.fofa?.page_size) setPageSize(s.fofa.page_size);
        }
      })
      .catch(() => {});

    if (editTask) {
      setName(editTask.name || "");
      setSrcType(editTask.src_type === "enterprise" ? "enterprise" : "edusrc");
      const tm = editTask.track_mode;
      setTrackMode(tm === "deep_pentest" || tm === "hybrid" ? tm : "src_sweep");
      const pp = (editTask.program_profile || {}) as ProgramProfile;
      const rawCat = String(pp.task_category || "web_src");
      if (rawCat === "mobile_app" || rawCat === "miniprogram") {
        setTaskCategory(rawCat);
      } else if (rawCat === "firmware_device" || rawCat === "firmware" || rawCat === "net_device") {
        setTaskCategory("firmware_device");
      } else {
        setTaskCategory("web_src");
      }
      setTaskBrief(pp.task_brief || "");
      setProfPlatform(pp.platform || "");
      setProfHandle(pp.handle || "");
      setProfRps(typeof pp.rps === "number" ? pp.rps : 0);
      setProfWinStart(pp.window_start || "");
      setProfWinEnd(pp.window_end || "");
      setProfDeniedHosts((pp.denied_hosts || []).join("\n"));
      setProfDryRun(Boolean(pp.dry_run));
      setProfSubprocessProxy(Boolean(pp.subprocess_proxy));
      if (Array.isArray(pp.custom_tools)) setSelectedCustomToolNames(pp.custom_tools);
      if (pp.budget) {
        setMaxTaskTokens(Number(pp.budget.max_task_tokens ?? 0));
        setMaxTaskUsd(Number(pp.budget.max_task_usd ?? 0));
        setEconomyModel(String(pp.budget.economy_model ?? ""));
      }
      const ts = editTask.target_source;
      setTargetSource(ts === "manual" || ts === "both" || ts === "site" ? ts : "fofa");
      setEngine(editTask.engine || "fofa");
      setFofaQuery(editTask.fofa_query || "");
      setManualText((editTask.manual_targets || []).join("\n"));
      setSelectedVulns(editTask.vuln_types || []);
      setGuardOps(editTask.guard_ops || []);
      setSrcRules(editTask.src_rules || "");
      setConcurrency(editTask.concurrency || 3);
      setDeepenCap(typeof editTask.deepen_cap === "number" ? editTask.deepen_cap : 3);
      setAutoGoals(false);
    }
    return () => {
      alive = false;
    };
  }, [open, editTask, loadAuxiliaryCatalogs]);

  React.useEffect(() => {
    if (!open || taskCategory !== "web_src" || !fofaQuery.trim()) {
      setQueryParsed(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi
        .parseQuery(engine, fofaQuery.trim(), srcType)
        .then(setQueryParsed)
        .catch(() => setQueryParsed(null));
    }, 420);
    return () => clearTimeout(timer);
  }, [open, taskCategory, engine, fofaQuery, srcType]);

  React.useEffect(() => {
    if (!open || taskCategory !== "web_src" || !manualText.trim()) {
      setTargetsParsed(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi
        .parseTargets(manualText.trim())
        .then(setTargetsParsed)
        .catch(() => setTargetsParsed(null));
    }, 420);
    return () => clearTimeout(timer);
  }, [open, taskCategory, manualText]);

  React.useEffect(() => {
    if (!open || !authText.trim()) {
      setAuthParsed(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi.parseAuthBatch(authText.trim()).then(setAuthParsed).catch(() => setAuthParsed(null));
    }, 450);
    return () => clearTimeout(timer);
  }, [open, authText]);

  React.useEffect(() => {
    if (!open || !srcRules.trim()) {
      setRulesForbidden(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi.parseForbiddenOps(srcRules.trim()).then(setRulesForbidden).catch(() => setRulesForbidden(null));
    }, 450);
    return () => clearTimeout(timer);
  }, [open, srcRules]);

  const ruleDetectedIds = React.useMemo(
    () => new Set((rulesForbidden?.forbidden ?? []).map((item) => item.id)),
    [rulesForbidden],
  );
  const effectiveGuardCount = React.useMemo(
    () => new Set([...guardOps, ...ruleDetectedIds]).size,
    [guardOps, ruleDetectedIds],
  );
  const manualLines = React.useMemo(
    () =>
      manualText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean),
    [manualText],
  );
  const selectedEngineConfigured = Boolean(settings?.engines?.[engine]?.key_set);

  const handleAutoName = () => {
    const d = new Date();
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    const catPrefix: Record<TaskCategory, string> = {
      web_src: srcType === "edusrc" ? "EduSRC" : "WebAPI",
      mobile_app: "移动APP",
      miniprogram: "微信小程序",
      firmware_device: "固件与设备",
    };
    const sub = attachments[0]?.filename.replace(/\.[^.]+$/, "") || mm + dd;
    setName(`${catPrefix[taskCategory]}-${sub}`);
  };

  const handleApplyTemplate = (tplId: string) => {
    setSelectedTemplateId(tplId);
    if (tplId === "none") return;
    const tpl = templates.find((t) => t.id === tplId);
    if (!tpl) return;
    const cfg = tpl.config || {};
    const rawCat = String(cfg.task_category || "");
    if (rawCat === "web_src" || rawCat === "mobile_app" || rawCat === "miniprogram") {
      setTaskCategory(rawCat);
    } else if (rawCat === "firmware_device" || rawCat === "firmware" || rawCat === "net_device") {
      setTaskCategory("firmware_device");
    }
    if (cfg.src_type === "edusrc" || cfg.src_type === "enterprise") setSrcType(cfg.src_type);
    if (cfg.track_mode === "src_sweep" || cfg.track_mode === "deep_pentest" || cfg.track_mode === "hybrid") {
      setTrackMode(cfg.track_mode);
    }
    if (Array.isArray(cfg.vuln_types)) setSelectedVulns(cfg.vuln_types.map(String));
    if (Array.isArray(cfg.guard_ops)) setGuardOps(cfg.guard_ops.map(String));
    if (typeof cfg.src_rules === "string") setSrcRules(cfg.src_rules);
    if (typeof cfg.concurrency === "number") setConcurrency(cfg.concurrency);
    if (typeof cfg.deepen_cap === "number") setDeepenCap(cfg.deepen_cap);
    toast.success(`已套用模板「${tpl.name}」`);
  };

  const handleSaveAsTemplate = async () => {
    const tplName = window.prompt("请输入要保存的任务模板名称：", name.trim() || "自定义挖掘模板");
    if (!tplName || !tplName.trim()) return;
    setSavingTemplate(true);
    try {
      const res = await riddleApi.saveTaskTemplate({
        name: tplName.trim(),
        description: taskBrief.trim().slice(0, 120) || `${taskCategory} / ${trackMode}`,
        config: {
          task_category: taskCategory,
          src_type: srcType,
          track_mode: trackMode,
          vuln_types: selectedVulns,
          guard_ops: guardOps,
          src_rules: srcRules,
          concurrency,
          deepen_cap: deepenCap,
        },
      });
      toast.success(`已保存模板「${res.template.name}」`);
      await loadAuxiliaryCatalogs();
      setSelectedTemplateId(res.template.id);
    } catch (err) {
      toast.error(`保存模板失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingTemplate(false);
    }
  };

  const handleDeleteSelectedTemplate = async () => {
    const tpl = templates.find((t) => t.id === selectedTemplateId);
    if (!tpl || tpl.builtin) return;
    if (!window.confirm(`确定删除自定义模板「${tpl.name}」？`)) return;
    try {
      await riddleApi.deleteTaskTemplate(tpl.id);
      toast.success("模板已删除");
      setSelectedTemplateId("none");
      await loadAuxiliaryCatalogs();
    } catch (err) {
      toast.error(`删除模板失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  // Fast file upload staging — leaves all reverse analysis & target extraction to the Autonomous Agents!
  const handleUploadAttachments = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    setUploadingFiles(true);
    try {
      for (const file of files) {
        const staged = await riddleApi.stageTaskAttachment(file, {
          draftId: draftIdRef.current,
          categoryHint: taskCategory,
          deferReverse: true,
        });
        setAttachments((prev) => [...prev, staged]);
        if (staged.kind === "apk" && taskCategory === "web_src") setTaskCategory("mobile_app");
        if (staged.kind === "wxapkg" && taskCategory === "web_src") setTaskCategory("miniprogram");
        if (staged.kind === "firmware" && taskCategory === "web_src") setTaskCategory("firmware_device");
      }
      if (!name.trim() && files[0]) {
        const stem = files[0].name.replace(/\.[^.]+$/, "");
        setName(stem);
      }
      toast.success(`已挂载 ${files.length} 个文件，启动任务后将由逆向智能体自动解包处理`);
    } catch (err) {
      toast.error(`文件上传失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploadingFiles(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handlePreviewGoals = async () => {
    setSuggestingGoals(true);
    try {
      const res = await riddleApi.suggestGoals({
        name: name.trim() || "多智能体挖掘",
        src_type: srcType,
        vuln_types: selectedVulns,
        targets: manualLines,
        fofa_query: fofaQuery.trim(),
      });
      const list: EditableGoal[] = (res.goals ?? []).map((g, idx) => ({
        id: String(g.id ?? g.goal_key ?? `g_${idx + 1}`),
        title: String(g.title ?? ""),
        criteria: String(g.criteria ?? ""),
        kind: typeof g.kind === "string" ? g.kind : "finding",
        match: Array.isArray(g.match) ? (g.match as string[]) : [],
      }));
      setPreviewGoals(list);
      setAutoGoals(true);
      toast.success(`已拆解 ${list.length} 条验收目标`);
    } catch (err) {
      toast.error(`目标拆解失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSuggestingGoals(false);
    }
  };

  const resetForm = () => {
    draftIdRef.current = makeDraftId();
    setSelectedTemplateId("none");
    setTaskCategory("web_src");
    setName("");
    setTaskBrief("");
    setAttachments([]);
    setFofaQuery("");
    setManualText("");
    setSkipSiteRecon(false);
    setSelectedVulns([]);
    setEnableVaultCreds(false);
    setVaultRoles([makeEmptyRole("user_a")]);
    setAuthText("");
    setAuthParsed(null);
    setMaxTaskTokens(0);
    setMaxTaskUsd(0);
    setEconomyModel("");
    setGuardOps(DEFAULT_GUARD_OPS);
    setSrcRules("");
    setRulesForbidden(null);
    setTrackMode("hybrid");
    setProfPlatform("");
    setProfHandle("");
    setProfRps(0);
    setProfWinStart("");
    setProfWinEnd("");
    setProfDeniedHosts("");
    setProfDryRun(false);
    setProfSubprocessProxy(false);
    setPreviewGoals([]);
    setQueryParsed(null);
    setTargetsParsed(null);
    setStartImmediately(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const finalName =
      name.trim() ||
      (attachments[0]?.filename ? attachments[0].filename.replace(/\.[^.]+$/, "") : "");

    if (!finalName) {
      toast.error("请输入任务名称或上传目标文件");
      return;
    }

    if (taskCategory === "mobile_app" && !isEdit && attachments.length === 0) {
      toast.error("请上传需要测试的 Android .apk 安装包");
      return;
    }
    if (taskCategory === "miniprogram" && !isEdit && attachments.length === 0) {
      toast.error("请上传需要测试的微信小程序 .wxapkg 代码包");
      return;
    }
    if (taskCategory === "firmware_device" && !isEdit && attachments.length === 0 && !taskBrief.trim()) {
      toast.error("请上传固件/设备文件，或在任务说明中简述目标设备型号特征");
      return;
    }
    if (taskCategory === "web_src" && !isEdit) {
      if ((targetSource === "manual" || targetSource === "site") && manualLines.length === 0 && attachments.length === 0) {
        toast.error("请输入目标 URL 或上传测试文件");
        return;
      }
      if (targetSource === "fofa" && !fofaQuery.trim()) {
        toast.error("空间测绘模式请输入查询语法");
        return;
      }
    }

    setCreating(true);
    try {
      let authBindings: AuthBindingInput[] = authParsed?.bindings ?? [];
      if (authText.trim() && authBindings.length === 0) {
        try {
          const parsed = await riddleApi.parseAuthBatch(authText.trim());
          authBindings = parsed.bindings ?? [];
        } catch {}
      }

      const deniedHostsList = profDeniedHosts
        .split(/[\r\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const budgetCfg =
        maxTaskTokens > 0 || maxTaskUsd > 0 || economyModel.trim()
          ? {
              max_task_tokens: maxTaskTokens > 0 ? maxTaskTokens : 0,
              max_task_usd: maxTaskUsd > 0 ? maxTaskUsd : 0,
              economy_model: economyModel.trim(),
              warn_ratio: 0.8,
            }
          : undefined;

      const programProfile: ProgramProfile = {
        platform: profPlatform.trim(),
        handle: profHandle.trim(),
        rps: profRps > 0 ? profRps : 0,
        window_start: profWinStart.trim(),
        window_end: profWinEnd.trim(),
        denied_hosts: deniedHostsList,
        dry_run: profDryRun,
        subprocess_proxy: profSubprocessProxy,
        task_category: taskCategory,
        category_meta: isEdit
          ? { ...(editTask?.program_profile?.category_meta || {}) }
          : {
              pipeline_stage: isAgentDrivenCategory ? "init" : "ready",
            },
        custom_tools: selectedCustomToolNames,
        task_brief: taskBrief.trim(),
        ...(budgetCfg ? { budget: budgetCfg } : {}),
      };

      const effectiveTargetSource: TargetSourceMode = isAgentDrivenCategory ? "manual" : targetSource;

      const payload = {
        name: finalName,
        src_type: srcType,
        track_mode: trackMode,
        program_profile: programProfile,
        vuln_types: selectedVulns,
        src_rules: srcRules.trim(),
        guard_ops: guardOps,
        target_source: effectiveTargetSource,
        engine:
          taskCategory === "firmware_device" || effectiveTargetSource === "fofa" || effectiveTargetSource === "both"
            ? engine
            : "",
        fofa_query:
          !isAgentDrivenCategory && (effectiveTargetSource === "fofa" || effectiveTargetSource === "both")
            ? fofaQuery.trim()
            : "",
        manual_targets: isAgentDrivenCategory || effectiveTargetSource === "fofa" ? [] : manualLines,
        ...(authBindings.length > 0 || !isEdit ? { auth_bindings: authBindings } : {}),
        fofa_config: {
          max_pages: maxPages,
          page_size: pageSize,
          skip_site_recon: effectiveTargetSource === "site" ? skipSiteRecon : false,
        },
        concurrency,
        deepen_cap: deepenCap,
      };

      const saved =
        isEdit && editTask
          ? await riddleApi.updateTask(editTask.id, payload)
          : await riddleApi.createTask(payload);

      if (!isEdit && (attachments.length > 0 || isAgentDrivenCategory)) {
        await riddleApi.bindDraftToTask(saved.id, {
          draft_id: attachments.length > 0 ? draftIdRef.current : "",
          task_category: taskCategory,
          cyberspace_engine: engine,
        });
      }

      if (enableVaultCreds) {
        for (const r of vaultRoles) {
          const hasSecret =
            Boolean(r.password.trim()) || Boolean(r.cookies_or_token.trim()) || Boolean(r.username.trim());
          if (!r.role_name.trim() || !hasSecret) continue;
          const credBody: CreateTaskCredentialInput = {
            role_name: r.role_name.trim(),
            auth_kind: r.auth_kind,
            login_url: r.login_url.trim(),
            username: r.username.trim(),
            password: r.password,
            totp_secret: r.totp_secret.trim() || undefined,
            cookies: r.auth_kind === "cookie" ? r.cookies_or_token.trim() : undefined,
            token: r.auth_kind === "bearer" ? r.cookies_or_token.trim() : undefined,
          };
          try {
            await riddleApi.createTaskCredential(saved.id, credBody);
          } catch {}
        }
      }

      if (autoGoals) {
        try {
          if (previewGoals.length > 0) {
            const validGoals = previewGoals.filter((g) => g.title.trim() && g.criteria.trim());
            if (validGoals.length > 0) {
              await riddleApi.saveGoals(saved.id, validGoals.map((g) => ({ ...g })));
            }
          } else if (!isEdit) {
            const suggested = await riddleApi.suggestGoals({
              task_id: saved.id,
              name: saved.name,
              src_type: saved.src_type,
              vuln_types: selectedVulns,
            });
            if (suggested.goals?.length) await riddleApi.saveGoals(saved.id, suggested.goals);
          }
        } catch {}
      }

      if (!isEdit && startImmediately) {
        await riddleApi.startTask(saved.id);
        toast.success(`任务「${saved.name}」已启动，多智能体流水线开始自动执行`);
      } else {
        toast.success(isEdit ? `任务「${saved.name}」已保存` : `任务「${saved.name}」已创建`);
      }

      if (!isEdit) resetForm();
      onOpenChange(false);
      await onCreated(saved);

      // 创建并启动非 Web 自动化任务时直接进入任务大屏查看多智能体逆向/测绘汇报
      if (!isEdit && startImmediately && isAgentDrivenCategory) {
        router.push(`/function/tasks/detail?id=${encodeURIComponent(saved.id)}`);
      }
    } catch (err) {
      toast.error(`${isEdit ? "保存" : "创建"}任务失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreating(false);
    }
  };

  const selectedTemplateObj = templates.find((t) => t.id === selectedTemplateId);
  const currentCatCard = CATEGORY_CARDS.find((c) => c.id === taskCategory) ?? CATEGORY_CARDS[0];

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="!w-full !max-w-none flex flex-col gap-0 p-0 sm:!w-[50vw] sm:!max-w-[50vw]"
      >
        <SheetHeader className="shrink-0 space-y-3 border-b bg-muted/20 px-6 py-4">
          <div className="flex items-start gap-3 pr-8">
            <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Target className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <SheetTitle className="text-base font-semibold">
                {isEdit ? `编辑任务 — ${editTask?.name}` : "新建挖掘任务"}
              </SheetTitle>
              <SheetDescription className="text-xs">
                选择任务分类并上传目标包或配置范围，逆向提取资产、空间测绘与漏洞复现均由多智能体协同自动完成。
              </SheetDescription>
            </div>
          </div>

          {!isEdit ? (
            <div className="flex flex-wrap items-center gap-2">
              <Select value={selectedTemplateId} onValueChange={handleApplyTemplate}>
                <SelectTrigger className="h-8 min-w-[220px] flex-1 bg-background text-xs">
                  <SelectValue placeholder="选择预设模板或自定义模板…" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">按所选分类智能体默认策略</SelectItem>
                  {templates.map((tpl) => (
                    <SelectItem key={tpl.id} value={tpl.id}>
                      {tpl.builtin ? `[预设] ${tpl.name}` : `[自定义] ${tpl.name}`}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 text-xs"
                disabled={savingTemplate}
                onClick={() => void handleSaveAsTemplate()}
              >
                <BookmarkPlus className="mr-1 size-3.5" /> 存为模板
              </Button>
              {selectedTemplateObj && !selectedTemplateObj.builtin ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="size-8 text-destructive"
                  onClick={() => void handleDeleteSelectedTemplate()}
                >
                  <Trash2 className="size-3.5" />
                </Button>
              ) : null}
            </div>
          ) : null}
        </SheetHeader>

        <form
          id="riddle-create-task-sheet-form"
          onSubmit={(e) => void handleSubmit(e)}
          className="flex min-h-0 flex-1 flex-col"
        >
          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
            {/* 1. 4 Task Categories */}
            <div className="space-y-2">
              <Label className="text-xs font-medium">任务分类</Label>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                {CATEGORY_CARDS.map((cat) => {
                  const active = taskCategory === cat.id;
                  const Icon = cat.icon;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => handleSelectCategory(cat.id)}
                      className={cn(
                        "flex flex-col items-start gap-1 rounded-xl border p-3 text-left transition-all",
                        active
                          ? "border-primary bg-primary/10 ring-1 ring-primary/30"
                          : "border-border bg-background hover:bg-muted/40",
                      )}
                    >
                      <div className="flex w-full items-center justify-between">
                        <Icon className={cn("size-4", active ? "text-primary" : "text-muted-foreground")} />
                        {active ? <Check className="size-3.5 text-primary" /> : null}
                      </div>
                      <div className="font-medium text-xs sm:text-sm">{cat.title}</div>
                      <div className="text-[11px] leading-snug text-muted-foreground">{cat.summary}</div>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-2 rounded-lg border bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground">
                <Bot className="size-3.5 shrink-0 text-primary" />
                <span>多智能体协同流程：{currentCatCard.agentFlow}</span>
              </div>
            </div>

            {/* 2. Task Name + SRC Mode + Orchestration Track */}
            <div className="space-y-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="riddle-task-name" className="text-xs font-medium">
                    任务名称（上传文件后可自动填入）
                  </Label>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-xs text-muted-foreground"
                    onClick={handleAutoName}
                  >
                    <Wand2 className="mr-1 size-3" /> 自动命名
                  </Button>
                </div>
                <Input
                  id="riddle-task-name"
                  placeholder={
                    taskCategory === "firmware_device"
                      ? "例如：无线路由器固件挖掘 / 边界网关设备测试"
                      : taskCategory === "mobile_app"
                        ? "例如：商城客户端 Android APP 挖掘"
                        : taskCategory === "miniprogram"
                          ? "例如：会员微信小程序挖掘"
                          : "例如：授权业务系统挖掘"
                  }
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="h-9"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label className="text-xs font-medium">合规标准与报告模板</Label>
                  <div className="grid grid-cols-2 gap-2">
                    {[
                      { id: "edusrc" as const, label: "EduSRC 高校", icon: GraduationCap },
                      { id: "enterprise" as const, label: "企业 / 授权项目", icon: Building2 },
                    ].map((opt) => {
                      const active = srcType === opt.id;
                      const Icon = opt.icon;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setSrcType(opt.id)}
                          className={cn(
                            "flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition-all",
                            active
                              ? "border-primary bg-primary/10 text-primary"
                              : "border-border bg-background hover:bg-muted/40",
                          )}
                        >
                          <Icon className="size-3.5 shrink-0" />
                          <span>{opt.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label className="text-xs font-medium">智能体编排轨道</Label>
                  <div className="grid grid-cols-3 gap-1.5">
                    {[
                      { id: "src_sweep" as const, label: "广度轨" },
                      { id: "deep_pentest" as const, label: "纵深轨" },
                      { id: "hybrid" as const, label: "双轨协同" },
                    ].map((tm) => (
                      <button
                        key={tm.id}
                        type="button"
                        onClick={() => setTrackMode(tm.id)}
                        className={cn(
                          "rounded-lg border px-2 py-1.5 text-center text-xs font-medium transition-all",
                          trackMode === tm.id
                            ? "border-primary bg-primary/10 text-primary"
                            : "border-border bg-background hover:bg-muted/40",
                        )}
                      >
                        {tm.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* 3. File Upload + Task Brief (Primary input for APP / MiniProgram / Firmware & Device!) */}
            <div className="space-y-3 rounded-xl border bg-muted/15 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <Label htmlFor="riddle-task-brief" className="text-xs font-medium">
                    {taskCategory === "mobile_app"
                      ? "上传 Android `.apk` 安装包（无需填写资产清单，逆向智能体解包后自动加入清单）"
                      : taskCategory === "miniprogram"
                        ? "上传微信小程序 `.wxapkg` 包（无需填写资产清单，逆向智能体解包后自动加入清单）"
                        : taskCategory === "firmware_device"
                          ? "上传固件镜像或填写设备说明（逆向智能体提取指纹后自动调用测绘，结果在任务中汇报供您确认）"
                          : "任务背景说明与附件上传（可选挂载源码包 `.zip` / OpenAPI `.json`）"}
                  </Label>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  accept={currentCatCard.accept}
                  className="hidden"
                  onChange={(e) => void handleUploadAttachments(e.target.files)}
                />
                <Button
                  type="button"
                  variant={isAgentDrivenCategory ? "default" : "outline"}
                  size="sm"
                  className="h-8 text-xs"
                  disabled={uploadingFiles}
                  onClick={() => fileInputRef.current?.click()}
                >
                  {uploadingFiles ? (
                    <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                  ) : (
                    <Paperclip className="mr-1.5 size-3.5" />
                  )}
                  {uploadingFiles
                    ? "上传中…"
                    : taskCategory === "mobile_app"
                      ? "选择上传 .apk 安装包"
                      : taskCategory === "miniprogram"
                        ? "选择上传 .wxapkg 小程序包"
                        : taskCategory === "firmware_device"
                          ? "选择上传固件 / 设备包 (.bin/.img/.trx/.tar.gz/.zip)"
                          : "上传附件（可选）"}
                </Button>

                {taskCategory === "firmware_device" ? (
                  <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                    <span>测绘智能体使用引擎：</span>
                    <Select value={engine} onValueChange={setEngine}>
                      <SelectTrigger className="h-8 w-28 bg-background text-xs uppercase">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {ENGINES.map((eng) => (
                          <SelectItem key={eng.id} value={eng.id}>
                            {eng.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                ) : null}
              </div>

              {attachments.length > 0 ? (
                <div className="space-y-1.5">
                  {attachments.map((att) => (
                    <div
                      key={att.attachment_id}
                      className="flex items-center justify-between gap-2 rounded-lg border bg-background px-3 py-2 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <FileArchive className="size-3.5 shrink-0 text-primary" />
                        <span className="truncate font-medium">{att.filename}</span>
                        <span className="shrink-0 text-[11px] text-muted-foreground">({fmtBytes(att.size_bytes)})</span>
                        <Badge variant="secondary" className="hidden sm:inline-flex text-[10px]">
                          待逆向智能体自动解包
                        </Badge>
                      </div>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-6 text-muted-foreground hover:text-destructive"
                        onClick={() =>
                          setAttachments((prev) => prev.filter((x) => x.attachment_id !== att.attachment_id))
                        }
                      >
                        <X className="size-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>
              ) : null}

              <Textarea
                id="riddle-task-brief"
                rows={3}
                className="bg-background text-xs leading-relaxed"
                placeholder={
                  taskCategory === "firmware_device"
                    ? "补充说明（若无本地固件包，直接在此描述目标网络设备厂商型号，如：测试某型号路由器/SSLVPN 管理面，智能体将自动推导指纹测绘）…"
                    : "补充测试说明或业务重点（可选）…"
                }
                value={taskBrief}
                onChange={(e) => setTaskBrief(e.target.value)}
              />
            </div>

            {/* 4. Web / API ONLY: Asset Discovery & Target List (Hidden for APP, MiniProgram & Firmware/Device!) */}
            {taskCategory === "web_src" ? (
              <div className="space-y-3">
                <Label className="text-xs font-medium">资产发现与入队方式</Label>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {SOURCE_OPTIONS.map((opt) => {
                    const active = targetSource === opt.id;
                    const Icon = opt.icon;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setTargetSource(opt.id)}
                        className={cn(
                          "flex flex-col gap-1 rounded-xl border p-2.5 text-left transition-all",
                          active
                            ? "border-primary bg-primary/5 ring-1 ring-primary/30"
                            : "border-border hover:border-foreground/30 hover:bg-muted/30",
                        )}
                      >
                        <div className="flex items-center justify-between">
                          <Icon className={cn("size-3.5", active ? "text-primary" : "text-muted-foreground")} />
                          {active ? <span className="size-2 rounded-full bg-primary" /> : null}
                        </div>
                        <div className="font-medium text-xs">{opt.title}</div>
                        <div className="text-[11px] leading-snug text-muted-foreground">{opt.desc}</div>
                      </button>
                    );
                  })}
                </div>

                {(targetSource === "fofa" || targetSource === "both") && (
                  <div className="space-y-3 rounded-xl border bg-muted/15 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Label className="text-xs font-medium">空间测绘引擎</Label>
                      {!selectedEngineConfigured && settings ? (
                        <Link
                          href="/system/settings"
                          className="inline-flex items-center gap-1 text-xs text-amber-600 hover:underline dark:text-amber-400"
                        >
                          <AlertTriangle className="size-3.5" />
                          当前引擎尚未配置 API Key，前往设置
                        </Link>
                      ) : null}
                    </div>
                    <div className="grid grid-cols-3 gap-1.5 sm:grid-cols-6">
                      {ENGINES.map((eng) => {
                        const active = engine === eng.id;
                        const keySet = Boolean(settings?.engines?.[eng.id]?.key_set);
                        return (
                          <button
                            key={eng.id}
                            type="button"
                            onClick={() => setEngine(eng.id)}
                            className={cn(
                              "flex items-center justify-between gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-all",
                              active
                                ? "border-primary bg-primary text-primary-foreground"
                                : "border-border bg-background hover:bg-muted/50",
                            )}
                          >
                            <span className="truncate">{eng.label}</span>
                            <span
                              className={cn(
                                "size-1.5 shrink-0 rounded-full",
                                keySet ? (active ? "bg-emerald-300" : "bg-emerald-500") : "bg-muted-foreground/30",
                              )}
                            />
                          </button>
                        );
                      })}
                    </div>
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] text-muted-foreground">快捷语句：</span>
                        {QUERY_TEMPLATES[srcType].map((tpl) => (
                          <button
                            key={tpl.label}
                            type="button"
                            onClick={() => setFofaQuery(tpl.query)}
                            className="rounded border bg-background px-2 py-0.5 text-[11px] text-muted-foreground hover:border-primary/40 hover:text-foreground"
                          >
                            {tpl.label}
                          </button>
                        ))}
                      </div>
                      <Input
                        className="h-9 bg-background font-mono text-xs"
                        placeholder='domain="example.com" && status_code="200"'
                        value={fofaQuery}
                        onChange={(e) => setFofaQuery(e.target.value)}
                      />
                    </div>
                    {queryParsed ? (
                      <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-800 dark:text-emerald-300">
                        {queryParsed.syntax_mismatch || queryParsed.issues?.[0] || queryParsed.summary || "查询语法校验通过"}
                      </div>
                    ) : null}
                  </div>
                )}

                {targetSource !== "fofa" && (
                  <div className="space-y-2.5 rounded-xl border bg-muted/15 p-3.5">
                    <div className="flex items-center justify-between">
                      <Label htmlFor="riddle-manual-targets" className="text-xs font-medium">
                        目标清单（每行一条 URL / 域名 / IP）
                      </Label>
                      {manualLines.length > 0 ? (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-6 px-2 text-xs text-muted-foreground"
                          onClick={() => setManualText("")}
                        >
                          清空 ({manualLines.length})
                        </Button>
                      ) : null}
                    </div>
                    <Textarea
                      id="riddle-manual-targets"
                      rows={3}
                      className="bg-background font-mono text-xs leading-relaxed"
                      placeholder="https://target.example.com"
                      value={manualText}
                      onChange={(e) => setManualText(e.target.value)}
                    />
                    {targetsParsed ? (
                      <Badge variant="default" className="font-normal text-xs">
                        有效目标 {targetsParsed.valid} 条
                      </Badge>
                    ) : null}
                  </div>
                )}
              </div>
            ) : null}

            {/* 5. Optional Login Credentials */}
            <div className="space-y-2.5 rounded-xl border p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="flex cursor-pointer items-center gap-2 font-medium text-xs">
                  <Checkbox
                    checked={enableVaultCreds}
                    onCheckedChange={(v) => setEnableVaultCreds(v === true)}
                  />
                  <KeyRound className="size-3.5 text-primary" />
                  <span>录入目标测试凭据（可选，多角色加密保险库）</span>
                </label>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-6 px-2 text-[11px] text-muted-foreground"
                  onClick={() => setBatchAuthOpen((v) => !v)}
                >
                  {batchAuthOpen ? "收起批量粘贴" : "批量粘贴 Cookie/Token"}
                </Button>
              </div>

              {enableVaultCreds ? (
                <div className="space-y-2 pt-1">
                  {vaultRoles.map((role, idx) => (
                    <div key={role.id} className="space-y-2 rounded-lg border bg-muted/20 p-3 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <Input
                          className="h-8 w-28 font-mono text-xs"
                          placeholder="user_a"
                          value={role.role_name}
                          onChange={(e) =>
                            setVaultRoles((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, role_name: e.target.value } : r)),
                            )
                          }
                        />
                        <Select
                          value={role.auth_kind}
                          onValueChange={(v) =>
                            setVaultRoles((prev) =>
                              prev.map((r, i) =>
                                i === idx ? { ...r, auth_kind: v as InlineVaultRole["auth_kind"] } : r,
                              ),
                            )
                          }
                        >
                          <SelectTrigger className="h-8 w-32 text-xs">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="json">JSON 登录</SelectItem>
                            <SelectItem value="form">表单登录</SelectItem>
                            <SelectItem value="cookie">Cookie</SelectItem>
                            <SelectItem value="bearer">Bearer Token</SelectItem>
                          </SelectContent>
                        </Select>
                        <Input
                          className="h-8 min-w-[160px] flex-1 font-mono text-xs"
                          placeholder="登录接口 URL（可选）"
                          value={role.login_url}
                          onChange={(e) =>
                            setVaultRoles((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, login_url: e.target.value } : r)),
                            )
                          }
                        />
                        {vaultRoles.length > 1 ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            className="size-7 text-destructive"
                            onClick={() => setVaultRoles((prev) => prev.filter((_, i) => i !== idx))}
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        ) : null}
                      </div>
                      {role.auth_kind === "cookie" || role.auth_kind === "bearer" ? (
                        <Input
                          className="h-8 font-mono text-xs"
                          placeholder="粘贴 Cookie 或 Bearer Token"
                          value={role.cookies_or_token}
                          onChange={(e) =>
                            setVaultRoles((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, cookies_or_token: e.target.value } : r)),
                            )
                          }
                        />
                      ) : (
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                          <Input
                            className="h-8 text-xs"
                            placeholder="用户名"
                            value={role.username}
                            onChange={(e) =>
                              setVaultRoles((prev) =>
                                prev.map((r, i) => (i === idx ? { ...r, username: e.target.value } : r)),
                              )
                            }
                          />
                          <Input
                            type="password"
                            className="h-8 text-xs"
                            placeholder="密码（加密入库）"
                            value={role.password}
                            onChange={(e) =>
                              setVaultRoles((prev) =>
                                prev.map((r, i) => (i === idx ? { ...r, password: e.target.value } : r)),
                              )
                            }
                          />
                          <Input
                            className="h-8 font-mono text-xs"
                            placeholder="TOTP 种子（可选）"
                            value={role.totp_secret}
                            onChange={(e) =>
                              setVaultRoles((prev) =>
                                prev.map((r, i) => (i === idx ? { ...r, totp_secret: e.target.value } : r)),
                              )
                            }
                          />
                        </div>
                      )}
                    </div>
                  ))}
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                    onClick={() =>
                      setVaultRoles((prev) => [
                        ...prev,
                        makeEmptyRole(prev.length === 1 ? "user_b" : `role_${prev.length + 1}`),
                      ])
                    }
                  >
                    <Plus className="mr-1 size-3" /> 添加对比角色
                  </Button>
                </div>
              ) : null}

              {batchAuthOpen ? (
                <div className="space-y-2 border-t pt-2.5">
                  <Textarea
                    rows={2}
                    className="bg-background font-mono text-xs"
                    placeholder={"https://portal.example.com Cookie: JSESSIONID=xxxx"}
                    value={authText}
                    onChange={(e) => setAuthText(e.target.value)}
                  />
                  {authParsed ? (
                    <Badge variant="secondary" className="text-[11px]">
                      已识别凭据 {authParsed.parsed} 条
                    </Badge>
                  ) : null}
                </div>
              ) : null}
            </div>

            {/* 6. Collapsible Advanced Settings */}
            <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} className="border-t pt-4">
              <CollapsibleTrigger className="flex w-full items-center gap-2 text-left font-medium text-sm">
                <ChevronRight
                  className={cn("size-4 text-muted-foreground transition-transform", advancedOpen && "rotate-90")}
                />
                <span>高级设置（漏洞方向 · 护栏与限速 · 成本预算）</span>
                <span className="ml-auto font-normal text-muted-foreground text-xs">
                  {concurrency} 并发 · 护栏 {effectiveGuardCount} 项
                </span>
              </CollapsibleTrigger>

              <CollapsibleContent className="space-y-4 pt-4">
                <div className="space-y-2">
                  <Label className="text-xs font-medium">重点关注漏洞方向</Label>
                  <div className="flex flex-wrap gap-1.5">
                    {VULN_DIRECTION_PRESETS.map((v) => {
                      const active = selectedVulns.includes(v);
                      return (
                        <button
                          key={v}
                          type="button"
                          onClick={() =>
                            setSelectedVulns((prev) =>
                              prev.includes(v) ? prev.filter((x) => x !== v) : [...prev, v],
                            )
                          }
                          className={cn(
                            "rounded-lg border px-2.5 py-1 text-xs",
                            active
                              ? "border-primary bg-primary text-primary-foreground"
                              : "border-border bg-background",
                          )}
                        >
                          {v}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {customTools.length > 0 ? (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-1.5 font-medium">
                        <Wrench className="size-3.5 text-primary" /> 启用已配置的自定义工具
                      </span>
                      <Link href="/system/settings" className="text-[11px] text-primary hover:underline">
                        管理自定义工具
                      </Link>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {customTools.map((tool) => {
                        const checked = selectedCustomToolNames.includes(tool.name);
                        return (
                          <button
                            key={tool.id}
                            type="button"
                            onClick={() =>
                              setSelectedCustomToolNames((prev) =>
                                prev.includes(tool.name)
                                  ? prev.filter((n) => n !== tool.name)
                                  : [...prev, tool.name],
                              )
                            }
                            className={cn(
                              "inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 font-mono text-xs",
                              checked
                                ? "border-primary bg-primary text-primary-foreground"
                                : "border-border bg-background text-muted-foreground",
                            )}
                          >
                            <Code2 className="size-3" /> {tool.llm_tool_name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ) : null}

                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">Worker 并发数</Label>
                    <Input
                      type="number"
                      min={1}
                      max={20}
                      value={concurrency}
                      onChange={(e) => setConcurrency(Math.max(1, Math.min(20, Number(e.target.value) || 1)))}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">深挖最大轮次</Label>
                    <Input
                      type="number"
                      min={0}
                      max={10}
                      value={deepenCap}
                      onChange={(e) => setDeepenCap(Math.max(0, Math.min(10, Number(e.target.value) || 0)))}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">Token 预算上限</Label>
                    <Input
                      type="number"
                      min={0}
                      step={50000}
                      value={maxTaskTokens}
                      onChange={(e) => setMaxTaskTokens(Math.max(0, Number(e.target.value) || 0))}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">USD 成本上限</Label>
                    <Input
                      type="number"
                      min={0}
                      step={0.5}
                      value={maxTaskUsd}
                      onChange={(e) => setMaxTaskUsd(Math.max(0, Number(e.target.value) || 0))}
                      className="h-8 text-xs"
                    />
                  </div>
                </div>

                <div className="space-y-2.5 rounded-xl border bg-muted/15 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-xs">合规边界（默认允许智能体执行完整漏洞复现验证）</span>
                    <div className="flex items-center gap-4">
                      <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                        <Switch checked={profDryRun} onCheckedChange={setProfDryRun} />
                        <span>仅限只读请求</span>
                      </label>
                      <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                        <Switch checked={profSubprocessProxy} onCheckedChange={setProfSubprocessProxy} />
                        <span>子进程流量代理</span>
                      </label>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    <Input
                      placeholder="平台标识"
                      value={profPlatform}
                      onChange={(e) => setProfPlatform(e.target.value)}
                      className="h-8 bg-background text-xs"
                    />
                    <Input
                      placeholder="X-Bug-Bounty 标识"
                      value={profHandle}
                      onChange={(e) => setProfHandle(e.target.value)}
                      className="h-8 bg-background text-xs"
                    />
                    <Input
                      type="number"
                      min={0}
                      step={0.5}
                      placeholder="限速 RPS (0=不限)"
                      value={profRps || ""}
                      onChange={(e) => setProfRps(Math.max(0, Number(e.target.value) || 0))}
                      className="h-8 bg-background text-xs"
                    />
                    <div className="flex items-center gap-1">
                      <Input
                        placeholder="22:00"
                        value={profWinStart}
                        onChange={(e) => setProfWinStart(e.target.value)}
                        className="h-8 bg-background font-mono text-xs"
                      />
                      <span>~</span>
                      <Input
                        placeholder="06:00"
                        value={profWinEnd}
                        onChange={(e) => setProfWinEnd(e.target.value)}
                        className="h-8 bg-background font-mono text-xs"
                      />
                    </div>
                  </div>
                  <Textarea
                    rows={2}
                    placeholder="禁测域名黑名单（支持 *.pay.example.com）"
                    value={profDeniedHosts}
                    onChange={(e) => setProfDeniedHosts(e.target.value)}
                    className="bg-background font-mono text-xs"
                  />
                </div>

                <div className="space-y-2">
                  <span className="flex items-center gap-1.5 font-medium text-xs">
                    <ShieldAlert className="size-3.5 text-amber-500" /> 八大高危破坏性操作拦截
                  </span>
                  <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                    {GUARD_OP_DEFS.map((op) => {
                      const active = guardOps.includes(op.id) || ruleDetectedIds.has(op.id);
                      return (
                        <button
                          key={op.id}
                          type="button"
                          onClick={() =>
                            setGuardOps((prev) =>
                              prev.includes(op.id) ? prev.filter((x) => x !== op.id) : [...prev, op.id],
                            )
                          }
                          className={cn(
                            "flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-xs",
                            active ? "border-amber-500/60 bg-amber-500/10 font-medium" : "bg-background",
                          )}
                        >
                          <span className="truncate">{op.label}</span>
                          {active ? <Check className="size-3 text-amber-600" /> : null}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="flex items-center justify-between rounded-xl border bg-muted/15 p-3 text-xs">
                  <span className="flex items-center gap-1.5">
                    <Flag className="size-3.5 text-primary" /> 自动生成验收目标闸门 (FusionGoal)
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 text-xs"
                      disabled={suggestingGoals}
                      onClick={() => void handlePreviewGoals()}
                    >
                      <Sparkles className="mr-1 size-3" /> 预览拆解
                    </Button>
                    <Switch checked={autoGoals} onCheckedChange={setAutoGoals} />
                  </div>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>

          <SheetFooter className="shrink-0 flex-row flex-wrap items-center justify-between gap-3 border-t bg-muted/20 px-6 py-3.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <Badge variant="default" className="text-[11px]">
                {currentCatCard.title}
              </Badge>
              {!isEdit ? (
                <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
                  <Switch checked={startImmediately} onCheckedChange={setStartImmediately} />
                  <span>创建后立即交由智能体启动</span>
                </label>
              ) : null}
            </div>

            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
                取消
              </Button>
              <Button type="submit" size="sm" disabled={creating || uploadingFiles}>
                {creating ? (
                  <>
                    <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                    {isEdit ? "保存中…" : "正在创建…"}
                  </>
                ) : isEdit ? (
                  "保存修改"
                ) : startImmediately ? (
                  "创建并启动"
                ) : (
                  "创建任务"
                )}
              </Button>
            </div>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
