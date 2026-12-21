"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  AppWindow,
  BookmarkPlus,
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
  Upload,
  Wand2,
  Wrench,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: "web_src",
    title: "Web / API",
    summary: "站点、接口与源码评估",
    accept: ".zip,.json,.map,.png,.jpg,.jpeg,.webp,.txt,.yaml,.yml",
    icon: Globe,
  },
  {
    id: "mobile_app",
    title: "移动 APP",
    summary: "上传 .apk 自动解包",
    accept: ".apk,.zip",
    icon: Smartphone,
  },
  {
    id: "miniprogram",
    title: "微信小程序",
    summary: "上传 .wxapkg 自动还原",
    accept: ".wxapkg,.zip",
    icon: AppWindow,
  },
  {
    id: "firmware_device",
    title: "固件与设备",
    summary: "提取指纹并确认范围",
    accept: ".bin,.img,.trx,.chk,.fw,.rom,.squashfs,.cpio,.tar,.gz,.tgz,.zip,.cfg,.conf",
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
  { id: "db_dump", label: "禁止脱库" },
  { id: "db_delete", label: "禁止删数据" },
  { id: "db_write", label: "禁止写数据" },
  { id: "cache_clear", label: "禁止清缓存" },
  { id: "cred_change", label: "禁止改密" },
  { id: "brute_force", label: "禁止爆破" },
  { id: "dos", label: "禁止压测/DoS" },
  { id: "webshell", label: "禁止落木马" },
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
    { label: "统一身份认证", query: 'domain="edu.cn" && title="统一身份认证"' },
    { label: "教务/选课", query: 'domain="edu.cn" && (title="教务" || body="正方教务")' },
    { label: "OA / 门户", query: 'domain="edu.cn" && (title="办公" || title="OA")' },
    { label: "WebVPN", query: 'domain="edu.cn" && (title="WebVPN" || title="VPN")' },
  ],
  enterprise: [
    { label: "Swagger API", query: 'title="Swagger UI" || body="/v2/api-docs"' },
    { label: "Actuator", query: 'body="actuator" && status_code="200"' },
    { label: "管理后台", query: 'title="管理后台" && status_code="200"' },
    { label: "泛微/致远 OA", query: 'app="泛微-协同办公OA" || app="致远互联-OA"' },
  ],
};

const SOURCE_OPTIONS: Array<{
  id: TargetSourceMode;
  title: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "fofa", title: "空间测绘", desc: "按语法自动检索", icon: Radar },
  { id: "manual", title: "目标清单", desc: "域名 / IP / URL", icon: ListChecks },
  { id: "both", title: "测绘 + 清单", desc: "双源去重合并", icon: Layers },
  { id: "site", title: "单站深挖", desc: "聚焦单一目标", icon: Crosshair },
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

  // Core inputs
  const [taskCategory, setTaskCategory] = React.useState<TaskCategory>("web_src");
  const [name, setName] = React.useState("");
  const [taskBrief, setTaskBrief] = React.useState("");
  const [srcType, setSrcType] = React.useState<SrcMode>("enterprise");
  const [isDraggingFiles, setIsDraggingFiles] = React.useState(false);

  // Staged attachments
  const draftIdRef = React.useRef<string>(makeDraftId());
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const [uploadingFiles, setUploadingFiles] = React.useState(false);
  const [attachments, setAttachments] = React.useState<StagedTaskAttachmentItem[]>([]);

  // Target discovery (Web / API)
  const [targetSource, setTargetSource] = React.useState<TargetSourceMode>("manual");
  const [engine, setEngine] = React.useState("fofa");
  const [fofaQuery, setFofaQuery] = React.useState("");
  const [maxPages, setMaxPages] = React.useState(20);
  const [pageSize, setPageSize] = React.useState(100);
  const [manualText, setManualText] = React.useState("");
  const [skipSiteRecon, setSkipSiteRecon] = React.useState(false);

  const [queryParsed, setQueryParsed] = React.useState<ParseQueryResult | null>(null);
  const [targetsParsed, setTargetsParsed] = React.useState<ParseTargetsResult | null>(null);

  // Guardrails, vault & advanced options
  const [selectedVulns, setSelectedVulns] = React.useState<string[]>([]);
  const [selectedCustomToolNames, setSelectedCustomToolNames] = React.useState<string[]>([]);
  const [vaultOpen, setVaultOpen] = React.useState(false);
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
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "逻辑越权", "信息泄露", "SQL注入"]);
    } else if (cat === "miniprogram") {
      setSrcType("enterprise");
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "逻辑越权", "信息泄露"]);
    } else if (cat === "firmware_device") {
      setSrcType("enterprise");
      setTargetSource("manual");
      setSelectedVulns(["未授权访问", "认证绕过/弱口令", "RCE", "任意文件读取", "信息泄露"]);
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
      const pp = (editTask.program_profile || {}) as ProgramProfile;
      const rawCat = String(pp.task_category || "web_src");
      if (rawCat === "mobile_app" || rawCat === "miniprogram") setTaskCategory(rawCat);
      else if (rawCat === "firmware_device" || rawCat === "firmware" || rawCat === "net_device") setTaskCategory("firmware_device");
      else setTaskCategory("web_src");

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
      riddleApi.parseQuery(engine, fofaQuery.trim(), srcType).then(setQueryParsed).catch(() => setQueryParsed(null));
    }, 420);
    return () => clearTimeout(timer);
  }, [open, taskCategory, engine, fofaQuery, srcType]);

  React.useEffect(() => {
    if (!open || taskCategory !== "web_src" || !manualText.trim()) {
      setTargetsParsed(null);
      return;
    }
    const timer = setTimeout(() => {
      riddleApi.parseTargets(manualText.trim()).then(setTargetsParsed).catch(() => setTargetsParsed(null));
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
      firmware_device: "固件设备",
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
    if (rawCat === "web_src" || rawCat === "mobile_app" || rawCat === "miniprogram") setTaskCategory(rawCat);
    else if (rawCat === "firmware_device" || rawCat === "firmware" || rawCat === "net_device") setTaskCategory("firmware_device");
    if (cfg.src_type === "edusrc" || cfg.src_type === "enterprise") setSrcType(cfg.src_type);
    if (Array.isArray(cfg.vuln_types)) setSelectedVulns(cfg.vuln_types.map(String));
    if (Array.isArray(cfg.guard_ops)) setGuardOps(cfg.guard_ops.map(String));
    if (typeof cfg.src_rules === "string") setSrcRules(cfg.src_rules);
    if (typeof cfg.concurrency === "number") setConcurrency(cfg.concurrency);
    if (typeof cfg.deepen_cap === "number") setDeepenCap(cfg.deepen_cap);
    toast.success(`已套用模板「${tpl.name}」`);
  };

  const handleSaveAsTemplate = async () => {
    const tplName = window.prompt("请输入模板名称：", name.trim() || "自定义评估模板");
    if (!tplName || !tplName.trim()) return;
    setSavingTemplate(true);
    try {
      const res = await riddleApi.saveTaskTemplate({
        name: tplName.trim(),
        description: taskBrief.trim().slice(0, 120) || taskCategory,
        config: {
          task_category: taskCategory,
          src_type: srcType,
          track_mode: "hybrid",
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
    if (!window.confirm(`确定删除模板「${tpl.name}」？`)) return;
    try {
      await riddleApi.deleteTaskTemplate(tpl.id);
      toast.success("模板已删除");
      setSelectedTemplateId("none");
      await loadAuxiliaryCatalogs();
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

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
        setName(files[0].name.replace(/\.[^.]+$/, ""));
      }
      toast.success(`已挂载 ${files.length} 个附件`);
    } catch (err) {
      toast.error(`上传失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploadingFiles(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handlePreviewGoals = async () => {
    setSuggestingGoals(true);
    try {
      const res = await riddleApi.suggestGoals({
        name: name.trim() || "自主评估任务",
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
      toast.error(`拆解失败：${err instanceof Error ? err.message : String(err)}`);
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
    setVaultOpen(false);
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
      toast.error("请上传 Android .apk 安装包");
      return;
    }
    if (taskCategory === "miniprogram" && !isEdit && attachments.length === 0) {
      toast.error("请上传微信小程序 .wxapkg 代码包");
      return;
    }
    if (taskCategory === "firmware_device" && !isEdit && attachments.length === 0 && !taskBrief.trim()) {
      toast.error("请上传固件文件或简述设备型号特征");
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
          authBindings = (await riddleApi.parseAuthBatch(authText.trim())).bindings ?? [];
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
          : { pipeline_stage: isAgentDrivenCategory ? "init" : "ready" },
        custom_tools: selectedCustomToolNames,
        task_brief: taskBrief.trim(),
        ...(budgetCfg ? { budget: budgetCfg } : {}),
      };

      const effectiveTargetSource: TargetSourceMode = isAgentDrivenCategory ? "manual" : targetSource;

      const payload = {
        name: finalName,
        src_type: srcType,
        track_mode: "hybrid" as const,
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
        toast.success(`任务「${saved.name}」已创建并启动`);
      } else {
        toast.success(isEdit ? `任务「${saved.name}」已更新` : `任务「${saved.name}」已创建`);
      }

      if (!isEdit) resetForm();
      onOpenChange(false);
      await onCreated(saved);

      if (!isEdit && startImmediately && isAgentDrivenCategory) {
        router.push(`/function/tasks/detail?id=${encodeURIComponent(saved.id)}`);
      }
    } catch (err) {
      toast.error(`${isEdit ? "保存" : "创建"}失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreating(false);
    }
  };

  const selectedTemplateObj = templates.find((t) => t.id === selectedTemplateId);
  const currentCatCard = CATEGORY_CARDS.find((c) => c.id === taskCategory) ?? CATEGORY_CARDS[0];
  const validTargetSummary =
    taskCategory !== "web_src"
      ? attachments.length > 0
        ? `${attachments.length} 个待解析附件`
        : "由逆向引擎自动提取"
      : targetSource === "fofa"
        ? fofaQuery.trim()
          ? `${engine.toUpperCase()} 测绘检索`
          : "待填写测绘语法"
        : targetSource === "both"
          ? `${manualLines.length} 条清单 + ${engine.toUpperCase()}`
          : `${targetsParsed?.valid ?? manualLines.length} 条目标`;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="!w-full !max-w-none flex flex-col gap-0 p-0 sm:!max-w-[920px]"
      >
        {/* Top Studio Bar */}
        <SheetHeader className="shrink-0 flex-row flex-wrap items-center justify-between gap-3 border-b border-border/75 bg-card/80 px-6 py-4 pr-12">
          <div className="flex items-center gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary">
              <Target className="size-4" />
            </div>
            <div>
              <SheetTitle className="font-semibold text-base leading-tight">
                {isEdit ? `编辑任务 · ${editTask?.name}` : "新建评估任务"}
              </SheetTitle>
              <SheetDescription className="text-xs leading-snug">
                仅需填写授权范围与红线约束，后续探索、并发验证与独立复核自动执行。
              </SheetDescription>
            </div>
          </div>

          {!isEdit ? (
            <div className="flex items-center gap-1.5">
              <Select value={selectedTemplateId} onValueChange={handleApplyTemplate}>
                <SelectTrigger className="h-8 w-[190px] bg-background text-xs">
                  <SelectValue placeholder="套用模板…" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">默认自主策略</SelectItem>
                  {templates.map((tpl) => (
                    <SelectItem key={tpl.id} value={tpl.id}>
                      {tpl.builtin ? `[预设] ${tpl.name}` : tpl.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 gap-1 px-2.5 text-xs"
                disabled={savingTemplate}
                onClick={() => void handleSaveAsTemplate()}
                title="保存为模板"
              >
                <BookmarkPlus className="size-3.5" />
                <span className="hidden sm:inline">存模板</span>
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

        {/* 2-Column Creation Studio */}
        <form
          id="riddle-create-task-studio"
          onSubmit={(e) => void handleSubmit(e)}
          className="flex min-h-0 flex-1 flex-col"
        >
          <div className="grid min-h-0 flex-1 grid-cols-1 overflow-y-auto lg:grid-cols-[minmax(0,1fr)_280px]">
            {/* Left Primary Workspace */}
            <div className="space-y-5 p-6 lg:border-r lg:border-border/70">
              {/* 1. Category Tiles */}
              <div className="space-y-2">
                <Label className="text-xs font-medium text-muted-foreground">评估对象</Label>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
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
                            ? "border-primary bg-primary/8 ring-1 ring-primary/25"
                            : "border-border/80 bg-card hover:border-foreground/25 hover:bg-muted/35",
                        )}
                      >
                        <div className="flex w-full items-center justify-between">
                          <Icon className={cn("size-4", active ? "text-primary" : "text-muted-foreground")} />
                          {active ? <Check className="size-3.5 text-primary" /> : null}
                        </div>
                        <div className="font-medium text-xs">{cat.title}</div>
                        <div className="line-clamp-1 text-[11px] text-muted-foreground">{cat.summary}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* 2. Name + Compliance Standard */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="riddle-task-name" className="text-xs font-medium">
                      任务名称
                    </Label>
                    <button
                      type="button"
                      onClick={handleAutoName}
                      className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-primary"
                    >
                      <Wand2 className="size-3" /> 自动命名
                    </button>
                  </div>
                  <Input
                    id="riddle-task-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="例如：核心业务系统 Q4 安全评估"
                    className="h-9 bg-background"
                  />
                </div>

                <div className="space-y-1.5">
                  <Label className="text-xs font-medium">合规标准</Label>
                  <div className="flex h-9 items-center gap-1 rounded-lg bg-muted/50 p-1">
                    {[
                      { id: "enterprise" as const, label: "企业授权", icon: Building2 },
                      { id: "edusrc" as const, label: "EduSRC", icon: GraduationCap },
                    ].map((opt) => {
                      const active = srcType === opt.id;
                      const Icon = opt.icon;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setSrcType(opt.id)}
                          className={cn(
                            "inline-flex h-7 items-center gap-1 rounded-md px-2.5 text-xs font-medium transition-all",
                            active
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <Icon className="size-3" />
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* 3. Target Source (Web/API) */}
              {taskCategory === "web_src" ? (
                <div className="space-y-3 rounded-xl border border-border/80 bg-muted/15 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Label className="text-xs font-medium">目标来源</Label>
                    <div className="flex flex-wrap items-center gap-1 rounded-lg bg-muted/60 p-0.5">
                      {SOURCE_OPTIONS.map((opt) => {
                        const active = targetSource === opt.id;
                        const Icon = opt.icon;
                        return (
                          <button
                            key={opt.id}
                            type="button"
                            onClick={() => setTargetSource(opt.id)}
                            className={cn(
                              "inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition-all",
                              active
                                ? "bg-background text-foreground shadow-xs"
                                : "text-muted-foreground hover:text-foreground",
                            )}
                          >
                            <Icon className="size-3" />
                            {opt.title}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {(targetSource === "fofa" || targetSource === "both") && (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-1">
                          {ENGINES.map((eng) => {
                            const active = engine === eng.id;
                            const keySet = Boolean(settings?.engines?.[eng.id]?.key_set);
                            return (
                              <button
                                key={eng.id}
                                type="button"
                                onClick={() => setEngine(eng.id)}
                                className={cn(
                                  "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-all",
                                  active
                                    ? "border-primary bg-primary text-primary-foreground"
                                    : "border-border bg-background hover:bg-muted/60",
                                )}
                              >
                                <span>{eng.label}</span>
                                <span
                                  className={cn(
                                    "size-1.5 rounded-full",
                                    keySet ? (active ? "bg-emerald-300" : "bg-emerald-500") : "bg-muted-foreground/35",
                                  )}
                                />
                              </button>
                            );
                          })}
                        </div>
                        {!selectedEngineConfigured && settings ? (
                          <Link
                            href="/system/settings"
                            className="inline-flex items-center gap-1 text-[11px] text-amber-600 hover:underline dark:text-amber-400"
                          >
                            <AlertTriangle className="size-3" /> 配置 API Key
                          </Link>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-1">
                        {QUERY_TEMPLATES[srcType].map((tpl) => (
                          <button
                            key={tpl.label}
                            type="button"
                            onClick={() => setFofaQuery(tpl.query)}
                            className="rounded-md border border-border/70 bg-background px-2 py-0.5 text-[11px] text-muted-foreground hover:border-primary/40 hover:text-foreground"
                          >
                            {tpl.label}
                          </button>
                        ))}
                      </div>

                      <Input
                        value={fofaQuery}
                        onChange={(e) => setFofaQuery(e.target.value)}
                        placeholder='domain="example.com" && status_code="200"'
                        className="h-9 bg-background font-mono text-xs"
                      />

                      {queryParsed ? (
                        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] text-emerald-700 dark:text-emerald-300">
                          {queryParsed.syntax_mismatch || queryParsed.issues?.[0] || queryParsed.summary || "查询语法校验通过"}
                        </div>
                      ) : null}
                    </div>
                  )}

                  {targetSource !== "fofa" && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] text-muted-foreground">
                          每行一条授权 URL / 域名 / IP
                        </span>
                        <div className="flex items-center gap-2">
                          {targetsParsed ? (
                            <Badge variant="secondary" className="h-5 text-[10px] font-normal">
                              有效 {targetsParsed.valid} 条
                            </Badge>
                          ) : null}
                          {manualLines.length > 0 ? (
                            <button
                              type="button"
                              onClick={() => setManualText("")}
                              className="text-[11px] text-muted-foreground hover:text-foreground"
                            >
                              清空
                            </button>
                          ) : null}
                        </div>
                      </div>
                      <Textarea
                        rows={4}
                        value={manualText}
                        onChange={(e) => setManualText(e.target.value)}
                        placeholder={"https://app.example.com\nhttps://api.example.com"}
                        className="bg-background font-mono text-xs leading-relaxed"
                      />
                    </div>
                  )}
                </div>
              ) : null}

              {/* 4. Drag & Drop Attachments + Brief */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDraggingFiles(true);
                }}
                onDragLeave={() => setIsDraggingFiles(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDraggingFiles(false);
                  if (e.dataTransfer.files?.length) void handleUploadAttachments(e.dataTransfer.files);
                }}
                className={cn(
                  "space-y-3 rounded-xl border border-dashed p-4 transition-colors",
                  isDraggingFiles
                    ? "border-primary bg-primary/5 ring-2 ring-primary/15"
                    : "border-border/80 bg-muted/10",
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="font-medium text-xs">
                      {isAgentDrivenCategory ? `上传${currentCatCard.title}安装包` : "附件与评估说明（可选）"}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      拖拽或选择源码包、OpenAPI、`.apk`、`.wxapkg` 或固件镜像，启动后自动解析。
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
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
                      className="h-8 gap-1.5 text-xs"
                      disabled={uploadingFiles}
                      onClick={() => fileInputRef.current?.click()}
                    >
                      {uploadingFiles ? (
                        <Loader2 className="size-3.5 animate-spin" />
                      ) : (
                        <Upload className="size-3.5" />
                      )}
                      {uploadingFiles ? "上传中…" : "选择文件"}
                    </Button>
                  </div>
                </div>

                {taskCategory === "firmware_device" ? (
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <span>测绘检索语法引擎：</span>
                    <Select value={engine} onValueChange={setEngine}>
                      <SelectTrigger className="h-7 w-28 bg-background text-xs uppercase">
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

                {attachments.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {attachments.map((att) => (
                      <div
                        key={att.attachment_id}
                        className="inline-flex items-center gap-1.5 rounded-lg border bg-background px-2.5 py-1 text-xs"
                      >
                        <FileArchive className="size-3.5 text-primary" />
                        <span className="max-w-[180px] truncate font-medium">{att.filename}</span>
                        <span className="text-[11px] text-muted-foreground">{fmtBytes(att.size_bytes)}</span>
                        <button
                          type="button"
                          className="text-muted-foreground hover:text-destructive"
                          onClick={() =>
                            setAttachments((prev) => prev.filter((x) => x.attachment_id !== att.attachment_id))
                          }
                        >
                          <X className="size-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                ) : null}

                <Textarea
                  rows={2}
                  value={taskBrief}
                  onChange={(e) => setTaskBrief(e.target.value)}
                  placeholder="补充业务重点、授权备注或目标特征描述（可选）…"
                  className="bg-background text-xs leading-relaxed"
                />
              </div>

              {/* 5. Collapsible Advanced Config */}
              <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} className="rounded-xl border border-border/75 bg-card">
                <CollapsibleTrigger className="flex w-full items-center gap-2 px-4 py-3 text-left text-xs font-medium hover:bg-muted/30">
                  <ChevronRight
                    className={cn("size-3.5 text-muted-foreground transition-transform", advancedOpen && "rotate-90")}
                  />
                  <span>高级参数 · 关注方向 · 合规边界 · 预算</span>
                  <span className="ml-auto font-mono text-[11px] font-normal text-muted-foreground">
                    并发 {concurrency} · 深挖 {deepenCap}
                  </span>
                </CollapsibleTrigger>
                <CollapsibleContent className="space-y-4 border-t border-border/60 p-4">
                  <div className="space-y-1.5">
                    <Label className="text-[11px] text-muted-foreground">重点关注漏洞方向</Label>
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
                              "rounded-lg border px-2 py-1 text-[11px] transition-colors",
                              active
                                ? "border-primary bg-primary text-primary-foreground"
                                : "border-border bg-background text-muted-foreground hover:text-foreground",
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
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="flex items-center gap-1 font-medium text-muted-foreground">
                          <Wrench className="size-3" /> 自定义工具
                        </span>
                        <Link href="/system/tools" className="text-primary hover:underline">
                          管理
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
                                "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px]",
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

                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="space-y-1">
                      <Label className="text-[11px] text-muted-foreground">并发数</Label>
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
                      <Label className="text-[11px] text-muted-foreground">深挖轮次</Label>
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
                      <Label className="text-[11px] text-muted-foreground">Token 上限</Label>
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
                      <Label className="text-[11px] text-muted-foreground">USD 上限</Label>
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

                  <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-medium">流量与合规约束</span>
                      <div className="flex items-center gap-3">
                        <label className="flex cursor-pointer items-center gap-1.5 text-[11px]">
                          <Switch checked={profDryRun} onCheckedChange={setProfDryRun} />
                          仅只读请求
                        </label>
                        <label className="flex cursor-pointer items-center gap-1.5 text-[11px]">
                          <Switch checked={profSubprocessProxy} onCheckedChange={setProfSubprocessProxy} />
                          子进程代理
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
                        placeholder="测试标识 Header"
                        value={profHandle}
                        onChange={(e) => setProfHandle(e.target.value)}
                        className="h-8 bg-background text-xs"
                      />
                      <Input
                        type="number"
                        min={0}
                        step={0.5}
                        placeholder="限速 RPS"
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
                        <span className="text-muted-foreground">-</span>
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
                      placeholder="禁测域名黑名单（如 *.pay.example.com）"
                      value={profDeniedHosts}
                      onChange={(e) => setProfDeniedHosts(e.target.value)}
                      className="bg-background font-mono text-xs"
                    />
                  </div>

                  <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2 text-xs">
                    <span className="flex items-center gap-1.5">
                      <Flag className="size-3.5 text-primary" /> 自动生成验收目标闸门
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-7 gap-1 text-[11px]"
                        disabled={suggestingGoals}
                        onClick={() => void handlePreviewGoals()}
                      >
                        <Sparkles className="size-3" /> 预览
                      </Button>
                      <Switch checked={autoGoals} onCheckedChange={setAutoGoals} />
                    </div>
                  </div>
                </CollapsibleContent>
              </Collapsible>
            </div>

            {/* Right Summary & Guardrails Rail */}
            <aside className="space-y-4 bg-muted/15 p-5">
              {/* Live Summary */}
              <div className="space-y-2.5 rounded-xl border border-border/80 bg-card p-3.5">
                <div className="font-medium text-xs text-muted-foreground">任务摘要</div>
                <dl className="space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-muted-foreground">类型</dt>
                    <dd className="font-medium">{currentCatCard.title}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-muted-foreground">标准</dt>
                    <dd className="font-medium">{srcType === "edusrc" ? "EduSRC 高校" : "企业授权"}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-muted-foreground">目标</dt>
                    <dd className="truncate font-mono text-[11px]">{validTargetSummary}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-muted-foreground">红线</dt>
                    <dd className="font-medium text-amber-600 dark:text-amber-400">
                      已启用 {effectiveGuardCount} 项
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Guardrail Redline Chips */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 font-medium text-xs">
                  <ShieldAlert className="size-3.5 text-amber-500" />
                  <span>操作红线（禁止）</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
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
                          "rounded-full border px-2.5 py-1 text-[11px] transition-colors",
                          active
                            ? "border-amber-500/50 bg-amber-500/12 font-medium text-amber-700 dark:text-amber-300"
                            : "border-border bg-background text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {op.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Collapsible Encrypted Credential Vault */}
              <Collapsible open={vaultOpen} onOpenChange={setVaultOpen} className="rounded-xl border border-border/80 bg-card">
                <CollapsibleTrigger className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-medium hover:bg-muted/30">
                  <span className="flex items-center gap-1.5">
                    <KeyRound className="size-3.5 text-primary" />
                    加密凭据保险库
                  </span>
                  <ChevronRight
                    className={cn("size-3.5 text-muted-foreground transition-transform", vaultOpen && "rotate-90")}
                  />
                </CollapsibleTrigger>
                <CollapsibleContent className="space-y-2.5 border-t border-border/60 p-3">
                  <label className="flex cursor-pointer items-center justify-between text-[11px]">
                    <span className="text-muted-foreground">启用多角色登录凭据</span>
                    <Switch checked={enableVaultCreds} onCheckedChange={setEnableVaultCreds} />
                  </label>

                  {enableVaultCreds ? (
                    <div className="space-y-2">
                      {vaultRoles.map((role, idx) => (
                        <div key={role.id} className="space-y-1.5 rounded-lg border bg-muted/20 p-2 text-xs">
                          <div className="flex items-center gap-1.5">
                            <Input
                              className="h-7 flex-1 font-mono text-[11px]"
                              placeholder="角色名"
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
                              <SelectTrigger className="h-7 w-[88px] text-[11px]">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="json">JSON</SelectItem>
                                <SelectItem value="form">表单</SelectItem>
                                <SelectItem value="cookie">Cookie</SelectItem>
                                <SelectItem value="bearer">Token</SelectItem>
                              </SelectContent>
                            </Select>
                            {vaultRoles.length > 1 ? (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="size-6 text-destructive"
                                onClick={() => setVaultRoles((prev) => prev.filter((_, i) => i !== idx))}
                              >
                                <Trash2 className="size-3" />
                              </Button>
                            ) : null}
                          </div>
                          {role.auth_kind === "cookie" || role.auth_kind === "bearer" ? (
                            <Input
                              className="h-7 font-mono text-[11px]"
                              placeholder="粘贴 Cookie / Token"
                              value={role.cookies_or_token}
                              onChange={(e) =>
                                setVaultRoles((prev) =>
                                  prev.map((r, i) => (i === idx ? { ...r, cookies_or_token: e.target.value } : r)),
                                )
                              }
                            />
                          ) : (
                            <div className="space-y-1">
                              <Input
                                className="h-7 text-[11px]"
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
                                className="h-7 text-[11px]"
                                placeholder="密码（AES 加密）"
                                value={role.password}
                                onChange={(e) =>
                                  setVaultRoles((prev) =>
                                    prev.map((r, i) => (i === idx ? { ...r, password: e.target.value } : r)),
                                  )
                                }
                              />
                              <Input
                                className="h-7 font-mono text-[11px]"
                                placeholder="登录 URL（可选）"
                                value={role.login_url}
                                onChange={(e) =>
                                  setVaultRoles((prev) =>
                                    prev.map((r, i) => (i === idx ? { ...r, login_url: e.target.value } : r)),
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
                        className="h-7 w-full gap-1 text-[11px]"
                        onClick={() =>
                          setVaultRoles((prev) => [
                            ...prev,
                            makeEmptyRole(prev.length === 1 ? "user_b" : `role_${prev.length + 1}`),
                          ])
                        }
                      >
                        <Plus className="size-3" /> 添加对比角色
                      </Button>
                    </div>
                  ) : null}

                  <button
                    type="button"
                    onClick={() => setBatchAuthOpen((v) => !v)}
                    className="w-full text-left text-[11px] text-primary hover:underline"
                  >
                    {batchAuthOpen ? "收起批量粘贴" : "批量粘贴 Cookie/Token"}
                  </button>
                  {batchAuthOpen ? (
                    <div className="space-y-1.5">
                      <Textarea
                        rows={2}
                        className="bg-background font-mono text-[11px]"
                        placeholder="https://app.example.com Cookie: sid=xxx"
                        value={authText}
                        onChange={(e) => setAuthText(e.target.value)}
                      />
                      {authParsed ? (
                        <Badge variant="secondary" className="text-[10px]">
                          已识别 {authParsed.parsed} 条
                        </Badge>
                      ) : null}
                    </div>
                  ) : null}
                </CollapsibleContent>
              </Collapsible>
            </aside>
          </div>

          {/* Sticky Footer */}
          <SheetFooter className="shrink-0 flex-row flex-wrap items-center justify-between gap-3 border-t border-border/75 bg-card/90 px-6 py-3.5 backdrop-blur-sm">
            {!isEdit ? (
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
                <Switch checked={startImmediately} onCheckedChange={setStartImmediately} />
                <span>创建后立即启动</span>
              </label>
            ) : (
              <span className="text-xs text-muted-foreground">修改将立即同步至当前任务</span>
            )}

            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
                取消
              </Button>
              <Button type="submit" size="sm" disabled={creating || uploadingFiles}>
                {creating ? (
                  <>
                    <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                    {isEdit ? "保存中…" : "创建中…"}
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
