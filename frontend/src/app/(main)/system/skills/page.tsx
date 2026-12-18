"use client";

import * as React from "react";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  ChevronRight,
  Download,
  FileCode2,
  FilePlus,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  LayoutGrid,
  Plus,
  RefreshCw,
  Save,
  Search,
  Sparkles,
  Trash2,
  Upload,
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
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type AgentProfileItem,
  type SkillPackageDetail,
  type SkillPackageItem,
  riddleApi,
} from "@/lib/riddle-api";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

function fmtTime(ts?: string): string {
  if (!ts) return "从未调用";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

interface TreeNode {
  name: string;
  path: string;
  type: "file" | "dir";
  children: TreeNode[];
}

function buildTree(entries: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();

  const ensureDir = (dirPath: string): TreeNode[] => {
    if (dirMap.has(dirPath)) return dirMap.get(dirPath)!.children;
    const parts = dirPath.split("/").filter(Boolean);
    let nodes = root;
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!dirMap.has(cur)) {
        const d: TreeNode = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(d);
        dirMap.set(cur, d);
      }
      nodes = dirMap.get(cur)!.children;
    }
    return nodes;
  };

  for (const raw of [...entries].sort()) {
    if (raw.endsWith("/")) {
      ensureDir(raw.slice(0, -1));
    } else {
      const parts = raw.split("/").filter(Boolean);
      const fname = parts.pop();
      if (!fname) continue;
      const parentNodes = parts.length > 0 ? ensureDir(parts.join("/")) : root;
      parentNodes.push({ name: fname, path: raw, type: "file", children: [] });
    }
  }

  const sortNodes = (nodes: TreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      if (a.path === "SKILL.md") return -1;
      if (b.path === "SKILL.md") return 1;
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });
    for (const n of nodes) if (n.children.length > 0) sortNodes(n.children);
  };
  sortNodes(root);
  return root;
}

type SelectedTarget = { skill: string; path: string | null } | null;

type CreatingInline = {
  skill: string;
  inDir: string;
  kind: "file" | "dir";
} | null;

type PendingDelete =
  | { kind: "skill"; skill: string }
  | { kind: "dir"; skill: string; path: string }
  | { kind: "file"; skill: string; path: string }
  | null;

// ── Empty-State Library Overview Dashboard ───────────────────────────────────
function SkillsOverview({
  skills,
  missing,
  onSelect,
}: {
  skills: SkillPackageItem[];
  missing: Array<{ skill_name: string; calls: number; last_seen: string }>;
  onSelect: (name: string) => void;
}) {
  const agg = React.useMemo(() => {
    const totalCalls = skills.reduce((n, s) => n + (s.calls || 0), 0);
    const used = skills.filter((s) => (s.calls || 0) > 0);
    const ranked = [...used].sort((a, b) => b.calls - a.calls);
    const neverUsed = skills.filter((s) => (s.calls || 0) === 0);
    const recent = skills
      .filter((s) => s.last_used)
      .sort((a, b) => (a.last_used < b.last_used ? 1 : -1))
      .slice(0, 6);
    const missingCalls = missing.reduce((n, m) => n + m.calls, 0);
    return {
      totalCalls,
      usedCount: used.length,
      ranked,
      topCalls: ranked[0]?.calls ?? 0,
      neverUsed,
      recent,
      missingCalls,
    };
  }, [skills, missing]);

  if (skills.length === 0) {
    return (
      <div className="flex h-full items-center justify-center">
        <p className="text-muted-foreground text-sm">暂无 Skill，点击左侧「新建 Skill」或「上传压缩包」开始</p>
      </div>
    );
  }

  const stats = [
    { label: "Skill 总数", value: skills.length, hint: `${agg.usedCount} 个被调用过` },
    { label: "累计调用", value: agg.totalCalls },
    {
      label: "未使用",
      value: agg.neverUsed.length,
      hint: agg.neverUsed.length > 0 ? "尚未被智能体按需加载" : "全部用过",
    },
    {
      label: "未命中调用",
      value: agg.missingCalls,
      hint: missing.length > 0 ? `${missing.length} 个不存在的 skill` : "无",
    },
  ];

  return (
    <div className="mx-auto w-full max-w-3xl space-y-6 py-2">
      <div>
        <h2 className="font-semibold text-base">技能库总览</h2>
        <p className="text-muted-foreground text-sm">
          选择左侧的 Skill 查看详情、授权范围与包内文件，或从这里了解整体调用情况。
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-lg border p-3">
            <p className="font-semibold text-2xl tabular-nums">{s.value}</p>
            <p className="font-medium text-xs">{s.label}</p>
            {s.hint ? <p className="mt-0.5 text-[11px] text-muted-foreground">{s.hint}</p> : null}
          </div>
        ))}
      </div>

      <div className="space-y-2">
        <Label className="text-muted-foreground text-xs">调用排行</Label>
        {agg.ranked.length === 0 ? (
          <p className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-xs">
            还没有任何 Skill 调用记录。
          </p>
        ) : (
          <div className="space-y-1.5">
            {agg.ranked.slice(0, 8).map((s) => (
              <button
                key={s.name}
                type="button"
                onClick={() => onSelect(s.name)}
                className="flex w-full items-center gap-3 rounded-md px-2 py-1.5 text-left hover:bg-muted"
              >
                <span className="w-44 shrink-0 truncate font-mono text-xs">{s.name}</span>
                <span className="relative h-2 flex-1 overflow-hidden rounded-full bg-muted">
                  <span
                    className="absolute inset-y-0 left-0 rounded-full bg-primary/70"
                    style={{ width: `${agg.topCalls > 0 ? (s.calls / agg.topCalls) * 100 : 0}%` }}
                  />
                </span>
                <span className="w-16 shrink-0 text-right text-muted-foreground text-xs tabular-nums">
                  {s.calls} 次
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-6 sm:grid-cols-2">
        <div className="space-y-2">
          <Label className="text-muted-foreground text-xs">最近调用</Label>
          {agg.recent.length === 0 ? (
            <p className="text-muted-foreground text-xs">暂无记录。</p>
          ) : (
            <div className="space-y-1">
              {agg.recent.map((s) => (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => onSelect(s.name)}
                  className="flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-muted"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{s.name}</span>
                  <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                    {fmtTime(s.last_used)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2">
          <Label className="text-muted-foreground text-xs">
            未使用的 Skill{agg.neverUsed.length > 0 ? `（${agg.neverUsed.length}）` : ""}
          </Label>
          {agg.neverUsed.length === 0 ? (
            <p className="text-muted-foreground text-xs">所有 Skill 均已被调用过。</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {agg.neverUsed.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)}>
                  <Badge variant="outline" className="cursor-pointer font-mono font-normal text-xs hover:bg-muted">
                    {s.name}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

const KB_CATEGORY_LABELS: Record<string, string> = {
  rules: "方法论规则",
  kb: "测试手册",
  user: "实战蒸馏",
};

export default function SkillsAndKnowledgePage() {
  const t = useT();
  const uploadRef = React.useRef<HTMLInputElement>(null);
  const inlineRef = React.useRef<HTMLInputElement>(null);
  const cancelInlineRef = React.useRef(false);

  const [skills, setSkills] = React.useState<SkillPackageItem[]>([]);
  const [missing, setMissing] = React.useState<Array<{ skill_name: string; calls: number; last_seen: string }>>([]);
  const [agents, setAgents] = React.useState<AgentProfileItem[]>([]);

  // Default to null -> shows clean SkillsOverview just like reference UI!
  const [selected, setSelected] = React.useState<SelectedTarget>(null);
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  const [skillDetail, setSkillDetail] = React.useState<SkillPackageDetail | null>(null);

  // File Editor State (only when selected.path !== null)
  const [fileContent, setFileContent] = React.useState("");
  const [fileLoading, setFileLoading] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  const [savingFile, setSavingFile] = React.useState(false);

  // Inline File/Folder Creation in Tree
  const [creating, setCreating] = React.useState<CreatingInline>(null);
  const [newEntryName, setNewEntryName] = React.useState("");

  // New Skill Drawer State
  const [newSkillOpen, setNewSkillOpen] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newTitle, setNewTitle] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newTags, setNewTags] = React.useState("web, api");
  const [newBody, setNewBody] = React.useState("");
  const [newVisibility, setNewVisibility] = React.useState<string[]>([]);
  const [creatingSkill, setCreatingSkill] = React.useState(false);
  const [uploadingZip, setUploadingZip] = React.useState(false);

  // Delete Confirmation
  const [pendingDelete, setPendingDelete] = React.useState<PendingDelete>(null);
  const [deleting, setDeleting] = React.useState(false);

  // Tab 2: Distilled Knowledge Base
  const [kbItems, setKbItems] = React.useState<Array<Record<string, unknown>>>([]);
  const [kbCategory, setKbCategory] = React.useState("all");
  const [kbSearch, setKbSearch] = React.useState("");
  const [syncingKb, setSyncingKb] = React.useState(false);
  const [kbSheetOpen, setKbSheetOpen] = React.useState(false);
  const [editKbId, setEditKbId] = React.useState<string | null>(null);
  const [editKbTitle, setEditKbTitle] = React.useState("");
  const [editKbCategory, setEditKbCategory] = React.useState("user");
  const [editKbKeyword, setEditKbKeyword] = React.useState("");
  const [editKbContent, setEditKbContent] = React.useState("");
  const [editKbEnabled, setEditKbEnabled] = React.useState(true);

  const loadWorkspace = React.useCallback(async () => {
    const [skRes, agRes] = await Promise.allSettled([
      riddleApi.listSkillPackages(),
      riddleApi.listAgentProfiles(),
    ]);
    if (skRes.status === "fulfilled") {
      setSkills(skRes.value.items ?? []);
      setMissing(skRes.value.missing ?? []);
    }
    if (agRes.status === "fulfilled") setAgents(agRes.value.items ?? []);
  }, []);

  const loadKnowledge = React.useCallback(async () => {
    try {
      const list = await riddleApi.listKnowledge({ category: kbCategory, q: kbSearch.trim() || undefined });
      setKbItems(list);
    } catch {}
  }, [kbCategory, kbSearch]);

  React.useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  React.useEffect(() => {
    void loadKnowledge();
  }, [loadKnowledge]);

  // Load skill detail when root skill is selected
  React.useEffect(() => {
    if (!selected || selected.path !== null) {
      setSkillDetail(null);
      return;
    }
    riddleApi
      .getSkillPackageDetail(selected.skill)
      .then(setSkillDetail)
      .catch(() => setSkillDetail(null));
  }, [selected]);

  // Load file content when a file inside a skill is selected
  React.useEffect(() => {
    if (!selected || selected.path === null) {
      setFileContent("");
      setDirty(false);
      return;
    }
    setFileLoading(true);
    riddleApi
      .readSkillPackageFile(selected.skill, selected.path)
      .then((res) => {
        setFileContent(res.content ?? "");
        setDirty(false);
      })
      .catch(() => toast.error("读取文件失败"))
      .finally(() => setFileLoading(false));
  }, [selected]);

  React.useEffect(() => {
    if (creating) {
      setTimeout(() => inlineRef.current?.focus(), 20);
    }
  }, [creating]);

  const saveFile = React.useCallback(async () => {
    if (!selected || selected.path === null) return;
    setSavingFile(true);
    try {
      await riddleApi.writeSkillPackageFile(selected.skill, selected.path, fileContent);
      setDirty(false);
      toast.success("已保存");
      await loadWorkspace();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingFile(false);
    }
  }, [selected, fileContent, loadWorkspace]);

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && dirty) {
        e.preventDefault();
        void saveFile();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dirty, saveFile]);

  const toggleExpanded = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const ensureExpanded = (skill: string, dirPath: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.add(skill);
      if (dirPath) {
        let cur = "";
        for (const p of dirPath.split("/").filter(Boolean)) {
          cur = cur ? `${cur}/${p}` : p;
          next.add(`${skill}:${cur}`);
        }
      }
      return next;
    });
  };

  const startInlineCreate = (skill: string, inDir: string, kind: "file" | "dir") => {
    cancelInlineRef.current = false;
    ensureExpanded(skill, inDir);
    setCreating({ skill, inDir, kind });
    setNewEntryName("");
  };

  const commitInlineCreate = async () => {
    if (cancelInlineRef.current) {
      cancelInlineRef.current = false;
      return;
    }
    const c = creating;
    const nm = newEntryName.trim();
    setCreating(null);
    setNewEntryName("");
    if (!c || !nm) return;
    const fullPath = c.inDir ? `${c.inDir}/${nm}` : nm;
    try {
      if (c.kind === "dir") {
        await riddleApi.mkdirSkillPackageDir(c.skill, fullPath);
        toast.success(`已创建文件夹：${fullPath}`);
        ensureExpanded(c.skill, fullPath);
      } else {
        await riddleApi.writeSkillPackageFile(c.skill, fullPath, `# ${nm}\n`);
        toast.success(`已创建文件：${fullPath}`);
        setSelected({ skill: c.skill, path: fullPath });
        ensureExpanded(c.skill, c.inDir);
      }
      await loadWorkspace();
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const toggleAgentVisibility = async (agent: AgentProfileItem, skillName: string, on: boolean) => {
    const next = on
      ? Array.from(new Set([...(agent.bound_skills || []), skillName]))
      : (agent.bound_skills || []).filter((x) => x !== skillName);
    try {
      await riddleApi.updateAgentProfile(agent.key, { bound_skills: next });
      toast.success(`${on ? "授予" : "取消"}「${agent.name}」可见`);
      await loadWorkspace();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateSkill = async () => {
    if (!newName.trim() || !newDesc.trim()) {
      toast.error("请填写英文名称与技能描述");
      return;
    }
    setCreatingSkill(true);
    try {
      const slug = newName.trim().toLowerCase();
      const tags = newTags
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await riddleApi.createSkillPackage({
        name: slug,
        title: newTitle.trim() || slug,
        description: newDesc.trim(),
        tags,
        content: newBody.trim() || undefined,
      });
      await Promise.all(
        agents
          .filter((ag) => newVisibility.includes(ag.key))
          .map((ag) =>
            riddleApi.updateAgentProfile(ag.key, {
              bound_skills: Array.from(new Set([...(ag.bound_skills || []), res.skill.name])),
            }),
          ),
      );
      toast.success(`已创建 Skill：${res.skill.name}`);
      setNewSkillOpen(false);
      setNewName("");
      setNewTitle("");
      setNewDesc("");
      setNewBody("");
      setNewVisibility([]);
      await loadWorkspace();
      ensureExpanded(res.skill.name, "");
      setSelected({ skill: res.skill.name, path: null });
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreatingSkill(false);
    }
  };

  const handleUploadZip = async (file: File | null) => {
    if (!file) return;
    setUploadingZip(true);
    try {
      const res = await riddleApi.importSkillPackageZip(file, true);
      toast.success(`已安装 Skill：${res.imported.join(", ")}`);
      await loadWorkspace();
      if (res.imported[0]) {
        ensureExpanded(res.imported[0], "");
        setSelected({ skill: res.imported[0], path: null });
      }
    } catch (err) {
      toast.error(`上传失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploadingZip(false);
      if (uploadRef.current) uploadRef.current.value = "";
    }
  };

  const executePendingDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      if (pendingDelete.kind === "skill") {
        await riddleApi.deleteSkillPackageOrPath(pendingDelete.skill, "");
        toast.success(`已删除 Skill：${pendingDelete.skill}`);
        if (selected?.skill === pendingDelete.skill) setSelected(null);
      } else {
        await riddleApi.deleteSkillPackageOrPath(pendingDelete.skill, pendingDelete.path);
        toast.success(`已删除：${pendingDelete.path}`);
        if (selected?.skill === pendingDelete.skill && selected.path === pendingDelete.path) {
          setSelected({ skill: pendingDelete.skill, path: null });
        }
      }
      await loadWorkspace();
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDeleting(false);
      setPendingDelete(null);
    }
  };

  const renderInlineInput = (indent: number) => (
    <div key="__inline__" className="flex items-center gap-1 py-0.5 pr-2" style={{ paddingLeft: indent }}>
      {creating?.kind === "dir" ? (
        <Folder className="size-3.5 shrink-0 text-amber-500" />
      ) : (
        <FileText className="size-3.5 shrink-0 text-muted-foreground" />
      )}
      <Input
        ref={inlineRef}
        className="h-6 flex-1 px-1.5 py-0 font-mono text-xs"
        placeholder={creating?.kind === "dir" ? "folder-name" : "guide.md"}
        value={newEntryName}
        onChange={(e) => setNewEntryName(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            cancelInlineRef.current = false;
            void commitInlineCreate();
          }
          if (e.key === "Escape") {
            cancelInlineRef.current = true;
            setCreating(null);
            setNewEntryName("");
          }
        }}
        onBlur={() => void commitInlineCreate()}
      />
    </div>
  );

  const renderTree = (nodes: TreeNode[], skillName: string, depth: number): React.ReactNode => {
    const baseIndent = 8 + (depth + 1) * 14;
    return nodes.map((node) => {
      if (node.type === "dir") {
        const key = `${skillName}:${node.path}`;
        const open = expanded.has(key);
        return (
          <div key={node.path}>
            <div
              className="group relative flex cursor-pointer select-none items-center gap-1 rounded py-1 pr-1 text-xs hover:bg-muted"
              style={{ paddingLeft: baseIndent }}
              onClick={() => toggleExpanded(key)}
            >
              <ChevronRight className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
              {open ? (
                <FolderOpen className="size-3.5 shrink-0 text-amber-500" />
              ) : (
                <Folder className="size-3.5 shrink-0 text-amber-500" />
              )}
              <span className="min-w-0 flex-1 truncate">{node.name}</span>
              <span className="absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded bg-muted pl-1 group-hover:flex">
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="新建文件"
                  onClick={(e) => {
                    e.stopPropagation();
                    startInlineCreate(skillName, node.path, "file");
                  }}
                >
                  <FilePlus className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="新建文件夹"
                  onClick={(e) => {
                    e.stopPropagation();
                    startInlineCreate(skillName, node.path, "dir");
                  }}
                >
                  <FolderPlus className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="删除文件夹"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPendingDelete({ kind: "dir", skill: skillName, path: node.path });
                  }}
                >
                  <Trash2 className="size-3 text-destructive" />
                </Button>
              </span>
            </div>
            {open ? (
              <>
                {renderTree(node.children, skillName, depth + 1)}
                {creating?.skill === skillName && creating.inDir === node.path
                  ? renderInlineInput(baseIndent + 14)
                  : null}
              </>
            ) : null}
          </div>
        );
      }

      const isSelected = selected?.skill === skillName && selected.path === node.path;
      const isCode = node.path.startsWith("scripts/") || node.name.endsWith(".py") || node.name.endsWith(".sh");
      return (
        <div
          key={node.path}
          className={cn(
            "group relative flex cursor-pointer select-none items-center gap-1.5 rounded py-1 pr-1 text-xs",
            isSelected ? "bg-accent font-medium text-accent-foreground" : "hover:bg-muted",
          )}
          style={{ paddingLeft: baseIndent + 16 }}
          onClick={() => setSelected({ skill: skillName, path: node.path })}
        >
          {isCode ? (
            <FileCode2 className="size-3.5 shrink-0 text-emerald-500" />
          ) : (
            <FileText className="size-3.5 shrink-0 text-muted-foreground" />
          )}
          <span className="min-w-0 flex-1 truncate font-mono">{node.name}</span>
          {node.path !== "SKILL.md" ? (
            <span
              className={cn(
                "absolute inset-y-0 right-1 hidden items-center rounded pl-1 group-hover:flex",
                isSelected ? "bg-accent" : "bg-muted",
              )}
            >
              <Button
                size="icon"
                variant="ghost"
                className="size-5"
                title="删除文件"
                onClick={(e) => {
                  e.stopPropagation();
                  setPendingDelete({ kind: "file", skill: skillName, path: node.path });
                }}
              >
                <Trash2 className="size-3 text-destructive" />
              </Button>
            </span>
          ) : null}
        </div>
      );
    });
  };

  const selectedSkillObj = selected ? skills.find((s) => s.name === selected.skill) ?? null : null;

  // Distilled KB Drawer Helpers
  const openKbSheet = async (id?: string) => {
    if (!id) {
      setEditKbId(null);
      setEditKbTitle("");
      setEditKbCategory("user");
      setEditKbKeyword("");
      setEditKbContent("");
      setEditKbEnabled(true);
      setKbSheetOpen(true);
      return;
    }
    setEditKbId(id);
    setKbSheetOpen(true);
    try {
      const d = await riddleApi.getKnowledge(id);
      setEditKbTitle(String(d.name ?? d.match_key ?? ""));
      setEditKbCategory(String(d.category ?? "user"));
      setEditKbKeyword(String(d.keyword ?? ""));
      setEditKbContent(String(d.content ?? ""));
      setEditKbEnabled(d.enabled !== false);
    } catch {}
  };

  return (
    <div className="flex flex-1 flex-col gap-4">
      <input
        ref={uploadRef}
        type="file"
        accept=".zip,application/zip"
        className="hidden"
        onChange={(e) => void handleUploadZip(e.target.files?.[0] ?? null)}
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Skill")}</h1>
          <p className="text-muted-foreground text-sm">{t("多文件技能库与蒸馏知识库 · 按 Agent 授权可见")}</p>
        </div>

        {missing.length > 0 ? (
          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="outline">
                <AlertTriangle className="mr-1.5 size-3.5 text-amber-500" />
                {missing.length} 个未命中调用
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <p className="mb-2 text-muted-foreground text-xs">
                智能体点名请求读取但技能库尚不存在的 skill：
              </p>
              <div className="space-y-1">
                {missing.map((m) => (
                  <div key={m.skill_name} className="flex items-center gap-2 text-xs">
                    <code className="min-w-0 flex-1 truncate font-mono">{m.skill_name}</code>
                    <span className="text-muted-foreground tabular-nums">{m.calls} 次</span>
                  </div>
                ))}
              </div>
            </PopoverContent>
          </Popover>
        ) : null}
      </div>

      <Tabs defaultValue="skills" className="flex flex-1 flex-col space-y-3">
        <TabsList className="w-fit">
          <TabsTrigger value="skills">
            <Sparkles className="mr-1.5 size-3.5" /> 技能库（{skills.length}）
          </TabsTrigger>
          <TabsTrigger value="knowledge">
            <BookOpen className="mr-1.5 size-3.5" /> 实战蒸馏知识（{kbItems.length}）
          </TabsTrigger>
        </TabsList>

        {/* ── TAB 1: CLEAN SPLIT SKILL WORKSPACE ── */}
        <TabsContent value="skills" className="flex-1">
          <div className="flex min-h-[620px] flex-col overflow-hidden rounded-xl border bg-card lg:flex-row">
            {/* Left File Tree Sidebar */}
            <div className="flex w-full shrink-0 flex-col border-b lg:w-64 lg:border-r lg:border-b-0">
              <div className="flex flex-col gap-2 border-b p-2.5">
                <Button size="sm" variant="outline" className="w-full" onClick={() => setNewSkillOpen(true)}>
                  <Plus className="mr-1 size-3.5" /> 新建 Skill
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="w-full"
                  disabled={uploadingZip}
                  onClick={() => uploadRef.current?.click()}
                >
                  <Upload className="mr-1 size-3.5" />
                  {uploadingZip ? "上传中…" : "上传压缩包"}
                </Button>
              </div>

              <ScrollArea className="[&>[data-slot=scroll-area-viewport]>div]:!block flex-1">
                <div className="space-y-0.5 p-1.5">
                  <button
                    type="button"
                    onClick={() => setSelected(null)}
                    className={cn(
                      "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs transition-colors",
                      selected === null ? "bg-accent font-medium text-accent-foreground" : "text-muted-foreground hover:bg-muted",
                    )}
                  >
                    <LayoutGrid className="size-3.5 shrink-0" />
                    <span>技能库总览</span>
                  </button>

                  {skills.map((s) => {
                    const isOpen = expanded.has(s.name);
                    const tree = buildTree(s.entries || ["SKILL.md"]);
                    const isSkillRootSelected = selected?.skill === s.name && selected.path === null;
                    return (
                      <div key={s.name}>
                        <div
                          className={cn(
                            "group relative flex cursor-pointer select-none items-center gap-1 rounded px-2 py-1.5 text-xs",
                            isSkillRootSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted",
                          )}
                          onClick={() => {
                            toggleExpanded(s.name);
                            setSelected({ skill: s.name, path: null });
                          }}
                        >
                          <ChevronRight className={cn("size-3.5 shrink-0 transition-transform", isOpen && "rotate-90")} />
                          {isOpen ? (
                            <FolderOpen className="size-3.5 shrink-0 text-blue-500" />
                          ) : (
                            <Folder className="size-3.5 shrink-0 text-blue-500" />
                          )}
                          <span className="min-w-0 flex-1 truncate font-semibold" title={s.name}>
                            {s.name}
                          </span>
                          {s.calls > 0 ? (
                            <span className="shrink-0 rounded bg-muted px-1 text-[10px] text-muted-foreground tabular-nums">
                              {s.calls}
                            </span>
                          ) : null}

                          <span
                            className={cn(
                              "absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded pl-1 group-hover:flex",
                              isSkillRootSelected ? "bg-accent" : "bg-muted",
                            )}
                          >
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-5"
                              title="新建文件"
                              onClick={(e) => {
                                e.stopPropagation();
                                startInlineCreate(s.name, "", "file");
                              }}
                            >
                              <FilePlus className="size-3 text-muted-foreground" />
                            </Button>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-5"
                              title="新建文件夹"
                              onClick={(e) => {
                                e.stopPropagation();
                                startInlineCreate(s.name, "", "dir");
                              }}
                            >
                              <FolderPlus className="size-3 text-muted-foreground" />
                            </Button>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-5"
                              title="删除 Skill"
                              onClick={(e) => {
                                e.stopPropagation();
                                setPendingDelete({ kind: "skill", skill: s.name });
                              }}
                            >
                              <Trash2 className="size-3 text-destructive" />
                            </Button>
                          </span>
                        </div>

                        {isOpen ? (
                          <>
                            {renderTree(tree, s.name, 0)}
                            {creating?.skill === s.name && creating.inDir === "" ? renderInlineInput(22) : null}
                          </>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </ScrollArea>
            </div>

            {/* Right Content Area */}
            <div className="flex flex-1 flex-col overflow-auto p-5">
              {!selected ? (
                <SkillsOverview
                  skills={skills}
                  missing={missing}
                  onSelect={(name) => {
                    ensureExpanded(name, "");
                    setSelected({ skill: name, path: null });
                  }}
                />
              ) : null}

              {/* Selected Skill Detail View (No Raw Editor Wall by Default!) */}
              {selected && selected.path === null && selectedSkillObj ? (
                <div className="max-w-5xl space-y-6">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h2 className="font-mono font-semibold text-base">{selectedSkillObj.name}</h2>
                      <p className="mt-1 text-muted-foreground text-sm">
                        {selectedSkillObj.description || selectedSkillObj.title}
                      </p>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {(selectedSkillObj.tags || []).map((tg) => (
                          <Badge key={tg} variant="outline" className="font-mono font-normal text-xs">
                            {tg}
                          </Badge>
                        ))}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void riddleApi.exportSkillPackageZip(selectedSkillObj.name)}
                      >
                        <Download className="mr-1.5 size-3.5" /> 导出 .zip
                      </Button>
                      <Button
                        size="sm"
                        onClick={() => {
                          ensureExpanded(selectedSkillObj.name, "");
                          setSelected({ skill: selectedSkillObj.name, path: "SKILL.md" });
                        }}
                      >
                        <FileText className="mr-1.5 size-3.5" /> 编辑 SKILL.md
                      </Button>
                    </div>
                  </div>

                  <div className="flex flex-col gap-6 lg:flex-row-reverse lg:items-start">
                    {/* Right Column: Telemetry */}
                    <div className="space-y-2.5 lg:w-80 lg:shrink-0">
                      <Label className="text-muted-foreground text-xs">调用统计</Label>
                      <div className="grid grid-cols-3 gap-2">
                        <div className="rounded-md border p-2.5">
                          <p className="font-semibold text-lg tabular-nums">{selectedSkillObj.calls}</p>
                          <p className="text-muted-foreground text-xs">总调用次数</p>
                        </div>
                        <div className="rounded-md border p-2.5">
                          <p className="font-semibold text-lg tabular-nums">
                            {selectedSkillObj.bound_agents.length}
                          </p>
                          <p className="text-muted-foreground text-xs">授权 Agent</p>
                        </div>
                        <div className="rounded-md border p-2.5">
                          <p className="truncate font-medium text-xs" title={fmtTime(selectedSkillObj.last_used)}>
                            {fmtTime(selectedSkillObj.last_used)}
                          </p>
                          <p className="mt-0.5 text-muted-foreground text-xs">最近调用</p>
                        </div>
                      </div>

                      {skillDetail?.recent_calls?.length ? (
                        <div className="rounded-md border">
                          <div className="border-b px-2.5 py-1.5 text-muted-foreground text-xs">
                            最近 {skillDetail.recent_calls.length} 次调用
                          </div>
                          <div className="max-h-52 divide-y overflow-y-auto">
                            {skillDetail.recent_calls.map((c, idx) => (
                              <div key={idx} className="flex items-center gap-2 px-2.5 py-1.5 text-xs">
                                <span className="text-muted-foreground tabular-nums">{fmtTime(c.created_at)}</span>
                                <Badge variant="outline" className="font-normal">
                                  {c.agent_key || "worker"}
                                </Badge>
                                <span className="ml-auto truncate font-mono text-[11px] text-muted-foreground">
                                  {c.rel_path}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      ) : null}
                    </div>

                    {/* Left Column: Visibility & Package Files */}
                    <div className="space-y-6 lg:min-w-0 lg:flex-1">
                      <div className="space-y-2.5">
                        <Label className="text-muted-foreground text-xs">可见性（按 Agent 授权）</Label>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          {agents.map((ag) => {
                            const checked = (ag.bound_skills || []).includes(selectedSkillObj.name);
                            return (
                              <label
                                key={ag.key}
                                className="flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs hover:bg-muted/40"
                              >
                                <Checkbox
                                  checked={checked}
                                  onCheckedChange={(v) =>
                                    void toggleAgentVisibility(ag, selectedSkillObj.name, v === true)
                                  }
                                />
                                <span className="font-medium">{ag.name}</span>
                                <span className="ml-auto font-mono text-[11px] text-muted-foreground">{ag.key}</span>
                              </label>
                            );
                          })}
                        </div>
                      </div>

                      <div className="space-y-2">
                        <Label className="text-muted-foreground text-xs">包内文件（点击进入编辑）</Label>
                        <div className="flex flex-wrap gap-2">
                          {(selectedSkillObj.entries || ["SKILL.md"])
                            .filter((e) => !e.endsWith("/"))
                            .map((entry) => (
                              <button
                                key={entry}
                                type="button"
                                onClick={() => setSelected({ skill: selectedSkillObj.name, path: entry })}
                                className="flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-mono text-xs transition hover:border-primary/50 hover:bg-muted/40"
                              >
                                <FileText className="size-3.5 text-muted-foreground" />
                                {entry}
                              </button>
                            ))}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              ) : null}

              {/* Selected File Editor View */}
              {selected && selected.path !== null ? (
                <div className="flex h-full flex-col gap-2.5">
                  <div className="flex items-center gap-2 text-xs">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setSelected({ skill: selected.skill, path: null })}
                    >
                      <ArrowLeft className="mr-1 size-3.5" /> 返回概览
                    </Button>
                    <span className="font-medium">{selected.skill}</span>
                    <span className="text-muted-foreground">/</span>
                    <span className="font-mono text-primary">{selected.path}</span>
                    {dirty ? (
                      <Badge variant="outline" className="border-amber-500 text-amber-600 text-[10px]">
                        未保存
                      </Badge>
                    ) : null}
                    <Button
                      size="sm"
                      className="ml-auto h-7 text-xs"
                      disabled={!dirty || savingFile}
                      onClick={() => void saveFile()}
                    >
                      <Save className="mr-1 size-3.5" />
                      {savingFile ? "保存中…" : "保存"}
                    </Button>
                  </div>

                  {fileLoading ? (
                    <p className="py-12 text-center text-muted-foreground text-xs">正在读取文件…</p>
                  ) : (
                    <Textarea
                      className="min-h-[500px] flex-1 resize-none font-mono text-xs leading-relaxed"
                      value={fileContent}
                      onChange={(e) => {
                        setFileContent(e.target.value);
                        setDirty(true);
                      }}
                    />
                  )}
                </div>
              ) : null}
            </div>
          </div>
        </TabsContent>

        {/* ── TAB 2: DISTILLED KNOWLEDGE BASE (CARD GRID + SHEET) ── */}
        <TabsContent value="knowledge" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-60">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder="检索知识标题或触发词…"
                  value={kbSearch}
                  onChange={(e) => setKbSearch(e.target.value)}
                />
              </div>
              <Select value={kbCategory} onValueChange={setKbCategory}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部分类</SelectItem>
                  <SelectItem value="rules">方法论规则</SelectItem>
                  <SelectItem value="kb">测试手册</SelectItem>
                  <SelectItem value="user">实战蒸馏</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={syncingKb}
                onClick={async () => {
                  setSyncingKb(true);
                  try {
                    const res = await riddleApi.syncKnowledge();
                    toast.success(`已同步磁盘条目（共 ${res.synced ?? 0} 条）`);
                    await loadKnowledge();
                  } finally {
                    setSyncingKb(false);
                  }
                }}
              >
                <RefreshCw className={cn("mr-1.5 size-3.5", syncingKb && "animate-spin")} />
                同步磁盘手册
              </Button>
              <Button size="sm" onClick={() => void openKbSheet()}>
                <Plus className="mr-1.5 size-3.5" /> 新建知识条目
              </Button>
            </div>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">实战蒸馏知识清单</CardTitle>
              <CardDescription>点击卡片查看或编辑正文，智能体按触发词自动检索命中</CardDescription>
            </CardHeader>
            <CardContent>
              {kbItems.length === 0 ? (
                <p className="py-8 text-center text-muted-foreground text-sm">暂无匹配的知识条目</p>
              ) : (
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {kbItems.map((it, idx) => {
                    const id = String(it.id ?? idx);
                    const cat = String(it.category ?? "user");
                    const enabled = it.enabled !== false;
                    return (
                      <div
                        key={id}
                        role="button"
                        tabIndex={0}
                        onClick={() => void openKbSheet(id)}
                        className={cn(
                          "flex cursor-pointer flex-col gap-2 rounded-lg border p-3.5 transition hover:border-primary/50",
                          !enabled && "opacity-60",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-medium text-sm">
                            {String(it.name ?? it.match_key ?? id)}
                          </span>
                          <Badge variant="outline" className="shrink-0 text-[10px]">
                            {KB_CATEGORY_LABELS[cat] ?? cat}
                          </Badge>
                        </div>
                        <div className="flex items-center justify-between text-muted-foreground text-xs">
                          <span className="truncate font-mono">{String(it.keyword || "通用匹配")}</span>
                          <div onClick={(e) => e.stopPropagation()}>
                            <Switch
                              checked={enabled}
                              onCheckedChange={async (v) => {
                                await riddleApi.updateKnowledge(id, { enabled: v });
                                await loadKnowledge();
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Sheet 1: New Skill Drawer */}
      <Sheet open={newSkillOpen} onOpenChange={setNewSkillOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>新建 Skill</SheetTitle>
            <SheetDescription>创建包含 SKILL.md、references/ 与 scripts/ 结构的多文件技能包</SheetDescription>
          </SheetHeader>

          <Tabs defaultValue="basic" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="mx-5 mt-3 w-fit">
              <TabsTrigger value="basic">基本信息</TabsTrigger>
              <TabsTrigger value="visibility">
                可见性{newVisibility.length > 0 ? `（${newVisibility.length}）` : ""}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="basic" className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
              <div className="grid gap-1.5">
                <Label className="text-xs">名称（英文目录标识）*</Label>
                <Input
                  className="font-mono text-xs"
                  placeholder="如 sqli-deepdive / custom-jwt-audit"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label className="text-xs">显示标题</Label>
                  <Input
                    className="text-xs"
                    placeholder="如 JWT 鉴权深度审计"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label className="text-xs">标签</Label>
                  <Input
                    className="font-mono text-xs"
                    placeholder="auth, jwt, api"
                    value={newTags}
                    onChange={(e) => setNewTags(e.target.value)}
                  />
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">描述（何时加载该 Skill）*</Label>
                <Textarea
                  rows={2}
                  className="text-xs"
                  placeholder="一句话说明该技能包解决什么场景、何时按需读取。"
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                />
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-1.5">
                <Label className="text-xs">SKILL.md 正文（留空自动生成标准骨架）</Label>
                <Textarea
                  className="min-h-40 flex-1 resize-none font-mono text-xs"
                  placeholder={"## 执行步骤\n\n1. 先采样基线响应\n2. 构造对照载荷验证"}
                  value={newBody}
                  onChange={(e) => setNewBody(e.target.value)}
                />
              </div>
            </TabsContent>

            <TabsContent value="visibility" className="overflow-y-auto px-5 py-4">
              <p className="mb-3 text-muted-foreground text-xs">选中的 Agent 创建后即可见并按需加载此 Skill：</p>
              <div className="grid gap-2">
                {agents.map((ag) => (
                  <label key={ag.key} className="flex cursor-pointer items-center gap-2 rounded border p-2.5 text-xs">
                    <Checkbox
                      checked={newVisibility.includes(ag.key)}
                      onCheckedChange={(on) =>
                        setNewVisibility((cur) => (on ? [...cur, ag.key] : cur.filter((k) => k !== ag.key)))
                      }
                    />
                    <span className="font-medium">{ag.name}</span>
                    <span className="ml-auto font-mono text-muted-foreground">{ag.key}</span>
                  </label>
                ))}
              </div>
            </TabsContent>
          </Tabs>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-5 py-3">
            <Button variant="outline" onClick={() => setNewSkillOpen(false)}>
              取消
            </Button>
            <Button disabled={creatingSkill} onClick={() => void handleCreateSkill()}>
              {creatingSkill ? "创建中…" : "创建"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      {/* Sheet 2: Distilled Knowledge Drawer */}
      <Sheet open={kbSheetOpen} onOpenChange={setKbSheetOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-4 overflow-y-auto sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>{editKbId ? "编辑知识库条目" : "新建实战知识条目"}</SheetTitle>
            <SheetDescription>支持 Markdown 语法，命中触发词时自动注入执行上下文。</SheetDescription>
          </SheetHeader>
          <div className="space-y-3 text-xs">
            <div className="grid gap-1">
              <Label className="text-xs">标题</Label>
              <Input value={editKbTitle} onChange={(e) => setEditKbTitle(e.target.value)} />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-1">
                <Label className="text-xs">分类</Label>
                <Select value={editKbCategory} onValueChange={setEditKbCategory}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="user">实战蒸馏</SelectItem>
                    <SelectItem value="kb">测试手册</SelectItem>
                    <SelectItem value="rules">方法论规则</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1">
                <Label className="text-xs">触发关键词</Label>
                <Input
                  placeholder="shiro, fastjson, CAS"
                  value={editKbKeyword}
                  onChange={(e) => setEditKbKeyword(e.target.value)}
                />
              </div>
            </div>
            <div className="grid gap-1">
              <Label className="text-xs">Markdown 正文</Label>
              <Textarea
                rows={14}
                className="font-mono text-xs"
                value={editKbContent}
                onChange={(e) => setEditKbContent(e.target.value)}
              />
            </div>
            <div className="flex gap-2">
              {editKbId ? (
                <Button
                  variant="outline"
                  className="text-destructive"
                  onClick={async () => {
                    await riddleApi.deleteIntel(editKbId);
                    setKbSheetOpen(false);
                    toast.success("已删除条目");
                    await loadKnowledge();
                  }}
                >
                  <Trash2 className="mr-1.5 size-3.5" /> 删除
                </Button>
              ) : null}
              <Button
                className="ml-auto"
                onClick={async () => {
                  if (!editKbTitle.trim() || !editKbContent.trim()) {
                    toast.error("标题与内容不能为空");
                    return;
                  }
                  if (editKbId) {
                    await riddleApi.updateKnowledge(editKbId, {
                      title: editKbTitle.trim(),
                      category: editKbCategory,
                      keyword: editKbKeyword.trim(),
                      content: editKbContent.trim(),
                      enabled: editKbEnabled,
                    });
                  } else {
                    await riddleApi.createKnowledge({
                      title: editKbTitle.trim(),
                      category: editKbCategory,
                      keyword: editKbKeyword.trim(),
                      content: editKbContent.trim(),
                      enabled: editKbEnabled,
                    });
                  }
                  toast.success("已保存知识条目");
                  setKbSheetOpen(false);
                  await loadKnowledge();
                }}
              >
                <Save className="mr-1.5 size-4" /> 保存
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* Delete Confirmation */}
      <AlertDialog open={Boolean(pendingDelete)} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingDelete?.kind === "skill" && `删除 Skill「${pendingDelete.skill}」？`}
              {pendingDelete?.kind === "dir" && `删除文件夹「${pendingDelete.path}」？`}
              {pendingDelete?.kind === "file" && `删除文件「${pendingDelete.path}」？`}
            </AlertDialogTitle>
            <AlertDialogDescription>此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction disabled={deleting} onClick={() => void executePendingDelete()}>
              {deleting ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
