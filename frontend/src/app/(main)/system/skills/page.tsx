"use client";

import * as React from "react";
import {
  BookOpen,
  Download,
  FilePlus,
  FileText,
  Plus,
  RefreshCw,
  Save,
  Search,
  Sparkles,
  Trash2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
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
import { type SkillPackageItem, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

const KB_CATEGORY_LABELS: Record<string, string> = {
  rules: "方法论规则",
  kb: "测试手册",
  user: "实战蒸馏",
};

export default function SkillsStudioPage() {
  const uploadRef = React.useRef<HTMLInputElement>(null);
  const [skills, setSkills] = React.useState<SkillPackageItem[]>([]);
  const [search, setSearch] = React.useState("");
  const [selectedSkillName, setSelectedSkillName] = React.useState<string | null>(null);
  const [selectedPath, setSelectedPath] = React.useState<string>("SKILL.md");

  const [fileContent, setFileContent] = React.useState("");
  const [fileLoading, setFileLoading] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  const [savingFile, setSavingFile] = React.useState(false);

  const [newSkillOpen, setNewSkillOpen] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newTitle, setNewTitle] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newTags, setNewTags] = React.useState("web, api");
  const [newBody, setNewBody] = React.useState("");
  const [creatingSkill, setCreatingSkill] = React.useState(false);
  const [uploadingZip, setUploadingZip] = React.useState(false);
  const [pendingDeleteSkill, setPendingDeleteSkill] = React.useState<string | null>(null);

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

  const loadSkills = React.useCallback(async () => {
    try {
      const res = await riddleApi.listSkillPackages();
      const list = res.items ?? [];
      setSkills(list);
      if (list.length > 0 && !selectedSkillName) setSelectedSkillName(list[0].name);
    } catch {}
  }, [selectedSkillName]);

  const loadKnowledge = React.useCallback(async () => {
    try {
      setKbItems(await riddleApi.listKnowledge({ category: kbCategory, q: kbSearch.trim() || undefined }));
    } catch {}
  }, [kbCategory, kbSearch]);

  React.useEffect(() => {
    void loadSkills();
  }, [loadSkills]);

  React.useEffect(() => {
    void loadKnowledge();
  }, [loadKnowledge]);

  React.useEffect(() => {
    if (!selectedSkillName || !selectedPath) return;
    setFileLoading(true);
    riddleApi
      .readSkillPackageFile(selectedSkillName, selectedPath)
      .then((res) => {
        setFileContent(res.content ?? "");
        setDirty(false);
      })
      .catch(() => setFileContent(""))
      .finally(() => setFileLoading(false));
  }, [selectedSkillName, selectedPath]);

  const saveFile = React.useCallback(async () => {
    if (!selectedSkillName || !selectedPath) return;
    setSavingFile(true);
    try {
      await riddleApi.writeSkillPackageFile(selectedSkillName, selectedPath, fileContent);
      setDirty(false);
      toast.success("已保存");
      await loadSkills();
    } catch (err) {
      toast.error(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingFile(false);
    }
  }, [selectedSkillName, selectedPath, fileContent, loadSkills]);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && dirty) {
        e.preventDefault();
        void saveFile();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [dirty, saveFile]);

  const filteredSkills = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return skills;
    return skills.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        (s.title || "").toLowerCase().includes(q) ||
        (s.description || "").toLowerCase().includes(q),
    );
  }, [skills, search]);

  const activeSkill = skills.find((s) => s.name === selectedSkillName) ?? null;

  const handleUploadZip = async (file: File | null) => {
    if (!file) return;
    setUploadingZip(true);
    try {
      const res = await riddleApi.importSkillPackageZip(file, true);
      toast.success(`已导入 ${res.imported.join(", ")}`);
      await loadSkills();
      if (res.imported[0]) {
        setSelectedSkillName(res.imported[0]);
        setSelectedPath("SKILL.md");
      }
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploadingZip(false);
      if (uploadRef.current) uploadRef.current.value = "";
    }
  };

  const handleCreateSkill = async () => {
    if (!newName.trim() || !newDesc.trim()) {
      toast.error("请填写英文标识与描述");
      return;
    }
    setCreatingSkill(true);
    try {
      const slug = newName.trim().toLowerCase();
      const res = await riddleApi.createSkillPackage({
        name: slug,
        title: newTitle.trim() || slug,
        description: newDesc.trim(),
        tags: newTags.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean),
        content: newBody.trim() || undefined,
      });
      toast.success(`已创建 ${res.skill.name}`);
      setNewSkillOpen(false);
      setNewName("");
      setNewTitle("");
      setNewDesc("");
      setNewBody("");
      await loadSkills();
      setSelectedSkillName(res.skill.name);
      setSelectedPath("SKILL.md");
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setCreatingSkill(false);
    }
  };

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
    <WorkspacePage
      title="技能与知识库"
      description="统一维护可按需加载的多文件 Skill 包与实战蒸馏知识条目。"
      actions={
        <>
          <input ref={uploadRef} type="file" accept=".zip,application/zip" className="hidden" onChange={(e) => void handleUploadZip(e.target.files?.[0] ?? null)} />
          <Button variant="outline" size="sm" disabled={uploadingZip} onClick={() => uploadRef.current?.click()}>
            <Upload className="mr-1.5 size-3.5" /> {uploadingZip ? "导入中…" : "导入 .zip"}
          </Button>
          <Button size="sm" onClick={() => setNewSkillOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 新建 Skill
          </Button>
        </>
      }
    >
      <Tabs defaultValue="skills" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="skills" className="h-7 gap-1.5 px-3 text-xs">
            <Sparkles className="size-3.5" /> 技能包 ({skills.length})
          </TabsTrigger>
          <TabsTrigger value="knowledge" className="h-7 gap-1.5 px-3 text-xs">
            <BookOpen className="size-3.5" /> 蒸馏知识 ({kbItems.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="skills">
          <SplitPane
            className="min-h-[560px] lg:grid-cols-[290px_minmax(0,1fr)]"
            left={
              <>
                <div className="shrink-0 border-b border-border/70 bg-muted/15 p-3">
                  <div className="relative">
                    <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                    <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索技能包…" className="h-8 bg-background pl-8 text-xs" />
                  </div>
                </div>
                <div className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
                  {filteredSkills.length === 0 ? (
                    <div className="p-5">
                      <EmptyCanvas icon={Sparkles} title="暂无技能包" description="点击右上角新建或导入 .zip 技能包。" />
                    </div>
                  ) : (
                    filteredSkills.map((s) => (
                      <button
                        key={s.name}
                        type="button"
                        onClick={() => {
                          setSelectedSkillName(s.name);
                          setSelectedPath("SKILL.md");
                        }}
                        className={cn(
                          "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                          selectedSkillName === s.name ? "bg-primary/8" : "hover:bg-muted/40",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono font-semibold text-xs">{s.name}</span>
                          {s.calls > 0 ? (
                            <Badge variant="secondary" className="h-4 px-1 font-mono text-[9px]">
                              {s.calls}
                            </Badge>
                          ) : null}
                        </div>
                        <div className="line-clamp-1 text-[11px] text-muted-foreground">{s.description || s.title}</div>
                      </button>
                    ))
                  )}
                </div>
              </>
            }
            right={
              !activeSkill ? (
                <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
                  选择左侧技能包查看或编辑文件。
                </div>
              ) : (
                <div className="flex min-h-0 flex-1 flex-col">
                  <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border/70 bg-muted/10 px-4 py-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-sm">{activeSkill.name}</span>
                        {dirty ? (
                          <Badge variant="outline" className="border-amber-500 text-amber-600 text-[10px]">
                            未保存
                          </Badge>
                        ) : null}
                      </div>
                      <div className="truncate text-[11px] text-muted-foreground">{activeSkill.description}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 gap-1 text-xs"
                        onClick={async () => {
                          const fn = window.prompt("新建文件名（例如 references/cheatsheet.md）：");
                          if (!fn || !fn.trim()) return;
                          await riddleApi.writeSkillPackageFile(activeSkill.name, fn.trim(), `# ${fn.trim()}\n`);
                          await loadSkills();
                          setSelectedPath(fn.trim());
                        }}
                      >
                        <FilePlus className="size-3" /> 新文件
                      </Button>
                      <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" onClick={() => void riddleApi.exportSkillPackageZip(activeSkill.name)}>
                        <Download className="size-3" /> 导出
                      </Button>
                      <Button size="sm" variant="ghost" className="h-7 text-destructive text-xs" onClick={() => setPendingDeleteSkill(activeSkill.name)}>
                        <Trash2 className="size-3.5" />
                      </Button>
                      <Button size="sm" className="h-7 gap-1 text-xs" disabled={!dirty || savingFile} onClick={() => void saveFile()}>
                        <Save className="size-3" /> {savingFile ? "保存中…" : "保存"}
                      </Button>
                    </div>
                  </div>

                  {/* File Tabs */}
                  <div className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-border/60 bg-muted/20 px-3 py-1.5">
                    {(activeSkill.entries || ["SKILL.md"])
                      .filter((e) => !e.endsWith("/"))
                      .map((entry) => (
                        <button
                          key={entry}
                          type="button"
                          onClick={() => setSelectedPath(entry)}
                          className={cn(
                            "inline-flex shrink-0 items-center gap-1 rounded-md px-2.5 py-1 font-mono text-[11px] transition-colors",
                            selectedPath === entry ? "bg-background font-medium text-primary shadow-xs" : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <FileText className="size-3" />
                          {entry}
                        </button>
                      ))}
                  </div>

                  {fileLoading ? (
                    <div className="flex flex-1 items-center justify-center text-xs text-muted-foreground">读取文件中…</div>
                  ) : (
                    <textarea
                      value={fileContent}
                      onChange={(e) => {
                        setFileContent(e.target.value);
                        setDirty(true);
                      }}
                      className="min-h-[420px] flex-1 resize-none bg-transparent p-5 font-mono text-xs leading-relaxed outline-none"
                    />
                  )}
                </div>
              )
            }
          />
        </TabsContent>

        <TabsContent value="knowledge" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                <Input className="h-8 bg-background pl-8 text-xs" placeholder="检索知识…" value={kbSearch} onChange={(e) => setKbSearch(e.target.value)} />
              </div>
              <Select value={kbCategory} onValueChange={setKbCategory}>
                <SelectTrigger className="h-8 w-36 bg-background text-xs">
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
                className="h-8 text-xs"
                disabled={syncingKb}
                onClick={async () => {
                  setSyncingKb(true);
                  try {
                    const res = await riddleApi.syncKnowledge();
                    toast.success(`已同步 ${res.synced ?? 0} 条`);
                    await loadKnowledge();
                  } finally {
                    setSyncingKb(false);
                  }
                }}
              >
                <RefreshCw className={cn("mr-1.5 size-3.5", syncingKb && "animate-spin")} /> 同步磁盘
              </Button>
              <Button size="sm" className="h-8 text-xs" onClick={() => void openKbSheet()}>
                <Plus className="mr-1.5 size-3.5" /> 新建条目
              </Button>
            </div>
          </div>

          {kbItems.length === 0 ? (
            <EmptyCanvas icon={BookOpen} title="暂无知识条目" description="漏洞采纳后可一键蒸馏沉淀至此。" />
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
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
                      "flex cursor-pointer flex-col gap-2 rounded-xl border border-border/80 bg-card p-4 transition-all hover:border-primary/40",
                      !enabled && "opacity-60",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-semibold text-xs">{String(it.name ?? it.match_key ?? id)}</span>
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {KB_CATEGORY_LABELS[cat] ?? cat}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-muted-foreground">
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
        </TabsContent>
      </Tabs>

      <Sheet open={newSkillOpen} onOpenChange={setNewSkillOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>新建 Skill 包</SheetTitle>
            <SheetDescription>创建包含 SKILL.md 的多文件技能包。</SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto px-5 py-4">
            <div className="space-y-1">
              <Label className="text-xs">英文标识 *</Label>
              <Input className="font-mono text-xs" placeholder="jwt-deep-audit" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className="text-xs">标题</Label>
                <Input className="text-xs" value={newTitle} onChange={(e) => setNewTitle(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">标签</Label>
                <Input className="font-mono text-xs" value={newTags} onChange={(e) => setNewTags(e.target.value)} />
              </div>
            </div>
            <div className="space-y-1">
              <Label className="text-xs">描述 *</Label>
              <Textarea rows={2} className="text-xs" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
            </div>
            <div className="flex flex-1 flex-col space-y-1">
              <Label className="text-xs">SKILL.md 正文</Label>
              <Textarea className="min-h-40 flex-1 font-mono text-xs" value={newBody} onChange={(e) => setNewBody(e.target.value)} />
            </div>
          </div>
          <SheetFooter className="flex-row justify-end gap-2 border-t px-5 py-3">
            <Button variant="outline" onClick={() => setNewSkillOpen(false)}>取消</Button>
            <Button disabled={creatingSkill} onClick={() => void handleCreateSkill()}>{creatingSkill ? "创建中…" : "创建"}</Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <Sheet open={kbSheetOpen} onOpenChange={setKbSheetOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-4 overflow-y-auto sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editKbId ? "编辑知识条目" : "新建知识条目"}</SheetTitle>
            <SheetDescription>命中触发词时自动注入上下文。</SheetDescription>
          </SheetHeader>
          <div className="space-y-3 text-xs">
            <Input placeholder="标题" value={editKbTitle} onChange={(e) => setEditKbTitle(e.target.value)} />
            <div className="grid grid-cols-2 gap-2.5">
              <Select value={editKbCategory} onValueChange={setEditKbCategory}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="user">实战蒸馏</SelectItem>
                  <SelectItem value="kb">测试手册</SelectItem>
                  <SelectItem value="rules">方法论规则</SelectItem>
                </SelectContent>
              </Select>
              <Input placeholder="触发关键词" value={editKbKeyword} onChange={(e) => setEditKbKeyword(e.target.value)} />
            </div>
            <Textarea rows={14} className="font-mono text-xs" value={editKbContent} onChange={(e) => setEditKbContent(e.target.value)} />
            <div className="flex gap-2">
              {editKbId ? (
                <Button
                  variant="outline"
                  className="text-destructive"
                  onClick={async () => {
                    await riddleApi.deleteIntel(editKbId);
                    setKbSheetOpen(false);
                    toast.success("已删除");
                    await loadKnowledge();
                  }}
                >
                  删除
                </Button>
              ) : null}
              <Button
                className="ml-auto"
                onClick={async () => {
                  if (!editKbTitle.trim() || !editKbContent.trim()) return;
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
                  toast.success("已保存");
                  setKbSheetOpen(false);
                  await loadKnowledge();
                }}
              >
                <Save className="mr-1.5 size-3.5" /> 保存
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <AlertDialog open={Boolean(pendingDeleteSkill)} onOpenChange={(o) => !o && setPendingDeleteSkill(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除 Skill「{pendingDeleteSkill}」？</AlertDialogTitle>
            <AlertDialogDescription>此操作不可恢复。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={async () => {
                if (!pendingDeleteSkill) return;
                await riddleApi.deleteSkillPackageOrPath(pendingDeleteSkill, "");
                toast.success("已删除");
                setSelectedSkillName(null);
                setPendingDeleteSkill(null);
                await loadSkills();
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
