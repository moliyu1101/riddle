"use client";

import * as React from "react";
import {
  Activity,
  Copy,
  FolderSearch,
  Link2,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, SplitPane, WorkspacePage } from "@/components/riddle-ui";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { riddleApi, riddleFetch, type RiddleFinding, type RiddleTask } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

interface TrafficRow {
  id: string;
  role: string;
  method: string;
  url: string;
  status_code: number;
  request_head: string;
  response_head: string;
  body_sha256: string;
  notes?: string;
  has_passive_alert?: boolean;
  finding_id: string;
  created_at: string;
  snippet?: string;
}

const ROLE_LABELS: Record<string, string> = {
  baseline: "基线",
  proof: "实证",
  verification: "复验",
  supporting: "佐证",
};

function statusTone(code: number): string {
  if (code >= 500) return "text-rose-600 dark:text-rose-400";
  if (code >= 400) return "text-amber-600 dark:text-amber-400";
  if (code >= 200 && code < 300) return "text-emerald-600 dark:text-emerald-400";
  return "text-muted-foreground";
}

function buildCurl(row: TrafficRow): string {
  const lines = (row.request_head || "").split(/\r?\n/).filter(Boolean);
  const headers = lines
    .slice(1)
    .filter((l) => l.includes(":") && !/^host:/i.test(l) && !/^content-length:/i.test(l))
    .map((h) => `-H '${h.replace(/'/g, "'\\''")}'`)
    .join(" ");
  return `curl -i -s -X ${row.method || "GET"} ${headers} '${row.url}'`.replace(/\s+/g, " ").trim();
}

export default function TrafficLedgerPage() {
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [selectedTaskId, setSelectedTaskId] = React.useState("");
  const [trafficEnabled, setTrafficEnabled] = React.useState(false);

  const [items, setItems] = React.useState<TrafficRow[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [roleFilter, setRoleFilter] = React.useState("all");
  const [methodFilter, setMethodFilter] = React.useState("all");
  const [onlySensitive, setOnlySensitive] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [ftsItems, setFtsItems] = React.useState<TrafficRow[] | null>(null);
  const [ftsLoading, setFtsLoading] = React.useState(false);

  const [importOpen, setImportOpen] = React.useState(false);
  const [discoveredDirs, setDiscoveredDirs] = React.useState<string[]>([]);
  const [customDir, setCustomDir] = React.useState("");
  const [importing, setImporting] = React.useState(false);

  const [activeRow, setActiveRow] = React.useState<TrafficRow | null>(null);
  const [taskFindings, setTaskFindings] = React.useState<RiddleFinding[]>([]);
  const [bindFindingId, setBindFindingId] = React.useState("");
  const [bindRole, setBindRole] = React.useState("proof");
  const [binding, setBinding] = React.useState(false);

  React.useEffect(() => {
    Promise.allSettled([riddleApi.listTasks(), riddleApi.getFusionConfig()]).then(([tRes, fRes]) => {
      if (tRes.status === "fulfilled") {
        setTasks(tRes.value);
        if (tRes.value.length > 0) setSelectedTaskId(tRes.value[0].id);
      }
      if (fRes.status === "fulfilled") {
        setTrafficEnabled(Boolean(fRes.value.config.traffic_enabled));
      }
    });
  }, []);

  const loadTraffic = React.useCallback(async () => {
    if (!selectedTaskId) return;
    setLoading(true);
    try {
      const [trRes, fRes] = await Promise.allSettled([
        riddleApi.listFusionTraffic(selectedTaskId, 200),
        riddleApi.listTaskFindings(selectedTaskId, { limit: 100 }),
      ]);
      if (trRes.status === "fulfilled") {
        const list = (trRes.value.items ?? []) as TrafficRow[];
        setItems(list);
        if (list.length > 0 && !activeRow) setActiveRow(list[0]);
      }
      if (fRes.status === "fulfilled") {
        setTaskFindings(Array.isArray(fRes.value) ? fRes.value : fRes.value.items ?? []);
      }
    } catch (err) {
      toast.error(`加载流量失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [selectedTaskId]); // eslint-disable-line react-hooks/exhaustive-deps

  React.useEffect(() => {
    setFtsItems(null);
    setActiveRow(null);
    void loadTraffic();
  }, [loadTraffic]);

  const handleFtsSearch = async () => {
    const q = search.trim();
    if (!q) {
      setFtsItems(null);
      return;
    }
    setFtsLoading(true);
    try {
      const qs = new URLSearchParams({ q, limit: "80" });
      if (selectedTaskId) qs.set("task_id", selectedTaskId);
      const res = await riddleFetch<{ ok: boolean; items: TrafficRow[] }>(`/fusion/traffic/search?${qs.toString()}`);
      setFtsItems(
        (res.items || []).map((it) => ({
          ...it,
          has_passive_alert: Boolean(it.notes && it.notes.includes("被动敏感")),
        })),
      );
    } catch (err) {
      toast.error(`检索失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setFtsLoading(false);
    }
  };

  const displayList = React.useMemo(() => {
    const base = ftsItems ?? items;
    const q = search.trim().toLowerCase();
    return base.filter((it) => {
      if (onlySensitive && !it.has_passive_alert) return false;
      if (roleFilter !== "all" && it.role !== roleFilter) return false;
      if (methodFilter !== "all" && it.method.toUpperCase() !== methodFilter) return false;
      if (ftsItems || !q) return true;
      return (
        it.url.toLowerCase().includes(q) ||
        it.request_head.toLowerCase().includes(q) ||
        (it.notes || "").toLowerCase().includes(q) ||
        it.body_sha256.toLowerCase().includes(q)
      );
    });
  }, [ftsItems, items, onlySensitive, roleFilter, methodFilter, search]);

  const openImportModal = async () => {
    setImportOpen(true);
    try {
      const res = await riddleApi.discoverTrafficDirs();
      setDiscoveredDirs(res.dirs ?? []);
    } catch {
      setDiscoveredDirs([]);
    }
  };

  const handleImport = async (dir = "") => {
    if (!selectedTaskId) {
      toast.error("请先选择任务");
      return;
    }
    setImporting(true);
    try {
      const res = await riddleApi.importTraffic(selectedTaskId, dir);
      toast.success(`扫描 ${res.scanned_rows} 条，新增入库 ${res.imported} 条`);
      setImportOpen(false);
      await loadTraffic();
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImporting(false);
    }
  };

  const handleBind = async () => {
    if (!activeRow || !bindFindingId) return;
    setBinding(true);
    try {
      await riddleApi.bindFusionTraffic(bindFindingId, [activeRow.id], bindRole);
      toast.success("已绑定至漏洞证据链");
      setActiveRow((prev) => (prev ? { ...prev, finding_id: bindFindingId, role: bindRole } : null));
      await loadTraffic();
    } catch (err) {
      toast.error(`绑定失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBinding(false);
    }
  };

  return (
    <WorkspacePage
      fullBleed
      title="实证流量"
      status={
        <Badge variant={trafficEnabled ? "default" : "secondary"} className="text-[10px]">
          <Activity className="mr-1 size-3" />
          {trafficEnabled ? "留痕已开启" : "留痕未开启"}
        </Badge>
      }
      actions={
        <>
          <Select value={selectedTaskId || "__empty__"} onValueChange={(v) => v !== "__empty__" && setSelectedTaskId(v)}>
            <SelectTrigger className="h-8 w-[210px] bg-background text-xs">
              <SelectValue placeholder="选择任务…" />
            </SelectTrigger>
            <SelectContent>
              {tasks.length === 0 ? (
                <SelectItem value="__empty__">暂无任务</SelectItem>
              ) : (
                tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {t.name}
                  </SelectItem>
                ))
              )}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" className="h-8" onClick={() => void openImportModal()}>
            <FolderSearch className="mr-1.5 size-3.5" /> 导入 JSONL
          </Button>
          <Button variant="outline" size="sm" className="h-8" onClick={() => void loadTraffic()}>
            <RefreshCw className="mr-1.5 size-3.5" /> 刷新
          </Button>
        </>
      }
    >
      <SplitPane
        className="rounded-none border-0 lg:grid-cols-[minmax(360px,460px)_minmax(0,1fr)]"
        left={
          <>
            <div className="shrink-0 space-y-2 border-b border-border/70 bg-muted/15 p-3">
              <div className="flex gap-1.5">
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                  <Input
                    value={search}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      if (!e.target.value.trim()) setFtsItems(null);
                    }}
                    onKeyDown={(e) => e.key === "Enter" && void handleFtsSearch()}
                    placeholder="过滤 URL 或回车全文检索…"
                    className="h-8 bg-background pl-8 text-xs"
                  />
                </div>
                <Button size="sm" variant="outline" className="h-8 px-2.5 text-xs" disabled={ftsLoading} onClick={() => void handleFtsSearch()}>
                  {ftsLoading ? <Loader2 className="size-3.5 animate-spin" /> : "FTS5"}
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Select value={roleFilter} onValueChange={setRoleFilter}>
                  <SelectTrigger className="h-7 w-[108px] bg-background text-[11px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部角色</SelectItem>
                    <SelectItem value="proof">实证</SelectItem>
                    <SelectItem value="verification">复验</SelectItem>
                    <SelectItem value="baseline">基线</SelectItem>
                    <SelectItem value="supporting">佐证</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={methodFilter} onValueChange={setMethodFilter}>
                  <SelectTrigger className="h-7 w-[88px] bg-background text-[11px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">方法</SelectItem>
                    <SelectItem value="GET">GET</SelectItem>
                    <SelectItem value="POST">POST</SelectItem>
                    <SelectItem value="PUT">PUT</SelectItem>
                    <SelectItem value="DELETE">DELETE</SelectItem>
                  </SelectContent>
                </Select>
                <Button
                  size="sm"
                  variant={onlySensitive ? "destructive" : "outline"}
                  className="h-7 gap-1 px-2 text-[11px]"
                  onClick={() => setOnlySensitive((v) => !v)}
                >
                  <ShieldAlert className="size-3" />
                  敏感 ({items.filter((x) => x.has_passive_alert).length})
                </Button>
                {ftsItems ? (
                  <button
                    type="button"
                    className="ml-auto text-[11px] text-primary hover:underline"
                    onClick={() => setFtsItems(null)}
                  >
                    清除检索
                  </button>
                ) : (
                  <span className="ml-auto font-mono text-[11px] text-muted-foreground">{displayList.length} 条</span>
                )}
              </div>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-border/60">
              {loading ? (
                <div className="py-12 text-center text-xs text-muted-foreground">加载中…</div>
              ) : displayList.length === 0 ? (
                <div className="p-6">
                  <EmptyCanvas
                    icon={Activity}
                    title="暂无匹配流量"
                    description="在「配额治理」开启流量留痕，或点击右上角导入 JSONL。"
                  />
                </div>
              ) : (
                displayList.map((row) => {
                  const selected = activeRow?.id === row.id;
                  return (
                    <button
                      key={row.id}
                      type="button"
                      onClick={() => {
                        setActiveRow(row);
                        setBindFindingId(row.finding_id || "");
                        setBindRole(row.role || "proof");
                      }}
                      className={cn(
                        "flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition-colors",
                        selected ? "bg-primary/8" : "hover:bg-muted/40",
                      )}
                    >
                      <div className="flex items-center gap-2 text-xs">
                        <Badge variant="outline" className="h-4.5 px-1.5 font-mono text-[10px]">
                          {row.method}
                        </Badge>
                        <span className={cn("font-mono font-semibold text-[11px] tabular-nums", statusTone(row.status_code))}>
                          {row.status_code || "-"}
                        </span>
                        <span className="ml-auto flex items-center gap-1">
                          {row.has_passive_alert ? (
                            <Badge variant="destructive" className="h-4 px-1 text-[9px]">
                              敏感
                            </Badge>
                          ) : null}
                          {row.finding_id ? (
                            <Badge variant="secondary" className="h-4 gap-0.5 px-1 text-[9px]">
                              <Link2 className="size-2.5" /> 已绑
                            </Badge>
                          ) : null}
                          <span className="text-[10px] text-muted-foreground">{ROLE_LABELS[row.role] ?? row.role}</span>
                        </span>
                      </div>
                      <div className="truncate font-mono text-xs text-foreground/90">{row.url}</div>
                      {row.snippet ? (
                        <div className="line-clamp-1 text-[11px] text-muted-foreground">{row.snippet}</div>
                      ) : null}
                    </button>
                  );
                })
              )}
            </div>
          </>
        }
        right={
          !activeRow ? (
            <div className="flex flex-1 items-center justify-center p-8 text-xs text-muted-foreground">
              选择左侧请求条目查看 HTTP 报文头、摘要并绑定漏洞证据链。
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              {/* Packet Header */}
              <div className="shrink-0 space-y-2.5 border-b border-border/70 bg-muted/10 px-5 py-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Badge variant="outline" className="font-mono text-xs">
                      {activeRow.method}
                    </Badge>
                    <span className={cn("font-mono font-semibold text-sm tabular-nums", statusTone(activeRow.status_code))}>
                      {activeRow.status_code || "-"}
                    </span>
                    <span className="truncate font-mono text-xs text-foreground">{activeRow.url}</span>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-xs"
                    onClick={() => {
                      void navigator.clipboard.writeText(buildCurl(activeRow));
                      toast.success("已复制 cURL 命令");
                    }}
                  >
                    <Copy className="size-3" /> 复制 cURL
                  </Button>
                </div>

                {activeRow.notes ? (
                  <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 font-mono text-[11px] text-amber-800 dark:text-amber-300">
                    {activeRow.notes}
                  </div>
                ) : null}

                <div className="flex flex-wrap items-center gap-2">
                  <Select value={bindFindingId} onValueChange={setBindFindingId}>
                    <SelectTrigger className="h-7 min-w-[200px] flex-1 bg-background text-xs">
                      <SelectValue placeholder="关联到本任务漏洞…" />
                    </SelectTrigger>
                    <SelectContent>
                      {taskFindings.map((f) => (
                        <SelectItem key={f.id} value={f.id}>
                          {f.title}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={bindRole} onValueChange={setBindRole}>
                    <SelectTrigger className="h-7 w-[108px] bg-background text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="proof">实证</SelectItem>
                      <SelectItem value="verification">复验</SelectItem>
                      <SelectItem value="baseline">基线</SelectItem>
                      <SelectItem value="supporting">佐证</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button size="sm" className="h-7 gap-1 text-xs" disabled={binding || !bindFindingId} onClick={() => void handleBind()}>
                    <Link2 className="size-3" /> 绑定
                  </Button>
                </div>
              </div>

              <Tabs defaultValue="request" className="flex min-h-0 flex-1 flex-col">
                <TabsList className="h-9 w-full shrink-0 justify-start gap-1 rounded-none border-b border-border/60 bg-muted/20 px-4">
                  <TabsTrigger value="request" className="h-6 px-2.5 text-xs">
                    Request
                  </TabsTrigger>
                  <TabsTrigger value="response" className="h-6 px-2.5 text-xs">
                    Response
                  </TabsTrigger>
                  <TabsTrigger value="meta" className="h-6 px-2.5 text-xs">
                    哈希与元数据
                  </TabsTrigger>
                </TabsList>

                <div className="min-h-0 flex-1 overflow-y-auto p-5">
                  <TabsContent value="request" className="mt-0">
                    <pre className="whitespace-pre-wrap break-all rounded-xl border bg-muted/25 p-4 font-mono text-xs leading-relaxed">
                      {activeRow.request_head || "(空)"}
                    </pre>
                  </TabsContent>
                  <TabsContent value="response" className="mt-0">
                    <pre className="whitespace-pre-wrap break-all rounded-xl border bg-muted/25 p-4 font-mono text-xs leading-relaxed">
                      {activeRow.response_head || "(空)"}
                    </pre>
                  </TabsContent>
                  <TabsContent value="meta" className="mt-0 space-y-2 text-xs">
                    <div className="grid grid-cols-[120px_1fr] gap-2 rounded-xl border bg-muted/15 p-4 font-mono text-[11px]">
                      <span className="text-muted-foreground">Traffic ID</span>
                      <span className="break-all">{activeRow.id}</span>
                      <span className="text-muted-foreground">Body SHA-256</span>
                      <span className="break-all">{activeRow.body_sha256 || "-"}</span>
                      <span className="text-muted-foreground">Role</span>
                      <span>{activeRow.role}</span>
                      <span className="text-muted-foreground">Finding ID</span>
                      <span>{activeRow.finding_id || "未绑定"}</span>
                      <span className="text-muted-foreground">Recorded At</span>
                      <span>{activeRow.created_at}</span>
                    </div>
                  </TabsContent>
                </div>
              </Tabs>
            </div>
          )
        }
      />

      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>导入工作区实证流量 JSONL</DialogTitle>
            <DialogDescription>
              自动发现 <code className="font-mono">fusion_traffic.jsonl</code> 并按 SHA-256 幂等去重。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            {discoveredDirs.length > 0 ? (
              <div className="max-h-48 space-y-1.5 overflow-y-auto">
                {discoveredDirs.map((dir) => (
                  <div key={dir} className="flex items-center justify-between gap-2 rounded-lg border px-3 py-1.5 text-xs">
                    <span className="truncate font-mono">{dir}</span>
                    <Button size="sm" variant="outline" className="h-7 text-xs" disabled={importing} onClick={() => void handleImport(dir)}>
                      导入
                    </Button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded-lg border border-dashed p-4 text-center text-xs text-muted-foreground">
                暂未发现默认目录，可手动指定路径或执行全量扫描。
              </div>
            )}
            <div className="space-y-1">
              <Label className="text-xs">自定义目录（留空全量扫描）</Label>
              <Input
                className="font-mono text-xs"
                placeholder="work/target_xxx"
                value={customDir}
                onChange={(e) => setCustomDir(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setImportOpen(false)}>
              取消
            </Button>
            <Button disabled={importing} onClick={() => void handleImport(customDir.trim())}>
              {importing ? <Loader2 className="mr-1.5 size-4 animate-spin" /> : <Upload className="mr-1.5 size-4" />}
              {customDir.trim() ? "导入指定目录" : "一键全量导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
