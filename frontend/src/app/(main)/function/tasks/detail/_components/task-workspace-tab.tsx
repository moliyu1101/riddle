"use client";

import * as React from "react";
import {
  ChevronRight,
  Download,
  FileCode2,
  FileImage,
  FileText,
  Folder,
  FolderOpen,
  RefreshCw,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { type TaskWorkspaceEntry, type TaskWorkspaceFileResponse, riddleApi } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

interface WsTreeNode {
  name: string;
  path: string;
  type: "dir" | "file";
  entry?: TaskWorkspaceEntry;
  children: WsTreeNode[];
}

function fmtSize(n: number): string {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function buildWorkspaceTree(entries: TaskWorkspaceEntry[]): WsTreeNode[] {
  const root: WsTreeNode[] = [];
  const dirMap = new Map<string, WsTreeNode>();

  const ensureDir = (dirPath: string): WsTreeNode[] => {
    if (dirMap.has(dirPath)) return dirMap.get(dirPath)!.children;
    const parts = dirPath.split("/").filter(Boolean);
    let nodes = root;
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!dirMap.has(cur)) {
        const d: WsTreeNode = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(d);
        dirMap.set(cur, d);
      }
      nodes = dirMap.get(cur)!.children;
    }
    return nodes;
  };

  for (const e of entries) {
    const parts = e.path.split("/").filter(Boolean);
    const fname = parts.pop();
    if (!fname) continue;
    const parent = parts.length > 0 ? ensureDir(parts.join("/")) : root;
    parent.push({ name: fname, path: e.path, type: "file", entry: e, children: [] });
  }

  const sortRec = (nodes: WsTreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      if (a.path === "task_manifest.json") return -1;
      if (b.path === "task_manifest.json") return 1;
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });
    for (const n of nodes) if (n.children.length > 0) sortRec(n.children);
  };
  sortRec(root);
  return root;
}

export function TaskWorkspaceTab({ taskId }: { taskId: string }) {
  const [entries, setEntries] = React.useState<TaskWorkspaceEntry[]>([]);
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set(["attachments", "targets"]));
  const [selectedPath, setSelectedPath] = React.useState<string>("task_manifest.json");
  const [fileData, setFileData] = React.useState<TaskWorkspaceFileResponse | null>(null);
  const [loadingTree, setLoadingTree] = React.useState(false);
  const [loadingFile, setLoadingFile] = React.useState(false);

  const loadTree = React.useCallback(async () => {
    setLoadingTree(true);
    try {
      const res = await riddleApi.listTaskWorkspace(taskId);
      const list = res.entries ?? [];
      setEntries(list);
      if (list.length > 0 && !list.some((x) => x.path === selectedPath)) {
        setSelectedPath(list[0].path);
      }
    } finally {
      setLoadingTree(false);
    }
  }, [taskId, selectedPath]);

  React.useEffect(() => {
    void loadTree();
  }, [loadTree]);

  React.useEffect(() => {
    if (!selectedPath) return;
    setLoadingFile(true);
    riddleApi
      .readTaskWorkspaceFile(taskId, selectedPath)
      .then(setFileData)
      .catch(() => setFileData(null))
      .finally(() => setLoadingFile(false));
  }, [taskId, selectedPath]);

  const tree = React.useMemo(() => buildWorkspaceTree(entries), [entries]);

  const renderNodes = (nodes: WsTreeNode[], depth = 0): React.ReactNode =>
    nodes.map((node) => {
      const pad = 10 + depth * 14;
      if (node.type === "dir") {
        const open = expanded.has(node.path);
        return (
          <div key={node.path}>
            <div
              style={{ paddingLeft: pad }}
              onClick={() =>
                setExpanded((prev) => {
                  const next = new Set(prev);
                  if (next.has(node.path)) next.delete(node.path);
                  else next.add(node.path);
                  return next;
                })
              }
              className="flex cursor-pointer select-none items-center gap-1.5 rounded py-1 pr-2 text-xs hover:bg-muted"
            >
              <ChevronRight className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
              {open ? (
                <FolderOpen className="size-3.5 shrink-0 text-amber-500" />
              ) : (
                <Folder className="size-3.5 shrink-0 text-amber-500" />
              )}
              <span className="truncate font-medium">{node.name}</span>
            </div>
            {open ? renderNodes(node.children, depth + 1) : null}
          </div>
        );
      }

      const active = selectedPath === node.path;
      const kd = node.entry?.kind || "code";
      return (
        <div
          key={node.path}
          style={{ paddingLeft: pad + 14 }}
          onClick={() => setSelectedPath(node.path)}
          className={cn(
            "flex cursor-pointer select-none items-center gap-1.5 rounded py-1 pr-2 text-xs",
            active ? "bg-accent font-medium text-accent-foreground" : "hover:bg-muted",
          )}
        >
          {kd === "image" ? (
            <FileImage className="size-3.5 shrink-0 text-sky-500" />
          ) : kd === "code" ? (
            <FileCode2 className="size-3.5 shrink-0 text-emerald-500" />
          ) : (
            <FileText className="size-3.5 shrink-0 text-muted-foreground" />
          )}
          <span className="min-w-0 flex-1 truncate font-mono">{node.name}</span>
          {node.entry ? (
            <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
              {fmtSize(node.entry.size_bytes)}
            </span>
          ) : null}
        </div>
      );
    });

  return (
    <div className="flex min-h-[580px] flex-col overflow-hidden rounded-xl border bg-card lg:flex-row">
      {/* Left Directory Tree */}
      <div className="flex w-full shrink-0 flex-col border-b lg:w-72 lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between border-b px-3 py-2.5">
          <div>
            <div className="font-medium text-xs">任务工作空间</div>
            <div className="text-[11px] text-muted-foreground">解包样本与取证产物 · 共 {entries.length} 项</div>
          </div>
          <Button size="icon" variant="ghost" className="size-7" onClick={() => void loadTree()} disabled={loadingTree}>
            <RefreshCw className={cn("size-3.5", loadingTree && "animate-spin")} />
          </Button>
        </div>

        <ScrollArea className="[&>[data-slot=scroll-area-viewport]>div]:!block flex-1">
          <div className="space-y-0.5 p-1.5">{renderNodes(tree)}</div>
        </ScrollArea>
      </div>

      {/* Right File Content / Image Viewer */}
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 text-xs">
          <div className="flex min-w-0 items-center gap-2">
            <code className="truncate font-mono">{selectedPath}</code>
            {fileData ? (
              <Badge variant="outline" className="font-mono text-[10px]">
                {fmtSize(fileData.size_bytes)}
              </Badge>
            ) : null}
            {fileData?.truncated ? (
              <Badge variant="secondary" className="text-[10px]">
                仅展示前 128 KB
              </Badge>
            ) : null}
          </div>

          {selectedPath ? (
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-xs"
              onClick={() => void riddleApi.downloadTaskWorkspaceFile(taskId, selectedPath)}
            >
              <Download className="mr-1 size-3.5" /> 下载文件
            </Button>
          ) : null}
        </div>

        <div className="min-h-0 flex-1 overflow-auto p-4">
          {loadingFile ? (
            <p className="py-12 text-center text-muted-foreground text-xs">正在读取文件…</p>
          ) : !fileData ? (
            <p className="py-12 text-center text-muted-foreground text-xs">选择左侧文件查看解包源码、配置清单或取证截图</p>
          ) : fileData.kind === "image" ? (
            <div className="flex items-center justify-center rounded-lg border bg-muted/20 p-4">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={fileData.raw_url} alt={fileData.path} className="max-h-[480px] rounded object-contain" />
            </div>
          ) : (
            <pre className="whitespace-pre-wrap break-all rounded-lg border bg-muted/25 p-3.5 font-mono text-xs leading-relaxed">
              {fileData.content || "（空文件）"}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
