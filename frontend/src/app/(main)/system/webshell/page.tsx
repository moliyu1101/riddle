"use client";

import * as React from "react";
import { Loader2, Play, Plus, RefreshCw, Server, Trash2 } from "lucide-react";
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
import { riddleFetch } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

type WebshellItem = {
  id: string;
  task_id: string;
  url: string;
  param_name: string;
  password_set: boolean;
  status: string;
  note: string;
  last_output_preview: string;
};

export default function WebshellPage() {
  const [items, setItems] = React.useState<WebshellItem[]>([]);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [addOpen, setAddOpen] = React.useState(false);

  const [url, setUrl] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [paramName, setParamName] = React.useState("cmd");
  const [password, setPassword] = React.useState("");
  const [passwordParam, setPasswordParam] = React.useState("");
  const [note, setNote] = React.useState("");

  const [execConfirm, setExecConfirm] = React.useState(false);
  const [cmdInput, setCmdInput] = React.useState("");
  const [outBy, setOutBy] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await riddleFetch<{ ok: boolean; items: WebshellItem[] }>("/p4/webshell?limit=50");
      const list = res.items || [];
      setItems(list);
      if (list.length > 0 && !selectedId) setSelectedId(list[0].id);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const active = items.find((i) => i.id === selectedId) ?? null;

  const handleRegister = async () => {
    if (!url.trim()) return;
    const res = await riddleFetch<{ ok: boolean; error?: string }>("/p4/webshell", {
      method: "POST",
      body: JSON.stringify({ url: url.trim(), task_id: taskId.trim(), param_name: paramName || "cmd", password, password_param: passwordParam, note }),
    });
    if (!res.ok) {
      toast.error(res.error || "登记失败");
      return;
    }
    toast.success("已加密登记");
    setAddOpen(false);
    setUrl("");
    setPassword("");
    setNote("");
    await load();
  };

  return (
    <WorkspacePage
      title="Webshell 台账"
      badge="VAULT"
      description="口令加密落库，支持连通性校验与授权确认门控命令执行。"
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={cn("mr-1.5 size-3.5", loading && "animate-spin")} /> 刷新
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 登记节点
          </Button>
        </>
      }
    >
      <SplitPane
        className="min-h-[500px] lg:grid-cols-[320px_minmax(0,1fr)]"
        left={
          <div className="min-h-0 flex-1 divide-y divide-border/50 overflow-y-auto">
            {items.length === 0 ? (
              <div className="p-6">
                <EmptyCanvas icon={Server} title="暂无记录" description="点击右上角「登记节点」添加授权测试节点。" />
              </div>
            ) : (
              items.map((it) => (
                <button
                  key={it.id}
                  type="button"
                  onClick={() => setSelectedId(it.id)}
                  className={cn(
                    "flex w-full flex-col gap-1 px-3.5 py-3 text-left transition-colors",
                    selectedId === it.id ? "bg-primary/8" : "hover:bg-muted/40",
                  )}
                >
                  <div className="flex items-center gap-2">
                    <Badge variant={it.status === "ok" ? "default" : it.status === "fail" ? "destructive" : "secondary"} className="text-[10px]">
                      {it.status}
                    </Badge>
                    <span className="truncate font-mono text-[11px]">{it.url}</span>
                  </div>
                  <div className="text-[10px] text-muted-foreground">
                    {it.password_set ? "口令已加密" : "无口令"} {it.task_id ? `· 任务 ${it.task_id.slice(0, 8)}` : ""}
                  </div>
                </button>
              ))
            )}
          </div>
        }
        right={
          !active ? (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-muted-foreground">
              选择左侧节点执行连通性测试或命令交互。
            </div>
          ) : (
            <div className="flex flex-1 flex-col gap-4 p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 pb-3">
                <div className="min-w-0">
                  <div className="break-all font-mono font-semibold text-sm">{active.url}</div>
                  {active.note ? <div className="text-muted-foreground">{active.note}</div> : null}
                </div>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await riddleFetch<{ ok: boolean; error?: string; marker_matched?: boolean; evidence?: string }>(
                          `/p4/webshell/${encodeURIComponent(active.id)}/test`,
                          { method: "POST" },
                        );
                        if (!res.ok) toast.error(res.error || "测试失败");
                        else {
                          toast[res.marker_matched ? "success" : "error"](res.marker_matched ? "连通正常" : "标记未命中");
                          setOutBy((p) => ({ ...p, [active.id]: String(res.evidence || "") }));
                        }
                        await load();
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {busy ? <Loader2 className="mr-1 size-3 animate-spin" /> : <Play className="mr-1 size-3" />} 测活
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7 text-destructive"
                    onClick={async () => {
                      await riddleFetch(`/p4/webshell/${encodeURIComponent(active.id)}`, { method: "DELETE" });
                      toast.success("已删除");
                      setSelectedId(null);
                      await load();
                    }}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>

              <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <input type="checkbox" checked={execConfirm} onChange={(e) => setExecConfirm(e.target.checked)} />
                确认仅对授权目标执行命令并记录审计轨迹
              </label>

              <div className="flex gap-2">
                <Input className="h-8 font-mono text-xs" placeholder="输入命令，如 id" value={cmdInput} onChange={(e) => setCmdInput(e.target.value)} />
                <Button
                  size="sm"
                  className="h-8 text-xs"
                  disabled={busy || !execConfirm || !cmdInput.trim()}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await riddleFetch<{ ok: boolean; error?: string; output?: string }>(
                        `/p4/webshell/${encodeURIComponent(active.id)}/exec`,
                        { method: "POST", body: JSON.stringify({ command: cmdInput, confirm: true }) },
                      );
                      if (!res.ok) toast.error(res.error || "执行失败");
                      else setOutBy((p) => ({ ...p, [active.id]: res.output || "(无输出)" }));
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  执行
                </Button>
              </div>

              <pre className="min-h-[260px] flex-1 overflow-auto whitespace-pre-wrap break-all rounded-xl border bg-muted/20 p-4 font-mono text-[11px]">
                {outBy[active.id] || active.last_output_preview || "（暂无输出）"}
              </pre>
            </div>
          )
        }
      />

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>登记 Webshell 节点</DialogTitle>
            <DialogDescription>口令经 AES 加密落库，接口不回显明文。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3 text-xs sm:grid-cols-2">
            <div className="space-y-1 sm:col-span-2">
              <Label className="text-xs">URL *</Label>
              <Input className="font-mono text-xs" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://target.example.com/shell.php" />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">命令参数名</Label>
              <Input value={paramName} onChange={(e) => setParamName(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">连接口令</Label>
              <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">口令参数名</Label>
              <Input value={passwordParam} onChange={(e) => setPasswordParam(e.target.value)} placeholder="pass" />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">关联任务 ID</Label>
              <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} />
            </div>
            <div className="space-y-1 sm:col-span-2">
              <Label className="text-xs">备注</Label>
              <Input value={note} onChange={(e) => setNote(e.target.value)} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>取消</Button>
            <Button disabled={!url.trim()} onClick={() => void handleRegister()}>登记</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
