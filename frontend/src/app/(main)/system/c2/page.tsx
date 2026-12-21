"use client";

import * as React from "react";
import { CheckCircle2, Copy, Crosshair, Loader2, Play, RefreshCw, Square, Terminal, XCircle } from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { riddleFetch } from "@/lib/riddle-api";

type ListenerItem = {
  listener_id: string;
  task_id: string;
  mode: string;
  bind: string;
  callback_endpoint: string;
  active: boolean;
  sessions: number;
  lease_seconds?: number;
  remaining_seconds?: number;
};

type SessionItem = {
  id: string;
  remote_addr: string;
  bytes_received: number;
  status: string;
  approved: number;
};

type NotifyQueueItem = {
  id: string;
  title: string;
  event_type: string;
  status: string;
  attempts: number;
  last_error: string;
  created_at: string;
};

export default function C2LabPage() {
  const [listeners, setListeners] = React.useState<ListenerItem[]>([]);
  const [sessions, setSessions] = React.useState<SessionItem[]>([]);
  const [queue, setQueue] = React.useState<NotifyQueueItem[]>([]);
  const [loading, setLoading] = React.useState(false);

  const [mode, setMode] = React.useState("direct");
  const [taskId, setTaskId] = React.useState("");
  const [port, setPort] = React.useState("0");
  const [manualEndpoint, setManualEndpoint] = React.useState("");
  const [advertiseHost, setAdvertiseHost] = React.useState("");
  const [ttlSeconds, setTtlSeconds] = React.useState("0");
  const [confirmListen, setConfirmListen] = React.useState(false);

  const [kind, setKind] = React.useState("bash");
  const [pHost, setPHost] = React.useState("");
  const [pPort, setPPort] = React.useState("4444");
  const [encode, setEncode] = React.useState("raw");
  const [payloadOut, setPayloadOut] = React.useState("");

  const [cmdBySession, setCmdBySession] = React.useState<Record<string, string>>({});
  const [outBySession, setOutBySession] = React.useState<Record<string, string>>({});
  const [runningCmd, setRunningCmd] = React.useState("");

  const refresh = React.useCallback(async () => {
    setLoading(true);
    try {
      const [ls, ss, nq] = await Promise.all([
        riddleFetch<{ ok: boolean; items: ListenerItem[] }>("/p4/c2/listener/status"),
        riddleFetch<{ ok: boolean; items: SessionItem[] }>("/p4/c2/sessions?limit=30"),
        riddleFetch<{ items: NotifyQueueItem[] }>("/notify/queue?limit=20").catch(() => ({ items: [] })),
      ]);
      setListeners(ls.items || []);
      setSessions(ss.items || []);
      setQueue(nq.items || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const startListener = async () => {
    if (!confirmListen) {
      toast.error("请先勾选授权确认");
      return;
    }
    const res = await riddleFetch<{ ok: boolean; error?: string; listener_id?: string }>("/p4/c2/listener/start", {
      method: "POST",
      body: JSON.stringify({
        mode,
        task_id: taskId,
        port: Number(port || 0),
        manual_endpoint: manualEndpoint,
        advertise_host: advertiseHost,
        ttl_seconds: Number(ttlSeconds || 0),
        confirm: true,
      }),
    });
    if (!res.ok) {
      toast.error(res.error || "启动失败");
      return;
    }
    toast.success(`监听已启动：${res.listener_id}`);
    await refresh();
  };

  return (
    <WorkspacePage
      title="C2 实验台"
      badge="LAB"
      description="受控回连监听、授权载荷生成与审批会话控制台。"
      actions={
        <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
          {loading ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <RefreshCw className="mr-1.5 size-3.5" />}
          刷新
        </Button>
      }
    >
      <MetricStrip
        items={[
          { label: "活跃监听", value: listeners.filter((l) => l.active).length, icon: Crosshair, hint: `累计 ${listeners.length}` },
          { label: "回连会话", value: sessions.length, icon: Terminal, hint: `已审批 ${sessions.filter((s) => s.approved).length}` },
          { label: "通知队列", value: queue.length, icon: CheckCircle2, hint: "异步告警投递状态" },
        ]}
      />

      <Tabs defaultValue="listeners" className="space-y-4">
        <TabsList className="bg-muted/45 p-1">
          <TabsTrigger value="listeners" className="h-7 px-3 text-xs">监听与载荷</TabsTrigger>
          <TabsTrigger value="sessions" className="h-7 px-3 text-xs">会话控制台 ({sessions.length})</TabsTrigger>
          <TabsTrigger value="queue" className="h-7 px-3 text-xs">通知队列 ({queue.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="listeners" className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <h2 className="font-semibold text-sm">回连监听</h2>
            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className="text-xs">模式</Label>
                <Select value={mode} onValueChange={setMode}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="direct">direct（本机）</SelectItem>
                    <SelectItem value="ssh">ssh（复用隧道）</SelectItem>
                    <SelectItem value="manual">manual（手工转发）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">端口（0=随机）</Label>
                <Input className="h-8 text-xs" value={port} onChange={(e) => setPort(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">任务 ID</Label>
                <Input className="h-8 text-xs" value={taskId} onChange={(e) => setTaskId(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">通告 Host</Label>
                <Input className="h-8 text-xs" value={advertiseHost} onChange={(e) => setAdvertiseHost(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">租约秒数</Label>
                <Input className="h-8 text-xs" value={ttlSeconds} onChange={(e) => setTtlSeconds(e.target.value)} />
              </div>
              {mode === "manual" ? (
                <div className="space-y-1">
                  <Label className="text-xs">手工回调地址</Label>
                  <Input className="h-8 text-xs" value={manualEndpoint} onChange={(e) => setManualEndpoint(e.target.value)} placeholder="203.0.113.5:4444" />
                </div>
              ) : null}
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
              <input type="checkbox" checked={confirmListen} onChange={(e) => setConfirmListen(e.target.checked)} />
              确认仅用于已授权评估目标
            </label>
            <Button size="sm" onClick={() => void startListener()}>
              <Play className="mr-1.5 size-3.5" /> 启动监听
            </Button>

            <div className="space-y-2 border-t border-border/60 pt-3">
              {listeners.length === 0 ? (
                <p className="text-muted-foreground">暂无监听实例</p>
              ) : (
                listeners.map((l) => (
                  <div key={l.listener_id} className="flex items-center justify-between gap-2 rounded-lg border bg-muted/15 p-2.5">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <Badge variant={l.active ? "default" : "secondary"} className="text-[10px]">{l.active ? "运行中" : "已停止"}</Badge>
                        <span className="truncate font-mono">{l.listener_id}</span>
                      </div>
                      <div className="truncate font-mono text-[11px] text-muted-foreground">
                        {l.bind} → {l.callback_endpoint} ({l.sessions})
                      </div>
                    </div>
                    {l.active ? (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        onClick={async () => {
                          await riddleFetch("/p4/c2/listener/stop", { method: "POST", body: JSON.stringify({ listener_id: l.listener_id }) });
                          toast.success("已停止");
                          await refresh();
                        }}
                      >
                        <Square className="mr-1 size-3" /> 停止
                      </Button>
                    ) : null}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5 text-xs">
            <h2 className="font-semibold text-sm">Payload 生成器</h2>
            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className="text-xs">类型</Label>
                <Select value={kind} onValueChange={setKind}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {["bash", "bash_196", "python3", "nc", "socat", "perl", "php", "ruby", "powershell"].map((k) => (
                      <SelectItem key={k} value={k}>{k}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">编码</Label>
                <Select value={encode} onValueChange={setEncode}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="raw">raw</SelectItem>
                    <SelectItem value="base64">base64</SelectItem>
                    <SelectItem value="url">url</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">回调 Host</Label>
                <Input className="h-8 font-mono text-xs" value={pHost} onChange={(e) => setPHost(e.target.value)} placeholder="203.0.113.7" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">端口</Label>
                <Input className="h-8 font-mono text-xs" value={pPort} onChange={(e) => setPPort(e.target.value)} />
              </div>
            </div>
            <Button
              size="sm"
              onClick={async () => {
                const res = await riddleFetch<{ ok: boolean; payload?: string; error?: string }>("/p4/c2/payload", {
                  method: "POST",
                  body: JSON.stringify({ kind, host: pHost, port: Number(pPort || 0), encode }),
                });
                if (!res.ok) toast.error(res.error || "生成失败");
                else setPayloadOut(res.payload || "");
              }}
            >
              生成载荷
            </Button>
            {payloadOut ? (
              <div className="rounded-lg border bg-muted/20 p-3">
                <div className="mb-1 flex items-center justify-between">
                  <span className="text-muted-foreground">输出命令</span>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-6 gap-1 text-[11px]"
                    onClick={() => {
                      void navigator.clipboard.writeText(payloadOut);
                      toast.success("已复制");
                    }}
                  >
                    <Copy className="size-3" /> 复制
                  </Button>
                </div>
                <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px]">{payloadOut}</pre>
              </div>
            ) : null}
          </div>
        </TabsContent>

        <TabsContent value="sessions" className="space-y-3">
          {sessions.length === 0 ? (
            <div className="rounded-xl border border-dashed p-10 text-center text-xs text-muted-foreground">暂无回连会话</div>
          ) : (
            sessions.map((s) => (
              <div key={s.id} className="space-y-2 rounded-xl border border-border/80 bg-card p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={s.status === "active" ? "default" : "secondary"}>{s.status}</Badge>
                    <Badge variant={s.approved ? "default" : "outline"}>{s.approved ? "已审批" : "待审批"}</Badge>
                    <span className="font-mono">{s.id}</span>
                    <span className="text-muted-foreground">{s.remote_addr} · {s.bytes_received} B</span>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1 text-xs"
                    onClick={async () => {
                      await riddleFetch(`/p4/c2/sessions/${encodeURIComponent(s.id)}/approve`, {
                        method: "POST",
                        body: JSON.stringify({ approved: !s.approved }),
                      });
                      await refresh();
                    }}
                  >
                    {s.approved ? <XCircle className="size-3" /> : <CheckCircle2 className="size-3" />}
                    {s.approved ? "撤销审批" : "审批通过"}
                  </Button>
                </div>
                {s.approved ? (
                  <div className="flex gap-2">
                    <Input
                      className="h-8 font-mono text-xs"
                      placeholder="输入命令…"
                      value={cmdBySession[s.id] || ""}
                      onChange={(e) => setCmdBySession((p) => ({ ...p, [s.id]: e.target.value }))}
                    />
                    <Button
                      size="sm"
                      className="h-8 text-xs"
                      disabled={runningCmd === s.id}
                      onClick={async () => {
                        setRunningCmd(s.id);
                        try {
                          const res = await riddleFetch<{ ok: boolean; output?: string; error?: string }>(
                            `/p4/c2/sessions/${encodeURIComponent(s.id)}/command`,
                            { method: "POST", body: JSON.stringify({ command: cmdBySession[s.id] || "", wait: 2.0 }) },
                          );
                          if (!res.ok) toast.error(res.error || "执行失败");
                          else setOutBySession((p) => ({ ...p, [s.id]: res.output || "(无输出)" }));
                        } finally {
                          setRunningCmd("");
                        }
                      }}
                    >
                      执行
                    </Button>
                  </div>
                ) : null}
                {outBySession[s.id] ? (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted/30 p-3 font-mono text-[11px]">
                    {outBySession[s.id]}
                  </pre>
                ) : null}
              </div>
            ))
          )}
        </TabsContent>

        <TabsContent value="queue" className="space-y-2">
          {queue.length === 0 ? (
            <div className="rounded-xl border border-dashed p-10 text-center text-xs text-muted-foreground">通知队列为空</div>
          ) : (
            queue.map((q) => (
              <div key={q.id} className="flex items-center justify-between gap-2 rounded-xl border bg-card px-4 py-3 text-xs">
                <div className="min-w-0">
                  <div className="truncate font-medium">{q.title}</div>
                  <div className="text-[11px] text-muted-foreground">{q.event_type} · 尝试 {q.attempts} 次 {q.last_error ? `· ${q.last_error}` : ""}</div>
                </div>
                <Badge variant={q.status === "sent" ? "default" : "secondary"}>{q.status}</Badge>
              </div>
            ))
          )}
        </TabsContent>
      </Tabs>
    </WorkspacePage>
  );
}
