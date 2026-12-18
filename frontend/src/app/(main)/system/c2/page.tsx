"use client";

import * as React from "react";
import { CheckCircle2, Copy, Loader2, Play, RefreshCw, Square, Terminal, XCircle } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { riddleFetch } from "@/lib/riddle-api";
import { useT } from "@/lib/i18n";

type ListenerItem = {
  listener_id: string;
  task_id: string;
  mode: string;
  bind: string;
  callback_endpoint: string;
  active: boolean;
  sessions: number;
  last_session_id: string;
  created_at: string;
  lease_seconds?: number;
  expires_at?: string;
  remaining_seconds?: number;
};

type SessionItem = {
  id: string;
  listener_id: string;
  task_id: string;
  remote_addr: string;
  bytes_received: number;
  preview: string;
  proof_sha256: string;
  status: string;
  approved: number;
  created_at: string;
  updated_at: string;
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

type PayloadResult = {
  ok: boolean;
  payload?: string;
  checks?: string[];
  error?: string;
};

export default function C2LabPage() {
  const t = useT();
  const [listeners, setListeners] = React.useState<ListenerItem[]>([]);
  const [sessions, setSessions] = React.useState<SessionItem[]>([]);
  const [queue, setQueue] = React.useState<NotifyQueueItem[]>([]);
  const [loading, setLoading] = React.useState(false);

  // listener form
  const [mode, setMode] = React.useState("direct");
  const [taskId, setTaskId] = React.useState("");
  const [port, setPort] = React.useState("0");
  const [manualEndpoint, setManualEndpoint] = React.useState("");
  const [advertiseHost, setAdvertiseHost] = React.useState("");
  const [ttlSeconds, setTtlSeconds] = React.useState("0");
  const [confirmListen, setConfirmListen] = React.useState(false);

  // payload form
  const [kind, setKind] = React.useState("bash");
  const [pHost, setPHost] = React.useState("");
  const [pPort, setPPort] = React.useState("4444");
  const [encode, setEncode] = React.useState("raw");
  const [payloadOut, setPayloadOut] = React.useState("");

  // command console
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

  async function startListener() {
    if (!confirmListen) {
      toast.error("开启回连监听属于平台能力边界变更，请先勾选人工确认");
      return;
    }
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string; listener_id?: string; expires_at?: string }>("/p4/c2/listener/start", {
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
      toast.success(
        res.expires_at ? `监听已启动：${res.listener_id}，租约到期 ${res.expires_at}` : `监听已启动：${res.listener_id}`,
      );
      await refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "启动失败");
    }
  }

  async function stopListener(listenerId: string) {
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string }>("/p4/c2/listener/stop", {
        method: "POST",
        body: JSON.stringify({ listener_id: listenerId }),
      });
      if (!res.ok) {
        toast.error(res.error || "停止失败");
        return;
      }
      toast.success("监听已停止");
      await refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "停止失败");
    }
  }

  async function generatePayload() {
    try {
      const res = await riddleFetch<PayloadResult>("/p4/c2/payload", {
        method: "POST",
        body: JSON.stringify({ kind, host: pHost, port: Number(pPort || 0), encode }),
      });
      if (!res.ok) {
        toast.error(res.error || "生成失败");
        setPayloadOut("");
        return;
      }
      setPayloadOut(res.payload || "");
      toast.success("载荷已生成（仅用于授权目标）");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成失败");
    }
  }

  async function approveSession(id: string, approved: boolean) {
    try {
      await riddleFetch(`/p4/c2/sessions/${encodeURIComponent(id)}/approve`, {
        method: "POST",
        body: JSON.stringify({ approved }),
      });
      toast.success(approved ? "会话已审批" : "已撤销审批");
      await refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "操作失败");
    }
  }

  async function runCommand(id: string) {
    const command = (cmdBySession[id] || "").trim();
    if (!command) {
      toast.error("请输入要执行的命令");
      return;
    }
    setRunningCmd(id);
    try {
      const res = await riddleFetch<{ ok: boolean; output?: string; error?: string; approval_required?: boolean }>(
        `/p4/c2/sessions/${encodeURIComponent(id)}/command`,
        { method: "POST", body: JSON.stringify({ command, wait: 2.0 }) },
      );
      if (!res.ok) {
        toast.error(res.error || "命令执行失败");
        return;
      }
      setOutBySession((prev) => ({ ...prev, [id]: res.output || "(无输出)" }));
      await refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "命令执行失败");
    } finally {
      setRunningCmd("");
    }
  }

  async function copyText(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.success("已复制");
    } catch {
      toast.error("复制失败");
    }
  }

  return (
    <div className="flex h-full flex-col gap-4 overflow-auto p-4 md:p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t("C2 实验台与通知队列")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("回连监听（direct / ssh / manual）· Payload Lab · 会话审批与命令台 · 通知队列（仅限授权测试）")}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
          {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />}
          刷新
        </Button>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">回连监听</CardTitle>
            <CardDescription>监听默认绑定 127.0.0.1；开启需人工确认；收到会话后需审批才可下发命令</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label>模式</Label>
                <select
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2 text-sm"
                  value={mode}
                  onChange={(e) => setMode(e.target.value)}
                >
                  <option value="direct">direct（本机直连）</option>
                  <option value="ssh">ssh（复用 OOB 隧道）</option>
                  <option value="manual">manual（手工转发）</option>
                </select>
              </div>
              <div>
                <Label>端口（0=随机）</Label>
                <Input value={port} onChange={(e) => setPort(e.target.value)} />
              </div>
              <div>
                <Label>任务 ID（可选）</Label>
                <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} />
              </div>
              <div>
                <Label>对外通告 Host（direct 可选）</Label>
                <Input value={advertiseHost} onChange={(e) => setAdvertiseHost(e.target.value)} />
              </div>
              <div>
                <Label>租约秒数（0=不自动停止）</Label>
                <Input value={ttlSeconds} onChange={(e) => setTtlSeconds(e.target.value)} placeholder="如 1800" />
              </div>
            </div>
            {mode === "manual" && (
              <div>
                <Label>手工回调地址（host:port）</Label>
                <Input value={manualEndpoint} onChange={(e) => setManualEndpoint(e.target.value)} placeholder="203.0.113.5:4444" />
              </div>
            )}
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={confirmListen} onChange={(e) => setConfirmListen(e.target.checked)} />
              我已确认这是授权测试目标，开启监听属于平台能力边界变更
            </label>
            <Button size="sm" onClick={() => void startListener()}>
              <Play className="size-4" /> 启动监听
            </Button>

            <div className="space-y-2">
              {listeners.length === 0 && <p className="text-sm text-muted-foreground">暂无监听</p>}
              {listeners.map((l) => (
                <div key={l.listener_id} className="flex items-center justify-between rounded-md border p-2 text-sm">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Badge variant={l.active ? "default" : "secondary"}>{l.active ? "运行中" : "已停止"}</Badge>
                      <span className="font-mono text-xs">{l.listener_id}</span>
                      <span className="text-muted-foreground">{l.mode}</span>
                    </div>
                    <div className="truncate text-xs text-muted-foreground">
                      绑定 {l.bind} → 回调 {l.callback_endpoint}（会话 {l.sessions}）
                    </div>
                    {l.lease_seconds ? (
                      <div className="truncate text-xs text-amber-600 dark:text-amber-400">
                        租约 {l.lease_seconds}s
                        {l.active && typeof l.remaining_seconds === "number" ? ` · 剩余 ${l.remaining_seconds}s` : ""}
                        {l.expires_at ? ` · 到期 ${l.expires_at}` : ""}
                      </div>
                    ) : null}
                  </div>
                  {l.active && (
                    <Button variant="outline" size="sm" onClick={() => void stopListener(l.listener_id)}>
                      <Square className="size-3" /> 停止
                    </Button>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Payload Lab</CardTitle>
            <CardDescription>生成回连载荷（仅用于授权目标验证；host 白名单校验防模板注入）</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label>类型</Label>
                <select
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2 text-sm"
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                >
                  {["bash", "bash_196", "python3", "nc", "socat", "perl", "php", "ruby", "powershell"].map((k) => (
                    <option key={k} value={k}>{k}</option>
                  ))}
                </select>
              </div>
              <div>
                <Label>编码</Label>
                <select
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2 text-sm"
                  value={encode}
                  onChange={(e) => setEncode(e.target.value)}
                >
                  <option value="raw">raw</option>
                  <option value="base64">base64</option>
                  <option value="url">url</option>
                </select>
              </div>
              <div>
                <Label>回调 Host</Label>
                <Input value={pHost} onChange={(e) => setPHost(e.target.value)} placeholder="203.0.113.7" />
              </div>
              <div>
                <Label>回调端口</Label>
                <Input value={pPort} onChange={(e) => setPPort(e.target.value)} />
              </div>
            </div>
            <Button size="sm" onClick={() => void generatePayload()}>生成载荷</Button>
            {payloadOut && (
              <div className="rounded-md border bg-muted/40 p-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">载荷命令</span>
                  <Button variant="ghost" size="sm" onClick={() => void copyText(payloadOut)}>
                    <Copy className="size-3" /> 复制
                  </Button>
                </div>
                <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">{payloadOut}</pre>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">回连会话与命令台</CardTitle>
          <CardDescription>需先在会话上点「审批通过」，之后才可下发命令并回读输出</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {sessions.length === 0 && <p className="text-sm text-muted-foreground">暂无回连会话</p>}
          {sessions.map((s) => (
            <div key={s.id} className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <Badge variant={s.status === "active" ? "default" : "secondary"}>{s.status}</Badge>
                  <Badge variant={s.approved ? "default" : "outline"}>
                    {s.approved ? "已审批" : "未审批"}
                  </Badge>
                  <span className="font-mono text-xs">{s.id}</span>
                  <span className="text-muted-foreground">远端 {s.remote_addr}</span>
                  <span className="text-muted-foreground">{s.bytes_received} bytes</span>
                </div>
                <div className="flex items-center gap-2">
                  {s.approved ? (
                    <Button variant="outline" size="sm" onClick={() => void approveSession(s.id, false)}>
                      <XCircle className="size-3" /> 撤销审批
                    </Button>
                  ) : (
                    <Button size="sm" onClick={() => void approveSession(s.id, true)}>
                      <CheckCircle2 className="size-3" /> 审批通过
                    </Button>
                  )}
                </div>
              </div>
              {s.preview && (
                <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 text-xs">
                  {s.preview}
                </pre>
              )}
              <div className="flex items-center gap-2">
                <Terminal className="size-4 text-muted-foreground" />
                <Input
                  placeholder="输入命令（需会话已审批且在线），如 id"
                  value={cmdBySession[s.id] || ""}
                  onChange={(e) => setCmdBySession((prev) => ({ ...prev, [s.id]: e.target.value }))}
                />
                <Button size="sm" disabled={runningCmd === s.id} onClick={() => void runCommand(s.id)}>
                  {runningCmd === s.id ? <Loader2 className="size-3 animate-spin" /> : <Play className="size-3" />}
                  执行
                </Button>
              </div>
              {outBySession[s.id] && (
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-black/85 p-2 text-xs text-green-300">
                  {outBySession[s.id]}
                </pre>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">通知队列（outbox）</CardTitle>
          <CardDescription>告警通知持久化队列：失败按指数退避重试，5 次失败标记 failed</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {queue.length === 0 && <p className="text-sm text-muted-foreground">暂无通知记录</p>}
          {queue.map((q) => (
            <div key={q.id} className="flex items-center justify-between rounded-md border p-2 text-sm">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <Badge variant={q.status === "sent" ? "default" : q.status === "failed" ? "destructive" : "secondary"}>
                    {q.status}
                  </Badge>
                  <span className="truncate">{q.title}</span>
                </div>
                {q.last_error && <div className="truncate text-xs text-muted-foreground">{q.last_error}</div>}
              </div>
              <span className="text-xs text-muted-foreground">尝试 {q.attempts} 次</span>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
