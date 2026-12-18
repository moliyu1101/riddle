"use client";

import * as React from "react";
import { Loader2, Play, Plus, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { riddleFetch } from "@/lib/riddle-api";
import { useT } from "@/lib/i18n";

type WebshellItem = {
  id: string;
  task_id: string;
  url: string;
  kind: string;
  param_name: string;
  password_set: boolean;
  status: string;
  note: string;
  last_output_preview: string;
  last_test_at: string;
};

export default function WebshellPage() {
  const t = useT();
  const [items, setItems] = React.useState<WebshellItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [url, setUrl] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [paramName, setParamName] = React.useState("cmd");
  const [password, setPassword] = React.useState("");
  const [passwordParam, setPasswordParam] = React.useState("");
  const [note, setNote] = React.useState("");
  const [execConfirm, setExecConfirm] = React.useState(false);
  const [cmdBy, setCmdBy] = React.useState<Record<string, string>>({});
  const [outBy, setOutBy] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await riddleFetch<{ ok: boolean; items: WebshellItem[] }>("/p4/webshell?limit=50");
      setItems(res.items || []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function register() {
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string }>("/p4/webshell", {
        method: "POST",
        body: JSON.stringify({
          url,
          task_id: taskId,
          param_name: paramName || "cmd",
          password,
          password_param: passwordParam,
          note,
        }),
      });
      if (!res.ok) {
        toast.error(res.error || "登记失败");
        return;
      }
      toast.success("Webshell 已登记");
      setUrl("");
      setPassword("");
      setNote("");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "登记失败");
    }
  }

  async function test(id: string) {
    setBusy(id);
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string; marker_matched?: boolean; evidence?: string }>(
        `/p4/webshell/${encodeURIComponent(id)}/test`,
        { method: "POST" },
      );
      if (!res.ok) {
        toast.error(res.error || "测试失败");
        return;
      }
      toast[res.marker_matched ? "success" : "error"](res.marker_matched ? "连通性正常（标记命中）" : "连通性异常（标记未命中）");
      setOutBy((p) => ({ ...p, [id]: String(res.evidence || "") }));
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "测试失败");
    } finally {
      setBusy("");
    }
  }

  async function exec(id: string) {
    if (!execConfirm) {
      toast.error("请先勾选授权执行确认");
      return;
    }
    setBusy(id);
    try {
      const res = await riddleFetch<{ ok: boolean; error?: string; output?: string }>(
        `/p4/webshell/${encodeURIComponent(id)}/exec`,
        { method: "POST", body: JSON.stringify({ command: cmdBy[id] || "", confirm: true }) },
      );
      if (!res.ok) {
        toast.error(res.error || "执行失败");
        return;
      }
      setOutBy((p) => ({ ...p, [id]: res.output || "(无输出)" }));
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "执行失败");
    } finally {
      setBusy("");
    }
  }

  async function remove(id: string) {
    try {
      await riddleFetch(`/p4/webshell/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    }
  }

  return (
    <div className="flex h-full flex-col gap-4 overflow-auto p-4 md:p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t("Webshell 台账")}</h1>
          <p className="text-sm text-muted-foreground">{t("口令加密落库 · 连通性测试 · confirm 门控命令执行（仅限授权目标）")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />} 刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">登记 Webshell</CardTitle>
          <CardDescription>口令将使用保险库密钥认证加密存储，列表与接口不回显</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-3">
          <div className="md:col-span-2">
            <Label>URL</Label>
            <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://target.example.com/shell.php" />
          </div>
          <div>
            <Label>任务 ID（可选）</Label>
            <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} />
          </div>
          <div>
            <Label>命令参数名</Label>
            <Input value={paramName} onChange={(e) => setParamName(e.target.value)} />
          </div>
          <div>
            <Label>连接口令（可选）</Label>
            <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          <div>
            <Label>口令参数名（可选）</Label>
            <Input value={passwordParam} onChange={(e) => setPasswordParam(e.target.value)} placeholder="pass" />
          </div>
          <div className="md:col-span-2">
            <Label>备注</Label>
            <Input value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          <div className="flex items-end">
            <Button onClick={() => void register()} disabled={!url}>
              <Plus className="size-4" /> 登记
            </Button>
          </div>
        </CardContent>
      </Card>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={execConfirm} onChange={(e) => setExecConfirm(e.target.checked)} />
        我确认仅对授权目标执行命令，并接受执行留痕
      </label>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">台账列表</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {items.length === 0 && <p className="text-sm text-muted-foreground">暂无 Webshell 记录</p>}
          {items.map((it) => (
            <div key={it.id} className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <Badge variant={it.status === "ok" ? "default" : it.status === "fail" ? "destructive" : "secondary"}>
                    {it.status}
                  </Badge>
                  <span className="break-all font-mono text-xs">{it.url}</span>
                  {it.task_id && <span className="text-xs text-muted-foreground">任务 {it.task_id}</span>}
                  <span className="text-xs text-muted-foreground">{it.password_set ? "口令已加密保存" : "无口令"}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" disabled={busy === it.id} onClick={() => void test(it.id)}>
                    {busy === it.id ? <Loader2 className="size-3 animate-spin" /> : <Play className="size-3" />} 测试连通
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => void remove(it.id)}>
                    <Trash2 className="size-3" /> 删除
                  </Button>
                </div>
              </div>
              {it.last_output_preview && (
                <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 text-xs">
                  {it.last_output_preview}
                </pre>
              )}
              <div className="flex items-center gap-2">
                <Input
                  placeholder="输入命令（需勾选上方授权确认），如 id"
                  value={cmdBy[it.id] || ""}
                  onChange={(e) => setCmdBy((p) => ({ ...p, [it.id]: e.target.value }))}
                />
                <Button size="sm" disabled={busy === it.id || !execConfirm} onClick={() => void exec(it.id)}>
                  执行
                </Button>
              </div>
              {outBy[it.id] && (
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-black/85 p-2 text-xs text-green-300">
                  {outBy[it.id]}
                </pre>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
