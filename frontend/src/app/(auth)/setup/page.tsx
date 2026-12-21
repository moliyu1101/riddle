"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, ArrowRight, KeyRound, Loader2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="ops-grid-bg relative flex min-h-screen items-center justify-center bg-background px-4 py-12">
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(600px circle at 50% 10%, color-mix(in oklch, var(--primary) 10%, transparent), transparent 65%)",
        }}
      />
      <div className="riddle-fade relative w-full max-w-[380px] rounded-2xl border border-border/80 bg-card/92 p-7 shadow-lg backdrop-blur-md">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <div className="flex size-11 items-center justify-center rounded-xl border border-primary/25 bg-primary/10 text-primary">
            <KeyRound className="size-5" />
          </div>
          <div className="space-y-1">
            <h1 className="font-semibold text-lg tracking-tight">
              {unavailable ? "无法确认初始化状态" : "初始化访问口令"}
            </h1>
            <p className="text-muted-foreground text-xs leading-relaxed">
              {unavailable
                ? "后端或数据库暂时不可用，为避免覆盖已有口令已临时关闭入口。"
                : "首次部署，请设置一个至少 8 位的访问口令"}
            </p>
          </div>
        </div>

        {unavailable ? (
          <div className="space-y-3">
            {error ? (
              <div className="flex items-center gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-destructive text-xs">
                <AlertTriangle className="size-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            ) : null}
            <Button type="button" className="h-10 w-full" onClick={() => window.location.reload()}>
              重新检测
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="setup-password" className="text-xs font-medium">新口令</Label>
              <Input
                id="setup-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 8 位"
                autoFocus
                autoComplete="new-password"
                className="h-10 bg-background"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="setup-confirm" className="text-xs font-medium">确认口令</Label>
              <Input
                id="setup-confirm"
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="再次输入口令"
                autoComplete="new-password"
                className="h-10 bg-background"
              />
            </div>
            {error ? (
              <div className="flex items-center gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-destructive text-xs">
                <AlertTriangle className="size-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            ) : null}
            <Button type="submit" className="h-10 w-full gap-1.5 font-medium" disabled={loading || !password || !confirm}>
              {loading ? <Loader2 className="size-4 animate-spin" /> : null}
              设置并进入工作台
              {!loading ? <ArrowRight className="size-4" /> : null}
            </Button>
          </form>
        )}
      </div>
    </div>
  );
}
