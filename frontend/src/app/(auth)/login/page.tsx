"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, ArrowRight, Loader2, ShieldHalf } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

function safeRedirectTarget(): string {
  if (typeof window === "undefined") return "/dashboard";
  const from = new URLSearchParams(window.location.search).get("from") || "";
  if (from.startsWith("/") && !from.startsWith("//") && !from.startsWith("/login")) {
    return from;
  }
  return "/dashboard";
}

// Keep neutral anti-fingerprint login copy (no product name/logo pre-auth).
export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [termsOpen, setTermsOpen] = useState(false);
  const [readToEnd, setReadToEnd] = useState(false);
  const termsBodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    auth
      .verifyServerAuth()
      .then(async ({ authRequired, authenticated }) => {
        if (cancelled) return;
        if (authRequired) {
          if (authenticated) {
            window.location.replace(safeRedirectTarget());
            return;
          }
          auth.clearToken(true);
          setChecking(false);
          return;
        }
        try {
          const { initialized } = await api.authStatus();
          if (cancelled) return;
          if (!initialized) {
            router.replace("/setup");
            return;
          }
          window.location.replace(safeRedirectTarget());
        } catch {
          if (!cancelled) {
            setError("无法连接到后端服务");
            setChecking(false);
          }
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("无法连接到后端服务");
          setChecking(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  useEffect(() => {
    if (!termsOpen) return;
    setReadToEnd(false);
    const el = termsBodyRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 8) setReadToEnd(true);
  }, [termsOpen]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed) {
      setError("请先阅读并同意《安全与合规声明》");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.login("Riddle", password);
      auth.setToken(token);
      window.location.replace(safeRedirectTarget());
    } catch (e) {
      const err = e as Error & { status?: number };
      if (!err.status) setError("网络异常，无法连接服务端");
      else if (err.status === 401 || err.status === 403) setError("访问口令不正确");
      else setError(err.message || "登录失败");
    } finally {
      setLoading(false);
    }
  }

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
            <ShieldHalf className="size-5" />
          </div>
          <div className="space-y-1">
            <h1 className="font-semibold text-lg tracking-tight">工作台访问验证</h1>
            <p className="text-muted-foreground text-xs">请输入访问口令进入授权安全评估平台</p>
          </div>
        </div>

        {checking ? (
          <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground text-xs">
            <Loader2 className="size-4 animate-spin" /> 正在连接服务…
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="login-password" className="text-xs font-medium">
                访问口令
              </Label>
              <Input
                id="login-password"
                type="password"
                autoFocus
                autoComplete="current-password"
                placeholder="输入访问口令"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="h-10 bg-background"
              />
            </div>

            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-border/70 bg-muted/25 p-2.5 text-xs text-muted-foreground">
              <Checkbox
                checked={agreed}
                onCheckedChange={(v) => setAgreed(Boolean(v))}
                className="mt-0.5"
              />
              <span>
                我已阅读并同意{" "}
                <button
                  type="button"
                  onClick={(e) => {
                    e.preventDefault();
                    setTermsOpen(true);
                  }}
                  className="font-medium text-primary hover:underline"
                >
                  《安全与合规声明》
                </button>
              </span>
            </label>

            {error ? (
              <div className="flex items-center gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-destructive text-xs">
                <AlertTriangle className="size-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            ) : null}

            <Button type="submit" className="h-10 w-full gap-1.5 font-medium" disabled={loading || !password}>
              {loading ? <Loader2 className="size-4 animate-spin" /> : null}
              进入工作台
              {!loading ? <ArrowRight className="size-4" /> : null}
            </Button>
          </form>
        )}
      </div>

      <Dialog open={termsOpen} onOpenChange={setTermsOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="text-base">安全与合规声明</DialogTitle>
          </DialogHeader>
          <div
            ref={termsBodyRef}
            onScroll={() => {
              const el = termsBodyRef.current;
              if (el && el.scrollTop + el.clientHeight >= el.scrollHeight - 8) setReadToEnd(true);
            }}
            className="max-h-64 space-y-2.5 overflow-y-auto rounded-lg border bg-muted/20 p-3.5 text-xs leading-relaxed text-muted-foreground"
          >
            <p>1. 本系统仅用于经过明确书面授权的安全测试、漏洞验证与防御演练。</p>
            <p>2. 严禁对未授权目标实施扫描、探测、数据提取或任何形式的破坏性操作。</p>
            <p>3. 操作者应对录入的目标范围、测试凭据及所有评估行为承担完整合规责任。</p>
            <p>4. 系统记录的所有测试过程、验证证据与审计事件均应妥善保管，严禁用于非法用途。</p>
          </div>
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="outline" size="sm">关闭</Button>
            </DialogClose>
            <Button
              size="sm"
              disabled={!readToEnd}
              onClick={() => {
                setAgreed(true);
                setTermsOpen(false);
              }}
            >
              {readToEnd ? "我已阅读并同意" : "请滚动至底部"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
