"use client";

import * as React from "react";
import { usePathname } from "next/navigation";
import { Cpu, KeyRound, RadioTower, ShieldCheck } from "lucide-react";

import { HubTabs, type HubGroupKey } from "@/components/hub-tabs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { v3Api, type V3AuditEvent, type V3Principal, type V3SandboxStatus } from "@/lib/v3-api";
import { toast } from "sonner";

function resolveSystemHubGroup(pathname: string): HubGroupKey | null {
  const clean = pathname.replace(/\/+$/, "");
  if (["/system/agents", "/system/llm", "/system/skills", "/system/tools", "/system/mcp"].some((p) => clean === p || clean.startsWith(`${p}/`))) {
    return "agents";
  }
  if (["/system/oob", "/system/proxies", "/system/c2", "/system/webshell"].some((p) => clean === p || clean.startsWith(`${p}/`))) {
    return "infra";
  }
  if (["/system/governance", "/system/intercept", "/system/logs", "/system/settings"].some((p) => clean === p || clean.startsWith(`${p}/`))) {
    return "governance";
  }
  return null;
}

export function HubContextBar() {
  const pathname = (usePathname() || "").replace(/\/+$/, "");
  const group = resolveSystemHubGroup(pathname);
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);
  const [auditOpen, setAuditOpen] = React.useState(false);
  const [events, setEvents] = React.useState<V3AuditEvent[]>([]);
  const [principals, setPrincipals] = React.useState<V3Principal[]>([]);
  const [name, setName] = React.useState("");
  const [role, setRole] = React.useState("reviewer");

  React.useEffect(() => {
    if (pathname === "/system/oob") {
      v3Api.getSandboxStatus().then(setSandbox).catch(() => {});
    }
    if (pathname === "/system/logs") {
      v3Api.listAuditEvents(15).then((r) => setEvents(r.items)).catch(() => {});
      v3Api.listPrincipals().then((r) => setPrincipals(r.items)).catch(() => {});
    }
  }, [pathname]);

  if (!group) return null;

  const handleIssue = async () => {
    if (!name.trim()) return;
    try {
      const prn = await v3Api.createPrincipal(name.trim(), role);
      toast.success(`已签发 ${prn.name}（令牌仅展示一次）：${prn.token.slice(0, 14)}…`);
      setName("");
      const [pRes, eRes] = await Promise.all([v3Api.listPrincipals(), v3Api.listAuditEvents(15)]);
      setPrincipals(pRes.items);
      setEvents(eRes.items);
    } catch (e) {
      toast.error(`签发失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div className="mb-4 space-y-3">
      <HubTabs group={group} />

      {pathname === "/system/oob" && sandbox && (
        <div className="ops-hero grid gap-2.5 rounded-xl p-3.5 sm:grid-cols-3">
          <div className="flex items-center gap-2.5 text-xs">
            <Cpu className="size-4 shrink-0 text-primary" />
            <div>
              <div className="text-muted-foreground">Zero-Trust 沙盒执行面</div>
              <div className="font-mono font-semibold">
                {sandbox.sandbox.active_backend === "container" ? "OCI Container (强隔离)" : "Hardened Local (降级)"}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2.5 text-xs">
            <KeyRound className="size-4 shrink-0 text-emerald-500" />
            <div>
              <div className="text-muted-foreground">Identity Broker</div>
              <div className="font-mono font-semibold text-emerald-500">
                {sandbox.identity_broker.zero_secret_mode ? "零明文凭据代注启用" : "未启用"}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2.5 text-xs">
            <RadioTower className="size-4 shrink-0 text-sky-400" />
            <div>
              <div className="text-muted-foreground">独立回调面</div>
              <div className="font-mono font-semibold">
                {sandbox.callback_plane.hmac_configured ? "HMAC 已启用" : "本地直连模式"}
              </div>
            </div>
          </div>
        </div>
      )}

      {pathname === "/system/logs" && (
        <div className="ops-surface rounded-xl p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-primary" />
              <span className="font-medium">RBAC 多主体与不可篡改审计</span>
              <Badge variant="outline" className="font-mono text-[10px]">主体 {principals.length}</Badge>
              <Badge variant="secondary" className="font-mono text-[10px]">审计事件 {events.length}+</Badge>
            </div>
            <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => setAuditOpen((v) => !v)}>
              {auditOpen ? "收起" : "管理 RBAC 与审计"}
            </Button>
          </div>
          {auditOpen && (
            <div className="mt-3 grid gap-3 border-t border-border/60 pt-3 lg:grid-cols-2">
              <div className="space-y-2">
                <div className="flex gap-2">
                  <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="新主体名称" className="h-8 text-xs" />
                  <select value={role} onChange={(e) => setRole(e.target.value)} className="h-8 rounded-md border border-input bg-background px-2 text-xs">
                    <option value="admin">admin</option>
                    <option value="operator">operator</option>
                    <option value="reviewer">reviewer</option>
                    <option value="auditor">auditor</option>
                  </select>
                  <Button size="sm" className="h-8 text-xs" onClick={() => void handleIssue()}>签发</Button>
                </div>
                <div className="space-y-1">
                  {principals.map((p) => (
                    <div key={p.id} className="flex items-center justify-between rounded border border-border/60 px-2.5 py-1.5">
                      <span>{p.name} <Badge variant="outline" className="ml-1 font-mono text-[10px]">{p.role}</Badge></span>
                      <Badge variant={p.enabled ? "default" : "secondary"}>{p.enabled ? "启用" : "吊销"}</Badge>
                    </div>
                  ))}
                </div>
              </div>
              <div className="max-h-40 space-y-1 overflow-auto font-mono text-[11px]">
                {events.map((ev) => (
                  <div key={ev.id} className="flex items-center justify-between rounded border border-border/60 px-2.5 py-1">
                    <span className="truncate text-primary">{ev.action}</span>
                    <span className="shrink-0 text-muted-foreground">{ev.actor} · {ev.created_at.slice(11, 19)}</span>
                  </div>
                ))}
                {events.length === 0 && <p className="text-muted-foreground">暂无审计事件。</p>}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
