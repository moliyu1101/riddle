"use client";

import * as React from "react";
import { Check, Copy, Plug, Radio, RefreshCw } from "lucide-react";
import { toast } from "sonner";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { McpHubView } from "../settings/_components/extensions-config-tab";

interface BuiltinMcpInfo {
  server: string;
  version: string;
  tools: Array<{ name: string; description: string }>;
}

export default function McpServersPage() {
  const [mcpInfo, setMcpInfo] = React.useState<BuiltinMcpInfo | null>(null);
  const [copied, setCopied] = React.useState(false);
  const [loading, setLoading] = React.useState(false);

  const loadBuiltin = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/v1/mcp/tools", { credentials: "include" });
      if (res.ok) setMcpInfo((await res.json()) as BuiltinMcpInfo);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadBuiltin();
  }, [loadBuiltin]);

  const handleCopyConfig = async () => {
    const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:18800";
    const snippet = JSON.stringify(
      {
        mcpServers: {
          "riddle-1.0": {
            url: `${origin}/api/v1/mcp`,
          },
        },
      },
      null,
      2,
    );
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      toast.success("已复制 MCP 客户端配置 JSON（支持 Claude Code / Cursor / Windsurf）");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("复制失败，请手动复制");
    }
  };

  return (
    <WorkspacePage
      title="双向 MCP 扩展中心"
      badge="MCP 2024-11"
      description="既对外将 Riddle 1.0 蜂群能力暴露给 IDE 智能体调用，也支持挂载外部 MCP 工具扩展。"
      actions={
        <>
          <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => void loadBuiltin()} disabled={loading}>
            <RefreshCw className={`size-3.5 ${loading ? "animate-spin" : ""}`} /> 刷新状态
          </Button>
          <Button size="sm" className="h-8 gap-1.5 text-xs" onClick={() => void handleCopyConfig()}>
            {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
            复制客户端配置
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "内置 MCP Server", value: mcpInfo?.server ?? "riddle-1.0-mcp", hint: `HTTP POST /api/v1/mcp & stdio`, icon: Radio, accentClass: "text-emerald-500" },
          { label: "服务版本", value: `v${mcpInfo?.version ?? "1.0.0"}`, hint: "JSON-RPC 2.0 协议", icon: Plug, accentClass: "text-primary" },
          { label: "对外暴露工具", value: `${mcpInfo?.tools.length ?? 5} 个`, hint: "支持发起任务/查询态势/读取已验证漏洞", icon: Plug, accentClass: "text-sky-500" },
        ]}
      />

      {mcpInfo?.tools?.length ? (
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {mcpInfo.tools.map((t) => (
            <div key={t.name} className="rounded-xl border border-border/75 bg-card p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-mono font-semibold text-primary">{t.name}</span>
                <Badge variant="outline" className="text-[10px]">对外暴露</Badge>
              </div>
              <p className="mt-1.5 line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">{t.description}</p>
            </div>
          ))}
        </div>
      ) : null}

      <div className="rounded-xl border border-border/80 bg-card p-4">
        <McpHubView showHeader={false} />
      </div>
    </WorkspacePage>
  );
}
