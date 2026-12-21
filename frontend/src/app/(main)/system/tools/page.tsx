"use client";

import { Boxes, Brain, Code2, Cpu, GitBranch, Globe, KeyRound, Layers, Plug, Radio, Search, ShieldCheck } from "lucide-react";

import { WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { ToolsHubView } from "../settings/_components/extensions-config-tab";

const PRIMITIVES = [
  { name: "http_client", label: "HTTP 请求引擎", icon: Globe },
  { name: "browser_runtime", label: "浏览器运行时", icon: Layers },
  { name: "sandbox_exec", label: "隔离执行沙箱", icon: Cpu },
  { name: "oob_channel", label: "带外回连通道", icon: Radio },
  { name: "code_analyzer", label: "源码污点分析", icon: Code2 },
  { name: "asset_discover", label: "资产与指纹侦察", icon: Search },
  { name: "evidence_graph", label: "可修订证据图", icon: GitBranch },
  { name: "memory_recall", label: "经验记忆检索", icon: Brain },
  { name: "ticket_control", label: "蜂群协同控制", icon: Boxes },
  { name: "submit_candidate", label: "候选盲测提交", icon: ShieldCheck },
  { name: "mcp_invoke", label: "外部 MCP 调用", icon: Plug },
  { name: "task_control", label: "策略与状态读取", icon: KeyRound },
];

export default function ToolsDirectoryPage() {
  return (
    <WorkspacePage
      title="原子原语与工具目录"
      badge="12 PRIMITIVES"
      description="蜂群默认通过 12 个正交原子原语调度执行，底层支持统一管理内置工具与自定义扩展工具。"
    >
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
        {PRIMITIVES.map((p) => (
          <div key={p.name} className="flex items-center gap-2 rounded-lg border border-border/75 bg-card px-3 py-2 text-xs">
            <p.icon className="size-3.5 shrink-0 text-primary" />
            <div className="min-w-0">
              <div className="truncate font-medium">{p.label}</div>
              <div className="truncate font-mono text-[10px] text-muted-foreground">{p.name}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-border/80 bg-card p-4">
        <div className="mb-3 flex items-center gap-2">
          <h2 className="font-semibold text-sm">底层工具与自定义工具管理</h2>
          <Badge variant="outline" className="text-[10px]">受注入与出站防火墙保护</Badge>
        </div>
        <ToolsHubView showHeader={false} />
      </div>
    </WorkspacePage>
  );
}
