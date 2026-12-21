"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  Brain,
  Crosshair,
  GitBranch,
  Globe,
  type LucideIcon,
  Network,
  Plug,
  Radar,
  RadioTower,
  ScrollText,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { cn } from "@/lib/utils";

export type HubGroupKey = "tasks" | "assets" | "agents" | "infra" | "governance";

interface HubTabItem {
  label: string;
  href: string;
  icon: LucideIcon;
  hint?: string;
}

const HUB_GROUPS: Record<HubGroupKey, HubTabItem[]> = {
  tasks: [
    { label: "任务列表", href: "/function/tasks", icon: Target },
    { label: "实证流量库", href: "/function/traffic", icon: Activity },
    { label: "受控执行台", href: "/function/commands", icon: Terminal },
    { label: "全局决策图谱", href: "/function/workflows", icon: GitBranch },
  ],
  assets: [
    { label: "资产与双图", href: "/function/assets", icon: Network },
    { label: "空间测绘收集", href: "/function/collect", icon: Radar },
    { label: "漏洞情报流", href: "/system/vulnintel", icon: ShieldCheck },
  ],
  agents: [
    { label: "Agent 协同", href: "/system/agents", icon: Bot },
    { label: "模型与路由", href: "/system/llm", icon: Brain },
    { label: "技能包中心", href: "/system/skills", icon: Sparkles },
    { label: "工具目录", href: "/system/tools", icon: Wrench },
    { label: "MCP 扩展", href: "/system/mcp", icon: Plug },
  ],
  infra: [
    { label: "沙盒与回连", href: "/system/oob", icon: RadioTower },
    { label: "出口代理池", href: "/system/proxies", icon: Globe },
    { label: "C2 实验台", href: "/system/c2", icon: Crosshair },
    { label: "Webshell", href: "/system/webshell", icon: Server },
  ],
  governance: [
    { label: "配额与预算", href: "/system/governance", icon: SlidersHorizontal },
    { label: "护栏与审批", href: "/system/intercept", icon: ShieldAlert },
    { label: "运行与审计日志", href: "/system/logs", icon: ScrollText },
    { label: "系统配置", href: "/system/settings", icon: Settings2 },
  ],
};

export function HubTabs({ group, className }: { group: HubGroupKey; className?: string }) {
  const pathname = usePathname() || "";
  const clean = pathname.replace(/\/+$/, "");
  const tabs = HUB_GROUPS[group] ?? [];

  return (
    <nav
      aria-label={`${group} workspace tabs`}
      className={cn(
        "ops-surface inline-flex w-fit max-w-full flex-wrap items-center gap-1 rounded-xl p-1",
        className,
      )}
    >
      {tabs.map((tab) => {
        const active = clean === tab.href || (tab.href !== "/function/tasks" && clean.startsWith(`${tab.href}/`));
        const Icon = tab.icon;
        return (
          <Link
            key={tab.href}
            href={tab.href}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium text-xs transition-all",
              active
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:bg-accent/70 hover:text-foreground",
            )}
          >
            <Icon className="size-3.5 shrink-0" />
            <span className="whitespace-nowrap">{tab.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}
