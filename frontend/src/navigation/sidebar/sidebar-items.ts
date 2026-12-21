import {
  Activity,
  Bot,
  Brain,
  Bug,
  Crosshair,
  GitBranch,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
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

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "作战总览",
    items: [
      { id: "dashboard", title: "作战态势台", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "智能对话", url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: "自主编排 (v3)",
    items: [
      { id: "workflows", title: "假设树与验证台", url: "/function/workflows", icon: GitBranch, badge: "new" },
      { id: "tasks", title: "挖掘任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "漏洞与复审", url: "/function/findings", icon: Bug },
    ],
  },
  {
    id: 3,
    label: "资产与取证",
    items: [
      { id: "assets", title: "资产与双图", url: "/function/assets", icon: Network },
      { id: "collect", title: "空间测绘收集", url: "/function/collect", icon: Radar },
      { id: "traffic", title: "实证流量库", url: "/function/traffic", icon: Activity },
      { id: "commands", title: "受控执行台", url: "/function/commands", icon: Terminal },
    ],
  },
  {
    id: 4,
    label: "能力与情报",
    items: [
      { id: "vulnintel", title: "漏洞情报流", url: "/system/vulnintel", icon: ShieldCheck },
      { id: "skills", title: "技能包中心", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具目录", url: "/system/tools", icon: Wrench },
      { id: "mcp", title: "MCP 扩展", url: "/system/mcp", icon: Plug },
      { id: "oob", title: "回连与宿主环境", url: "/system/oob", icon: RadioTower },
      { id: "proxies", title: "出口代理池", url: "/system/proxies", icon: Globe },
      { id: "c2", title: "C2 实验台", url: "/system/c2", icon: Crosshair },
      { id: "webshell", title: "Webshell", url: "/system/webshell", icon: Server },
    ],
  },
  {
    id: 5,
    label: "治理与系统",
    items: [
      { id: "intercept", title: "护栏与审批", url: "/system/intercept", icon: ShieldAlert },
      { id: "governance", title: "治理与配额", url: "/system/governance", icon: SlidersHorizontal },
      { id: "agents", title: "Agent 协同", url: "/system/agents", icon: Bot },
      { id: "llm", title: "模型与路由", url: "/system/llm", icon: Brain },
      { id: "logs", title: "运行与审计日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
