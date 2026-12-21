import {
  Bot,
  Bug,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Server,
  ShieldAlert,
  Target,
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

/**
 * 统一工作流导航（2 组 · 8 个核心工作区）：
 * 其余 15 个细分页面通过各 Hub 顶部的 HubTabs 无缝切换，旧 URL 100% 保留直达。
 */
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "作战主线",
    items: [
      { id: "dashboard", title: "作战总览", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "AI 指挥台", url: "/chat", icon: MessageSquare, badge: "new" },
      { id: "tasks", title: "任务作战室", url: "/function/tasks", icon: Target },
      { id: "findings", title: "漏洞与报告", url: "/function/findings", icon: Bug },
      { id: "assets", title: "资产与情报", url: "/function/assets", icon: Network },
    ],
  },
  {
    id: 2,
    label: "底座与配置",
    items: [
      { id: "agents", title: "智能体与能力", url: "/system/agents", icon: Bot },
      { id: "infra", title: "基础设施", url: "/system/oob", icon: Server },
      { id: "governance", title: "治理与系统", url: "/system/governance", icon: ShieldAlert },
    ],
  },
];
