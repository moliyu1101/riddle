"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Bot,
  Brain,
  Bug,
  Crosshair,
  GitBranch,
  Globe,
  LayoutDashboard,
  LogOut,
  type LucideIcon,
  MessageSquare,
  Moon,
  Network,
  PanelLeft,
  Plug,
  Plus,
  Radar,
  RadioTower,
  ScrollText,
  Search,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Sun,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { useCreateTaskModal } from "@/components/create-task-provider";
import { GlobalAiDrawer } from "@/components/global-ai-drawer";
import { Button } from "@/components/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { riddleApi, type RiddleTask } from "@/lib/riddle-api";
import { v3Api } from "@/lib/v3-api";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

interface RailItem {
  id: string;
  label: string;
  href: string;
  icon: LucideIcon;
  matchPrefixes: string[];
  badge?: string;
}

interface HubTab {
  label: string;
  href: string;
  icon: LucideIcon;
}

const PRIMARY_RAIL: RailItem[] = [
  { id: "dashboard", label: "作战总览", href: "/dashboard", icon: LayoutDashboard, matchPrefixes: ["/dashboard"] },
  { id: "chat", label: "AI 指挥台", href: "/chat", icon: MessageSquare, matchPrefixes: ["/chat"] },
  {
    id: "tasks",
    label: "任务作战",
    href: "/function/tasks",
    icon: Target,
    matchPrefixes: ["/function/tasks", "/function/traffic", "/function/commands", "/function/workflows"],
  },
  { id: "findings", label: "漏洞与报告", href: "/function/findings", icon: Bug, matchPrefixes: ["/function/findings"] },
  {
    id: "assets",
    label: "资产与情报",
    href: "/function/assets",
    icon: Network,
    matchPrefixes: ["/function/assets", "/function/collect", "/system/vulnintel"],
  },
];

const PLATFORM_RAIL: RailItem[] = [
  {
    id: "engine",
    label: "引擎与能力",
    href: "/system/agents",
    icon: Bot,
    matchPrefixes: ["/system/agents", "/system/llm", "/system/skills", "/system/tools", "/system/mcp"],
  },
  {
    id: "infra",
    label: "基础设施",
    href: "/system/oob",
    icon: Server,
    matchPrefixes: ["/system/oob", "/system/proxies", "/system/c2", "/system/webshell"],
  },
  {
    id: "governance",
    label: "治理与系统",
    href: "/system/governance",
    icon: ShieldAlert,
    matchPrefixes: ["/system/governance", "/system/intercept", "/system/logs", "/system/settings"],
  },
];

const HUB_SUBNAV: Array<{ title: string; prefixes: string[]; tabs: HubTab[] }> = [
  {
    title: "任务作战",
    prefixes: ["/function/tasks", "/function/traffic", "/function/commands", "/function/workflows"],
    tabs: [
      { label: "任务", href: "/function/tasks", icon: Target },
      { label: "蜂群图谱", href: "/function/workflows", icon: GitBranch },
      { label: "实证流量", href: "/function/traffic", icon: Activity },
      { label: "执行台", href: "/function/commands", icon: Terminal },
    ],
  },
  {
    title: "资产与情报",
    prefixes: ["/function/assets", "/function/collect", "/system/vulnintel"],
    tabs: [
      { label: "资产", href: "/function/assets", icon: Network },
      { label: "空间测绘", href: "/function/collect", icon: Radar },
      { label: "CVE 情报", href: "/system/vulnintel", icon: ShieldCheck },
    ],
  },
  {
    title: "引擎与能力",
    prefixes: ["/system/agents", "/system/llm", "/system/skills", "/system/tools", "/system/mcp"],
    tabs: [
      { label: "引擎", href: "/system/agents", icon: Bot },
      { label: "模型池", href: "/system/llm", icon: Brain },
      { label: "技能包", href: "/system/skills", icon: Sparkles },
      { label: "工具", href: "/system/tools", icon: Wrench },
      { label: "MCP", href: "/system/mcp", icon: Plug },
    ],
  },
  {
    title: "基础设施",
    prefixes: ["/system/oob", "/system/proxies", "/system/c2", "/system/webshell"],
    tabs: [
      { label: "沙盒与回连", href: "/system/oob", icon: RadioTower },
      { label: "代理池", href: "/system/proxies", icon: Globe },
      { label: "C2", href: "/system/c2", icon: Crosshair },
      { label: "Webshell", href: "/system/webshell", icon: Server },
    ],
  },
  {
    title: "治理与系统",
    prefixes: ["/system/governance", "/system/intercept", "/system/logs", "/system/settings"],
    tabs: [
      { label: "配额治理", href: "/system/governance", icon: SlidersHorizontal },
      { label: "边界审批", href: "/system/intercept", icon: ShieldAlert },
      { label: "日志审计", href: "/system/logs", icon: ScrollText },
      { label: "设置", href: "/system/settings", icon: Settings2 },
    ],
  },
];

function isActivePrefix(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function resolveCurrentSectionTitle(pathname: string): string {
  for (const r of [...PRIMARY_RAIL, ...PLATFORM_RAIL]) {
    if (r.matchPrefixes.some((p) => isActivePrefix(pathname, p))) return r.label;
  }
  return "知蠹 Riddle";
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = (usePathname() || "/dashboard").replace(/\/+$/, "") || "/dashboard";
  const router = useRouter();
  const user = useCurrentUser();
  const { openCreateTask } = useCreateTaskModal();
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);

  const [expanded, setExpanded] = React.useState(false);
  const [aiOpen, setAiOpen] = React.useState(false);
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [cmdQuery, setCmdQuery] = React.useState("");
  const [version, setVersion] = React.useState("1.0.0");
  const [pendingApprovals, setPendingApprovals] = React.useState(0);
  const [cmdTasks, setCmdTasks] = React.useState<RiddleTask[]>([]);

  React.useEffect(() => {
    try {
      const saved = window.localStorage.getItem("riddle.rail.expanded");
      if (saved === "1") setExpanded(true);
    } catch {
      // ignore
    }
    api
      .version()
      .then((v) => setVersion((v.version ?? "1.0.0").replace(/^v(?=\d)/, "")))
      .catch(() => {});
    const poll = () => {
      v3Api
        .getAttentionInbox()
        .then((res) => setPendingApprovals(res.attention_count ?? 0))
        .catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 15000);
    return () => clearInterval(timer);
  }, []);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && (e.key.toLowerCase() === "k" || e.key.toLowerCase() === "j")) {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  React.useEffect(() => {
    if (!cmdOpen) return;
    riddleApi
      .listTasks()
      .then((list) => setCmdTasks((list ?? []).slice(0, 12)))
      .catch(() => {});
  }, [cmdOpen]);

  const toggleRail = () => {
    setExpanded((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem("riddle.rail.expanded", next ? "1" : "0");
      } catch {
        // ignore
      }
      return next;
    });
  };

  const toggleTheme = () => {
    const next = themeMode === "dark" ? "light" : "dark";
    setThemeMode(next);
    persistPreference("theme_mode", next);
    document.documentElement.classList.toggle("dark", next === "dark");
    document.documentElement.setAttribute("data-theme-mode", next);
  };

  const handleLogout = () => {
    auth.clearToken(true);
    window.location.href = "/login";
  };

  const activeHub = HUB_SUBNAV.find((h) => h.prefixes.some((p) => isActivePrefix(pathname, p))) ?? null;
  const isDetailPage = pathname.startsWith("/function/tasks/detail") || pathname.startsWith("/function/findings/detail");
  const isEdgeToEdge =
    pathname === "/chat" ||
    pathname === "/function/workflows" ||
    pathname === "/function/traffic" ||
    pathname === "/function/commands" ||
    isDetailPage;
  const sectionTitle = resolveCurrentSectionTitle(pathname);

  const renderRailLink = (item: RailItem) => {
    const active = item.matchPrefixes.some((p) => isActivePrefix(pathname, p));
    const Icon = item.icon;
    const content = (
      <Link
        href={item.href}
        prefetch={false}
        className={cn(
          "group relative flex h-9 items-center rounded-lg text-xs font-medium transition-all",
          expanded ? "w-full gap-2.5 px-2.5" : "w-9 justify-center",
          active
            ? "bg-primary/12 text-primary"
            : "text-sidebar-foreground/75 hover:bg-sidebar-accent hover:text-sidebar-foreground",
        )}
      >
        {active ? (
          <span className="absolute top-1.5 bottom-1.5 -left-[7px] w-[3px] rounded-r-full bg-primary" aria-hidden />
        ) : null}
        <Icon className="size-4 shrink-0" />
        {expanded ? <span className="truncate">{item.label}</span> : null}
      </Link>
    );

    if (expanded) return <div key={item.id}>{content}</div>;
    return (
      <Tooltip key={item.id} delayDuration={120}>
        <TooltipTrigger asChild>{content}</TooltipTrigger>
        <TooltipContent side="right" className="text-xs">
          {item.label}
        </TooltipContent>
      </Tooltip>
    );
  };

  return (
    <div className="flex h-screen w-full overflow-hidden bg-background text-foreground">
      {/* Left Slim Icon Rail (60px collapsed / 212px expanded) */}
      <aside
        className={cn(
          "flex h-full shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[width] duration-200 ease-out",
          expanded ? "w-[212px]" : "w-[58px]",
        )}
      >
        {/* Brand */}
        <div className={cn("flex h-13 shrink-0 items-center border-b border-sidebar-border/80", expanded ? "gap-2.5 px-3" : "justify-center")}>
          <Link href="/dashboard" prefetch={false} className="flex min-w-0 items-center gap-2.5">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/riddle-logo.png"
              alt="知蠹 Riddle"
              width={30}
              height={30}
              className="shrink-0 rounded-lg ring-1 ring-border/70"
            />
            {expanded ? (
              <div className="min-w-0 leading-tight">
                <div className="flex items-center gap-1.5 truncate font-semibold text-sm tracking-tight">
                  <span>知蠹</span>
                  <span className="rounded bg-primary/14 px-1 py-0 font-mono text-[9px] text-primary">1.0</span>
                </div>
                <div className="truncate text-[10px] text-muted-foreground">自主安全引擎</div>
              </div>
            ) : null}
          </Link>
        </div>

        {/* Navigation Groups */}
        <nav className={cn("flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto py-3", expanded ? "px-2.5" : "items-center px-2")}>
          {expanded ? (
            <span className="mb-1 px-2 font-medium text-[10px] tracking-wider text-muted-foreground uppercase">作战</span>
          ) : null}
          {PRIMARY_RAIL.map(renderRailLink)}

          <div className={cn("my-2.5 h-px bg-sidebar-border", expanded ? "w-full" : "w-6")} />

          {expanded ? (
            <span className="mb-1 px-2 font-medium text-[10px] tracking-wider text-muted-foreground uppercase">底座</span>
          ) : null}
          {PLATFORM_RAIL.map(renderRailLink)}
        </nav>

        {/* Bottom Dock */}
        <div className={cn("flex shrink-0 flex-col gap-1 border-t border-sidebar-border/80 py-2.5", expanded ? "px-2.5" : "items-center px-2")}>
          <button
            type="button"
            onClick={toggleTheme}
            title="切换浅色 / 暗色"
            className={cn(
              "flex h-8 items-center rounded-lg text-xs text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
              expanded ? "w-full gap-2.5 px-2.5" : "w-9 justify-center",
            )}
          >
            {themeMode === "dark" ? <Sun className="size-4 shrink-0" /> : <Moon className="size-4 shrink-0" />}
            {expanded ? <span>{themeMode === "dark" ? "浅色模式" : "暗色模式"}</span> : null}
          </button>

          <button
            type="button"
            onClick={toggleRail}
            title={expanded ? "收起侧栏" : "展开侧栏"}
            className={cn(
              "flex h-8 items-center rounded-lg text-xs text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
              expanded ? "w-full gap-2.5 px-2.5" : "w-9 justify-center",
            )}
          >
            <PanelLeft className="size-4 shrink-0" />
            {expanded ? <span>收起导航</span> : null}
          </button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className={cn(
                  "mt-0.5 flex h-9 items-center rounded-lg text-xs transition-colors hover:bg-sidebar-accent",
                  expanded ? "w-full gap-2 px-2" : "w-9 justify-center",
                )}
              >
                <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/15 font-semibold text-[11px] text-primary">
                  {(user?.name || "R").slice(0, 1).toUpperCase()}
                </span>
                {expanded ? <span className="truncate font-medium">{user?.name || "Riddle"}</span> : null}
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent side="right" align="end" className="w-44 text-xs">
              <DropdownMenuItem asChild>
                <Link href="/system/settings">
                  <Settings2 className="mr-2 size-3.5" /> 系统设置
                </Link>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={handleLogout} className="text-destructive focus:text-destructive">
                <LogOut className="mr-2 size-3.5" /> 退出登录
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {!isDetailPage ? (
          <header className="flex h-13 shrink-0 items-center justify-between gap-3 border-b border-border/75 bg-background/85 px-4 backdrop-blur-md md:px-5">
            {/* Left: Hub Title + Inline Segmented Sub-nav (no stacked bar bloat!) */}
            <div className="flex min-w-0 items-center gap-3">
              <span className="hidden shrink-0 font-semibold text-sm tracking-tight sm:inline">{sectionTitle}</span>
              {activeHub ? (
                <>
                  <span className="hidden h-4 w-px bg-border sm:inline-block" />
                  <nav className="flex min-w-0 items-center gap-0.5 overflow-x-auto rounded-lg bg-muted/45 p-0.5">
                    {activeHub.tabs.map((tab) => {
                      const active =
                        pathname === tab.href ||
                        (tab.href !== "/function/tasks" && pathname.startsWith(`${tab.href}/`));
                      const Icon = tab.icon;
                      return (
                        <Link
                          key={tab.href}
                          href={tab.href}
                          prefetch={false}
                          className={cn(
                            "inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1 font-medium text-xs transition-all",
                            active
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <Icon className="size-3.5" />
                          <span>{tab.label}</span>
                        </Link>
                      );
                    })}
                  </nav>
                </>
              ) : null}
            </div>

            {/* Right: Search ⌘K + Approvals + Global AI ⌘I + + 新建任务 Alt+N */}
            <div className="flex shrink-0 items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setCmdOpen(true)}
                className="h-8 gap-2 border-border/70 bg-muted/35 px-2.5 font-normal text-muted-foreground shadow-none hover:text-foreground"
              >
                <Search className="size-3.5" />
                <span className="hidden text-xs lg:inline">搜索或指令</span>
                <kbd className="hidden rounded border border-border/80 bg-background px-1 font-mono text-[10px] sm:inline">
                  ⌘K
                </kbd>
              </Button>

              {pendingApprovals > 0 ? (
                <Button
                  variant="outline"
                  size="sm"
                  className="h-8 gap-1.5 border-amber-500/45 bg-amber-500/10 px-2.5 text-amber-700 text-xs hover:bg-amber-500/20 dark:text-amber-300"
                  asChild
                >
                  <Link href="/system/intercept">
                    <ShieldAlert className="size-3.5" />
                    <span>{pendingApprovals}</span>
                  </Link>
                </Button>
              ) : null}

              <Button
                variant="secondary"
                size="sm"
                className="h-8 gap-1.5 px-2.5 text-xs"
                onClick={() => setAiOpen(true)}
                title="全局唤起 AI 指挥官 (⌘I)"
              >
                <Sparkles className="size-3.5 text-primary" />
                <span className="hidden md:inline">AI</span>
              </Button>

              <Button
                size="sm"
                className="h-8 gap-1.5 px-3 text-xs shadow-xs transition-transform active:scale-[0.97]"
                onClick={() => openCreateTask()}
                title="新建挖掘任务 (Alt+N)"
              >
                <Plus className="size-3.5" />
                <span className="hidden sm:inline">新建任务</span>
              </Button>

              <span className="hidden font-mono text-[11px] text-muted-foreground xl:inline">v{version}</span>
            </div>
          </header>
        ) : null}

        <main
          className={cn(
            "min-h-0 flex-1",
            isEdgeToEdge ? "flex flex-col overflow-hidden" : "overflow-y-auto p-4 md:p-6",
          )}
        >
          {isEdgeToEdge ? children : <div className="riddle-fade mx-auto w-full max-w-[1680px]">{children}</div>}
        </main>
      </div>

      {/* Global Quick AI Drawer (⌘I) */}
      <GlobalAiDrawer open={aiOpen} onOpenChange={setAiOpen} />

      {/* Live ⌘K Command Palette */}
      <CommandDialog open={cmdOpen} onOpenChange={(v) => { setCmdOpen(v); if (!v) setCmdQuery(""); }}>
        <Command>
          <CommandInput
            placeholder="跳转模块、搜索任务或执行快捷指令…"
            value={cmdQuery}
            onValueChange={setCmdQuery}
          />
          <CommandList>
            <CommandEmpty>未找到匹配项</CommandEmpty>
            <CommandGroup heading="快捷动作">
              <CommandItem onSelect={() => { setCmdOpen(false); openCreateTask(); }}>
                <Plus className="size-3.5 text-primary" />
                <span>新建挖掘任务（Alt+N）</span>
              </CommandItem>
              <CommandItem onSelect={() => { setCmdOpen(false); setAiOpen(true); }}>
                <Sparkles className="size-3.5 text-primary" />
                <span>唤起全局 AI 指挥官（⌘I）</span>
              </CommandItem>
              <CommandItem onSelect={() => { setCmdOpen(false); toggleTheme(); }}>
                {themeMode === "dark" ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
                <span>切换至{themeMode === "dark" ? "浅色" : "暗色"}模式</span>
              </CommandItem>
            </CommandGroup>
            <CommandSeparator />
            <CommandGroup heading="导航模块">
              {[...PRIMARY_RAIL, ...PLATFORM_RAIL].map((item) => (
                <CommandItem
                  key={item.id}
                  value={`${item.label} ${item.href}`}
                  onSelect={() => { setCmdOpen(false); router.push(item.href); }}
                >
                  <item.icon className="size-3.5" />
                  <span>{item.label}</span>
                </CommandItem>
              ))}
              {HUB_SUBNAV.flatMap((h) => h.tabs).map((tab) => (
                <CommandItem
                  key={tab.href}
                  value={`${tab.label} ${tab.href}`}
                  onSelect={() => { setCmdOpen(false); router.push(tab.href); }}
                >
                  <tab.icon className="size-3.5 text-muted-foreground" />
                  <span>{tab.label}</span>
                </CommandItem>
              ))}
            </CommandGroup>
            {cmdTasks.length > 0 ? (
              <>
                <CommandSeparator />
                <CommandGroup heading="近期任务">
                  {cmdTasks.map((t) => (
                    <CommandItem
                      key={t.id}
                      value={`任务 ${t.name} ${t.id}`}
                      onSelect={() => {
                        setCmdOpen(false);
                        router.push(`/function/tasks/detail?id=${encodeURIComponent(t.id)}`);
                      }}
                    >
                      <Target className="size-3.5 text-muted-foreground" />
                      <span className="truncate">{t.name}</span>
                      <span className="ml-auto font-mono text-[10px] text-muted-foreground">{t.status}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            ) : null}
          </CommandList>
        </Command>
      </CommandDialog>
    </div>
  );
}
