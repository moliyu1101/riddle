"use client";

import { type ReactNode, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Plus, ShieldAlert, Sparkles } from "lucide-react";

import { useCreateTaskModal } from "@/components/create-task-provider";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import { v3Api } from "@/lib/v3-api";
import { cn } from "@/lib/utils";

import { HubContextBar } from "@/components/hub-context-bar";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { openCreateTask } = useCreateTaskModal();
  const [version, setVersion] = useState("");
  const [pendingApprovals, setPendingApprovals] = useState(0);

  useEffect(() => {
    api
      .version()
      .then((v) => setVersion((v.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
    const poll = () => {
      v3Api
        .getAutonomyOverview()
        .then((ov) => setPendingApprovals(ov.pending_approvals?.total ?? 0))
        .catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 15000);
    return () => clearInterval(timer);
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b border-border/70 bg-background/80 backdrop-blur-md transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit]",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex items-center gap-2">
            {pendingApprovals > 0 && (
              <Button variant="outline" size="sm" className="h-7 gap-1.5 border-amber-500/50 bg-amber-500/10 px-2.5 text-amber-600 text-xs hover:bg-amber-500/20 dark:text-amber-400" asChild>
                <Link href="/system/intercept">
                  <ShieldAlert className="size-3.5" />
                  <span>{pendingApprovals} 待审批</span>
                </Link>
              </Button>
            )}
            <Button
              size="sm"
              className="h-7 gap-1 px-2.5 text-xs shadow-xs transition-transform active:scale-[0.97]"
              onClick={() => openCreateTask()}
              title="新建挖掘任务 (Alt+N)"
            >
              <Plus className="size-3.5" />
              <span>新建任务</span>
            </Button>
            <Button variant="secondary" size="sm" className="h-7 gap-1.5 px-2.5 text-xs" asChild>
              <Link href="/chat">
                <Sparkles className="size-3.5 text-primary" />
                <span className="hidden sm:inline">AI 指挥台</span>
              </Link>
            </Button>
            {version && (
              <span className="hidden font-medium text-muted-foreground text-xs tabular-nums md:inline">知蠹 · v{version}</span>
            )}
            <LayoutControls />
            <ThemeSwitcher />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        <HubContextBar />
        {children}
      </div>
    </>
  );
}
