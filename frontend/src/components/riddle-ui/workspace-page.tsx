"use client";

import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

interface WorkspacePageProps {
  title: string;
  description?: string;
  badge?: string;
  status?: React.ReactNode;
  actions?: React.ReactNode;
  subnav?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  /** Remove inner padding/max-width for full-bleed canvas pages (e.g. graphs, split-panes). */
  fullBleed?: boolean;
}

export function WorkspacePage({
  title,
  description,
  badge,
  status,
  actions,
  subnav,
  children,
  className,
  fullBleed = false,
}: WorkspacePageProps) {
  return (
    <div className={cn("riddle-fade flex min-h-0 flex-1 flex-col", fullBleed ? "h-full" : "gap-5 p-4 md:p-6", className)}>
      <header
        className={cn(
          "flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between",
          fullBleed && "shrink-0 border-b border-border/70 px-5 py-3.5",
        )}
      >
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate font-semibold text-xl tracking-tight md:text-2xl">{title}</h1>
            {badge ? (
              <Badge
                variant="outline"
                className="border-primary/35 bg-primary/8 px-1.5 py-0 font-mono text-[10px] tracking-wider text-primary"
              >
                {badge}
              </Badge>
            ) : null}
            {status}
          </div>
          {description ? (
            <p className="max-w-3xl text-muted-foreground text-xs leading-relaxed md:text-[13px]">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </header>
      {subnav ? <div className={cn(fullBleed && "border-b border-border/70 px-5 py-2")}>{subnav}</div> : null}
      <div className={cn("min-h-0 flex-1", fullBleed ? "flex flex-col overflow-hidden" : "flex flex-col gap-5")}>
        {children}
      </div>
    </div>
  );
}
