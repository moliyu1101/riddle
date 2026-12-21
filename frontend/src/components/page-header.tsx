"use client";

import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

interface PageHeaderProps {
  title: string;
  description?: string;
  badge?: string;
  actions?: ReactNode;
  className?: string;
}

export function PageHeader({ title, description, badge, actions, className }: PageHeaderProps) {
  return (
    <header
      className={cn(
        "flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between",
        className,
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
        </div>
        {description ? (
          <p className="max-w-3xl text-muted-foreground text-xs leading-relaxed md:text-[13px]">{description}</p>
        ) : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}
