"use client";

import * as React from "react";
import Link from "next/link";
import { cn } from "@/lib/utils";

export interface MetricStripItem {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  href?: string;
  icon?: React.ComponentType<{ className?: string }>;
  accentClass?: string;
  active?: boolean;
  onClick?: () => void;
}

export function MetricStrip({ items, className }: { items: MetricStripItem[]; className?: string }) {
  const cols =
    items.length <= 2
      ? "sm:grid-cols-2"
      : items.length === 3
        ? "sm:grid-cols-3"
        : items.length === 5
          ? "sm:grid-cols-2 lg:grid-cols-5"
          : "sm:grid-cols-2 lg:grid-cols-4";

  return (
    <div
      className={cn(
        "grid grid-cols-1 divide-y divide-border/70 overflow-hidden rounded-xl border border-border/80 bg-card sm:divide-x sm:divide-y-0",
        cols,
        className,
      )}
    >
      {items.map((item) => {
        const Icon = item.icon;
        const inner = (
          <div className="flex h-full flex-col justify-between gap-2 px-4 py-3.5">
            <div className="flex items-center justify-between gap-2 text-muted-foreground text-xs">
              <span className="truncate font-medium">{item.label}</span>
              {Icon ? <Icon className={cn("size-3.5 shrink-0", item.accentClass ?? "text-muted-foreground")} /> : null}
            </div>
            <div className="ops-kpi-value font-semibold text-2xl leading-none tracking-tight">{item.value}</div>
            {item.hint ? <div className="truncate text-[11px] text-muted-foreground">{item.hint}</div> : null}
          </div>
        );

        const interactiveClass = cn(
          "block text-left transition-colors hover:bg-muted/40 focus-visible:bg-muted/40 focus-visible:outline-none",
          item.active && "bg-primary/6 ring-1 ring-inset ring-primary/30",
        );

        if (item.href) {
          return (
            <Link key={item.label} href={item.href} className={interactiveClass}>
              {inner}
            </Link>
          );
        }
        if (item.onClick) {
          return (
            <button key={item.label} type="button" onClick={item.onClick} className={interactiveClass}>
              {inner}
            </button>
          );
        }
        return <div key={item.label}>{inner}</div>;
      })}
    </div>
  );
}
