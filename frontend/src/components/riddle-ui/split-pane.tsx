"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface SplitPaneProps {
  left: React.ReactNode;
  right: React.ReactNode;
  leftClassName?: string;
  rightClassName?: string;
  className?: string;
}

export function SplitPane({
  left,
  right,
  leftClassName,
  rightClassName,
  className,
}: SplitPaneProps) {
  return (
    <div
      className={cn(
        "grid min-h-0 flex-1 grid-cols-1 overflow-hidden rounded-xl border border-border/80 bg-card lg:grid-cols-[minmax(300px,380px)_minmax(0,1fr)]",
        className,
      )}
    >
      <aside className={cn("flex min-h-0 flex-col border-b border-border/70 lg:border-r lg:border-b-0", leftClassName)}>
        {left}
      </aside>
      <section className={cn("flex min-h-0 min-w-0 flex-col", rightClassName)}>
        {right}
      </section>
    </div>
  );
}
