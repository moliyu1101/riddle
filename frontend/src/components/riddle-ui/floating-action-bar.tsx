"use client";

import * as React from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface FloatingActionBarProps {
  count: number;
  label?: string;
  onClear: () => void;
  children: React.ReactNode;
  className?: string;
}

export function FloatingActionBar({
  count,
  label = "已选择",
  onClear,
  children,
  className,
}: FloatingActionBarProps) {
  if (count <= 0) return null;
  return (
    <div
      className={cn(
        "riddle-fade fixed bottom-5 left-1/2 z-40 flex -translate-x-1/2 flex-wrap items-center gap-2 rounded-full border border-border bg-popover/95 px-4 py-2 text-xs shadow-lg backdrop-blur-md",
        className,
      )}
    >
      <span className="font-medium tabular-nums">
        {label} <span className="font-mono text-primary">{count}</span> 项
      </span>
      <span className="h-4 w-px bg-border" />
      <div className="flex flex-wrap items-center gap-1.5">{children}</div>
      <Button variant="ghost" size="icon" className="ml-1 size-6 rounded-full" onClick={onClear} title="取消选择">
        <X className="size-3.5" />
      </Button>
    </div>
  );
}
