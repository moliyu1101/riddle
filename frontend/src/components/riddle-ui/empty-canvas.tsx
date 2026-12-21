"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface EmptyCanvasProps {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

export function EmptyCanvas({ icon: Icon, title, description, action, className }: EmptyCanvasProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-border/80 bg-muted/15 px-6 py-12 text-center",
        className,
      )}
    >
      <div className="flex size-10 items-center justify-center rounded-xl border border-border/70 bg-background text-muted-foreground shadow-2xs">
        <Icon className="size-4.5" />
      </div>
      <div className="max-w-sm space-y-1">
        <p className="font-medium text-sm text-foreground">{title}</p>
        {description ? <p className="text-muted-foreground text-xs leading-relaxed">{description}</p> : null}
      </div>
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}
