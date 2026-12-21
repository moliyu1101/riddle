"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";

import { CreateTaskDialog } from "@/app/(main)/function/tasks/_components/create-task-dialog";
import type { RiddleTask } from "@/lib/riddle-api";

type CreatedCallback = (task: RiddleTask) => void | Promise<void>;

interface CreateTaskModalContextValue {
  openCreateTask: (onCreated?: CreatedCallback) => void;
}

const CreateTaskModalContext = React.createContext<CreateTaskModalContextValue>({
  openCreateTask: () => {},
});

export function useCreateTaskModal() {
  return React.useContext(CreateTaskModalContext);
}

export function CreateTaskProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [open, setOpen] = React.useState(false);
  const callbackRef = React.useRef<CreatedCallback | undefined>(undefined);

  const openCreateTask = React.useCallback((onCreated?: CreatedCallback) => {
    callbackRef.current = onCreated;
    setOpen(true);
  }, []);

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.altKey || e.ctrlKey || e.metaKey || e.key.toLowerCase() !== "n") return;
      const target = e.target as HTMLElement | null;
      const tag = (target?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || target?.isContentEditable) return;
      e.preventDefault();
      setOpen(true);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const handleCreated = React.useCallback(
    async (task: RiddleTask) => {
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("riddle:task-created", { detail: task }));
      }
      toast.success(`任务已就绪：${task.name}`, {
        description: "已自动挂载安全策略与蜂群验证队列",
        action: {
          label: "查看详情",
          onClick: () => router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`),
        },
      });
      const cb = callbackRef.current;
      callbackRef.current = undefined;
      if (cb) {
        await cb(task);
      }
    },
    [router],
  );

  return (
    <CreateTaskModalContext.Provider value={{ openCreateTask }}>
      {children}
      <CreateTaskDialog open={open} onOpenChange={setOpen} onCreated={handleCreated} />
    </CreateTaskModalContext.Provider>
  );
}
