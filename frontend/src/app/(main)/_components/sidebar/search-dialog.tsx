"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { Plus, Search } from "lucide-react";

import { useCreateTaskModal } from "@/components/create-task-provider";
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
import type { NavMainItem } from "@/navigation/sidebar/sidebar-items";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

type SearchItem = {
  id: string;
  group: string;
  label: string;
  url: string;
  icon?: NavMainItem["icon"];
  disabled?: boolean;
  newTab?: boolean;
};

const sidebarGroupLabels = new Set(sidebarItems.flatMap((group) => (group.label ? [group.label] : [])));

function getSubItemGroup(groupLabel: string | undefined, itemTitle: string) {
  return sidebarGroupLabels.has(itemTitle) ? (groupLabel ?? "Other") : itemTitle;
}

const searchItems: SearchItem[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.map((sub) => ({
        id: sub.id,
        group: getSubItemGroup(group.label, item.title),
        label: sub.title,
        url: sub.url,
        icon: item.icon,
        disabled: sub.disabled,
        newTab: sub.newTab,
      }));
    }
    return [
      {
        id: item.id,
        group: group.label ?? "Other",
        label: item.title,
        url: item.url,
        icon: item.icon,
        disabled: item.disabled,
        newTab: item.newTab,
      },
    ];
  }),
);

function getAvailableItems(items: SearchItem[]) {
  return items.filter((item) => !item.disabled && !item.url.includes("coming-soon"));
}

const recommendations = getAvailableItems(searchItems);

function groupBy(items: SearchItem[]) {
  const groups = [...new Set(items.map((item) => item.group))];
  return groups.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  }));
}

export function SearchDialog() {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const router = useRouter();
  const { openCreateTask } = useCreateTaskModal();

  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if ((e.key === "k" || e.key === "j") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  const handleOpenChange = (value: boolean) => {
    setOpen(value);
    if (!value) setQuery("");
  };

  const handleSelect = (item: SearchItem) => {
    if (item.disabled) return;
    handleOpenChange(false);
    if (item.newTab) {
      window.open(item.url, "_blank", "noopener,noreferrer");
    } else {
      router.push(item.url);
    }
  };

  const renderGroups = (items: SearchItem[]) =>
    groupBy(items).map(({ group, items: groupItems }, index) => (
      <React.Fragment key={group}>
        {index > 0 && <CommandSeparator />}
        <CommandGroup heading={group}>
          {groupItems.map((item) => (
            <CommandItem
              disabled={item.disabled}
              key={`${group}-${item.id}`}
              value={`${item.group} ${item.label}`}
              onSelect={() => handleSelect(item)}
            >
              <span className="flex min-w-0 items-center gap-2">
                {item.icon && <item.icon />}
                <span className="truncate">{item.label}</span>
              </span>
            </CommandItem>
          ))}
        </CommandGroup>
      </React.Fragment>
    ));

  return (
    <>
      <Button
        onClick={() => handleOpenChange(true)}
        variant="outline"
        size="sm"
        className="h-8 gap-2 border-border/70 bg-muted/40 px-3 font-normal text-muted-foreground shadow-none hover:border-primary/40 hover:bg-accent/60 hover:text-foreground"
      >
        <Search className="size-3.5" />
        <span className="hidden sm:inline">命令面板 / 快速跳转</span>
        <kbd className="inline-flex h-5 select-none items-center gap-0.5 rounded border border-border/80 bg-background/80 px-1.5 font-mono font-medium text-[10px]">
          <span>⌘</span>K
        </kbd>
      </Button>
      <CommandDialog open={open} onOpenChange={handleOpenChange}>
        <Command>
          <CommandInput placeholder="搜索模块或快捷指令：新建任务、审批、任务、漏洞、资产…" value={query} onValueChange={setQuery} />
          <CommandList>
            <CommandEmpty>未找到匹配的模块或指令</CommandEmpty>
            {!query && (
              <CommandGroup heading="快捷操作">
                <CommandItem onSelect={() => { handleOpenChange(false); openCreateTask(); }}>
                  <Plus className="size-3.5 text-primary" />
                  <span>新建挖掘任务（Alt+N）</span>
                </CommandItem>
                <CommandItem onSelect={() => { handleOpenChange(false); router.push("/chat"); }}>
                  对话发起 / 实时介入（AI 指挥台）
                </CommandItem>
                <CommandItem onSelect={() => { handleOpenChange(false); router.push("/function/tasks"); }}>
                  进入任务作战室
                </CommandItem>
                <CommandItem onSelect={() => { handleOpenChange(false); router.push("/function/traffic"); }}>
                  实证流量库取证
                </CommandItem>
                <CommandItem onSelect={() => { handleOpenChange(false); router.push("/system/intercept"); }}>
                  查看护栏待审批队列
                </CommandItem>
                <CommandItem onSelect={() => { handleOpenChange(false); router.push("/system/llm"); }}>
                  模型与多角色路由配置
                </CommandItem>
              </CommandGroup>
            )}
            {query ? renderGroups(searchItems) : renderGroups(recommendations)}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
