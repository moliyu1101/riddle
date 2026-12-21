"use client";

/**
 * Legacy HubTabs placeholder: navigation sub-tabs are now rendered inline inside
 * the AppShell topbar so pages never stack duplicate navigation bars.
 */
export type HubGroupKey = "tasks" | "assets" | "agents" | "infra" | "governance";

export function HubTabs(_props: { group: HubGroupKey; className?: string }) {
  return null;
}
