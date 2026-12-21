"use client";

import * as React from "react";
import {
  Background,
  Controls,
  type Edge,
  MiniMap,
  type Node,
  ReactFlow,
  ReactFlowProvider,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch, RefreshCw } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { v3Api, type AutonomyIntent, type AutonomyOverviewResponse } from "@/lib/v3-api";

const INTENT_STYLE: Record<string, { bg: string; border: string; label: string }> = {
  open: { bg: "rgba(56, 189, 248, 0.12)", border: "#38bdf8", label: "待派发" },
  running: { bg: "rgba(251, 191, 36, 0.14)", border: "#fbbf24", label: "执行中" },
  done: { bg: "rgba(52, 211, 153, 0.14)", border: "#34d399", label: "已完成" },
  exhausted: { bg: "rgba(148, 163, 184, 0.12)", border: "#94a3b8", label: "已穷尽" },
  blocked: { bg: "rgba(248, 113, 113, 0.14)", border: "#f87171", label: "受阻" },
};

export function AutonomyGraphView({ taskId }: { taskId: string }) {
  const [overview, setOverview] = React.useState<AutonomyOverviewResponse | null>(null);
  const [selectedIntent, setSelectedIntent] = React.useState<AutonomyIntent | null>(null);
  const [loading, setLoading] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    try {
      const ov = await v3Api.getAutonomyOverview(taskId);
      setOverview(ov);
    } catch {
      // ignore transient errors
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 8000);
    return () => clearInterval(t);
  }, [load]);

  const { nodes, edges } = React.useMemo(() => {
    const outNodes: Node[] = [];
    const outEdges: Edge[] = [];
    if (!overview?.selected_task) return { nodes: outNodes, edges: outEdges };
    const task = overview.selected_task;
    const rootId = `task:${task.id}`;
    outNodes.push({
      id: rootId,
      position: { x: 40, y: 16 },
      data: { label: `${task.name} · ${task.track_mode}` },
      style: {
        background: "rgba(56, 189, 248, 0.18)",
        border: "1.5px solid #38bdf8",
        borderRadius: 12,
        padding: 8,
        fontSize: 12,
        fontWeight: 600,
        width: 240,
        color: "var(--foreground)",
      },
    });
    const hostMap = new Map<string, string>();
    overview.targets.slice(0, 10).forEach((tg, i) => {
      const nid = `host:${tg.id}`;
      hostMap.set(tg.host || tg.url, nid);
      outNodes.push({
        id: nid,
        position: { x: 20 + i * 240, y: 110 },
        data: { label: `${tg.host || tg.url} [${tg.status}]` },
        style: {
          background: "rgba(148, 163, 184, 0.12)",
          border: "1px solid rgba(148, 163, 184, 0.55)",
          borderRadius: 10,
          padding: 7,
          fontSize: 11,
          width: 210,
          color: "var(--foreground)",
        },
      });
      outEdges.push({ id: `e-${rootId}-${nid}`, source: rootId, target: nid });
    });
    overview.intents.slice(0, 20).forEach((it, i) => {
      const nid = `intent:${it.id}`;
      const st = INTENT_STYLE[it.state] ?? INTENT_STYLE.open;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 5) * 240, y: 220 + Math.floor(i / 5) * 105 },
        data: { label: `[${it.dimension_label}] ${it.title.slice(0, 22)}` },
        style: {
          background: st.bg,
          border: `1px solid ${st.border}`,
          borderRadius: 10,
          padding: 7,
          fontSize: 11,
          width: 215,
          color: "var(--foreground)",
        },
      });
      const parent = it.parent_intent_id ? `intent:${it.parent_intent_id}` : hostMap.get(it.host) ?? rootId;
      outEdges.push({ id: `e-${parent}-${nid}`, source: parent, target: nid, animated: it.state === "running", style: { stroke: st.border } });
    });
    overview.findings.slice(0, 12).forEach((f, i) => {
      const nid = `finding:${f.id}`;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 4) * 260, y: 455 + Math.floor(i / 4) * 90 },
        data: { label: `【${f.severity || "发现"}】${f.title.slice(0, 22)}` },
        style: {
          background: "rgba(248, 113, 113, 0.16)",
          border: "1.5px solid #f87171",
          borderRadius: 10,
          padding: 7,
          fontSize: 11,
          width: 230,
          color: "var(--foreground)",
        },
      });
      const t = overview.targets.find((x) => x.id === f.target_id);
      const parent = t ? `host:${t.id}` : rootId;
      outEdges.push({ id: `e-${parent}-${nid}`, source: parent, target: nid, animated: true, style: { stroke: "#f87171" } });
    });
    return { nodes: outNodes, edges: outEdges };
  }, [overview]);

  return (
    <Card className="ops-surface overflow-hidden">
      <CardHeader className="flex flex-row items-center justify-between pb-2">
        <div>
          <CardTitle className="flex items-center gap-1.5 text-base">
            <GitBranch className="size-4 text-primary" /> 实时自主决策图谱（目标 → 探索意图 → 攻击链发现）
          </CardTitle>
          <CardDescription>直连真实运行态，随智能体自主规划与验证实时更新。</CardDescription>
        </div>
        <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
          同步
        </Button>
      </CardHeader>
      <CardContent className="p-0">
        <div className="ops-grid-bg h-[360px] w-full border-t border-border">
          <ReactFlowProvider>
            <ReactFlow
              nodes={nodes}
              edges={edges}
              fitView
              onNodeClick={(_, n) => {
                if (n.id.startsWith("intent:")) {
                  const found = overview?.intents.find((it) => `intent:${it.id}` === n.id) ?? null;
                  setSelectedIntent(found);
                }
              }}
            >
              <Background gap={22} size={1} />
              <Controls />
              <MiniMap pannable zoomable />
            </ReactFlow>
          </ReactFlowProvider>
        </div>
        {selectedIntent && (
          <div className="border-t border-border/70 bg-muted/30 px-4 py-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium">{selectedIntent.title}</span>
              <Badge variant="outline">{INTENT_STYLE[selectedIntent.state]?.label ?? selectedIntent.state}</Badge>
            </div>
            {selectedIntent.hypothesis && (
              <p className="mt-1 text-muted-foreground">假设：{selectedIntent.hypothesis}</p>
            )}
            {selectedIntent.reflection && (
              <p className="mt-1 text-amber-500">反思：{selectedIntent.reflection}</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
