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
import { GitBranch, Radio, RefreshCw, ShieldCheck } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  v3Api,
  type AutonomyIntent,
  type AutonomyOverviewResponse,
  type EvidenceGraphResponse,
  type SwarmOverviewResponse,
} from "@/lib/v3-api";

const INTENT_STYLE: Record<string, { bg: string; border: string; label: string }> = {
  open: { bg: "rgba(56, 189, 248, 0.12)", border: "#38bdf8", label: "待派发" },
  running: { bg: "rgba(251, 191, 36, 0.14)", border: "#fbbf24", label: "执行中" },
  done: { bg: "rgba(52, 211, 153, 0.14)", border: "#34d399", label: "已完成" },
  exhausted: { bg: "rgba(148, 163, 184, 0.12)", border: "#94a3b8", label: "已穷尽" },
  blocked: { bg: "rgba(248, 113, 113, 0.14)", border: "#f87171", label: "受阻" },
};

const BEE_STYLE: Record<string, { bg: string; border: string }> = {
  running: { bg: "rgba(251, 191, 36, 0.18)", border: "#fbbf24" },
  completed: { bg: "rgba(52, 211, 153, 0.14)", border: "#34d399" },
  stalled: { bg: "rgba(248, 113, 113, 0.18)", border: "#f87171" },
  terminated: { bg: "rgba(148, 163, 184, 0.12)", border: "#94a3b8" },
};

export function AutonomyGraphView({ taskId }: { taskId: string }) {
  const [overview, setOverview] = React.useState<AutonomyOverviewResponse | null>(null);
  const [swarm, setSwarm] = React.useState<SwarmOverviewResponse | null>(null);
  const [evGraph, setEvGraph] = React.useState<EvidenceGraphResponse | null>(null);
  const [selectedIntent, setSelectedIntent] = React.useState<AutonomyIntent | null>(null);
  const [loading, setLoading] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    try {
      const [ovRes, swRes, evRes] = await Promise.allSettled([
        v3Api.getAutonomyOverview(taskId),
        v3Api.getSwarmOverview(taskId),
        v3Api.getEvidenceGraph(taskId),
      ]);
      if (ovRes.status === "fulfilled") setOverview(ovRes.value);
      if (swRes.status === "fulfilled") setSwarm(swRes.value);
      if (evRes.status === "fulfilled") setEvGraph(evRes.value);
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
    const taskName = overview?.selected_task?.name || taskId;
    const rootId = `task:${taskId}`;
    outNodes.push({
      id: rootId,
      position: { x: 40, y: 16 },
      data: { label: `Mandate · ${taskName.slice(0, 22)}` },
      style: {
        background: "rgba(56, 189, 248, 0.2)",
        border: "1.5px solid #38bdf8",
        borderRadius: 12,
        padding: 8,
        fontSize: 12,
        fontWeight: 600,
        width: 240,
        color: "var(--foreground)",
      },
    });

    // Swarm Bees layer (if present)
    const bees = swarm?.bees ?? [];
    bees.slice(0, 12).forEach((b, i) => {
      const nid = `bee:${b.id}`;
      const st = BEE_STYLE[b.state] ?? BEE_STYLE.terminated;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 4) * 240, y: 110 + Math.floor(i / 4) * 84 },
        data: { label: `Bee D${b.depth} [${b.state}] · ${b.focus.slice(0, 18) || b.id.slice(-4)}` },
        style: {
          background: st.bg,
          border: `1.5px solid ${st.border}`,
          borderRadius: 10,
          padding: 7,
          fontSize: 11,
          width: 220,
          color: "var(--foreground)",
        },
      });
      const parent = b.parent_bee_id ? `bee:${b.parent_bee_id}` : rootId;
      outEdges.push({ id: `e-${parent}-${nid}`, source: parent, target: nid, animated: b.state === "running", style: { stroke: st.border } });
    });

    // Intents / Targets layer
    const intentOffsetY = bees.length > 0 ? 280 : 120;
    const intents = overview?.intents ?? [];
    intents.slice(0, 16).forEach((it, i) => {
      const nid = `intent:${it.id}`;
      const st = INTENT_STYLE[it.state] ?? INTENT_STYLE.open;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 4) * 240, y: intentOffsetY + Math.floor(i / 4) * 90 },
        data: { label: `[${it.dimension_label}] ${it.title.slice(0, 20)}` },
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
      const parent = it.parent_intent_id ? `intent:${it.parent_intent_id}` : rootId;
      outEdges.push({ id: `e-${parent}-${nid}`, source: parent, target: nid, animated: it.state === "running", style: { stroke: st.border } });
    });

    // Unlocked Capabilities layer
    const caps = evGraph?.capabilities ?? [];
    caps.slice(0, 6).forEach((c, i) => {
      const nid = `cap:${c.id}`;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 4) * 240, y: intentOffsetY + 210 },
        data: { label: `能力解锁 · ${c.kind}: ${c.label.slice(0, 18)}` },
        style: {
          background: "rgba(168, 85, 247, 0.16)",
          border: "1.5px solid #a855f7",
          borderRadius: 10,
          padding: 7,
          fontSize: 11,
          width: 220,
          color: "var(--foreground)",
        },
      });
      outEdges.push({ id: `e-${rootId}-${nid}`, source: rootId, target: nid, style: { stroke: "#a855f7" } });
    });

    // Findings layer
    (overview?.findings ?? []).slice(0, 10).forEach((f, i) => {
      const nid = `finding:${f.id}`;
      outNodes.push({
        id: nid,
        position: { x: 20 + (i % 4) * 250, y: intentOffsetY + 310 + Math.floor(i / 4) * 84 },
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
      outEdges.push({ id: `e-${rootId}-${nid}`, source: rootId, target: nid, animated: true, style: { stroke: "#f87171" } });
    });
    return { nodes: outNodes, edges: outEdges };
  }, [overview, swarm, evGraph, taskId]);

  const signals = swarm?.signals ?? [];
  const revisedCount = (evGraph?.facts ?? []).filter((f) => f.validity === "revised" || f.validity === "invalidated").length;

  return (
    <Card className="ops-surface overflow-hidden">
      <CardHeader className="flex flex-row items-center justify-between gap-2 pb-2">
        <div>
          <CardTitle className="flex items-center gap-1.5 text-base">
            <GitBranch className="size-4 text-primary" /> Riddle 1.0 Swarm 蜂群协同拓扑与可修订证据图
          </CardTitle>
          <CardDescription>
            活跃工蜂 {swarm?.budget.active_bees ?? 0}/{swarm?.budget.max_active_bees ?? 6} · 最大深度 {swarm?.budget.max_fission_depth ?? 3} · 能力解锁 {evGraph?.capabilities.length ?? 0} · 修订/作废事实 {revisedCount}
          </CardDescription>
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
              <Background gap={18} size={1} />
              <Controls />
              <MiniMap />
            </ReactFlow>
          </ReactFlowProvider>
        </div>

        {(signals.length > 0 || (evGraph?.capabilities.length ?? 0) > 0) && (
          <div className="grid gap-3 border-t border-border bg-muted/20 p-3 text-xs md:grid-cols-2">
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <Radio className="size-3.5 text-amber-400" />
                最新信息素信号流 ({signals.length})
              </div>
              <div className="space-y-1">
                {signals.slice(0, 4).map((s) => (
                  <div key={s.id} className="flex items-center justify-between gap-2 rounded border border-border/60 bg-background/60 px-2.5 py-1.5 font-mono text-[11px]">
                    <span className="truncate">{s.kind}</span>
                    <span className="truncate text-muted-foreground">{s.host || s.source_bee_id}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <ShieldCheck className="size-3.5 text-purple-400" />
                已注册零明文能力 ({evGraph?.capabilities.length ?? 0})
              </div>
              <div className="space-y-1">
                {(evGraph?.capabilities ?? []).slice(0, 4).map((c) => (
                  <div key={c.id} className="flex items-center justify-between gap-2 rounded border border-border/60 bg-background/60 px-2.5 py-1.5 text-[11px]">
                    <span className="truncate font-medium">{c.kind} · {c.label}</span>
                    <Badge variant="outline" className="font-mono text-[10px]">解锁 {c.unlocked_tickets_count} Ticket</Badge>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {selectedIntent && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-muted/30 px-4 py-2.5 text-xs">
            <div className="flex items-center gap-2">
              <Badge variant="outline">{selectedIntent.dimension_label}</Badge>
              <span className="font-medium">{selectedIntent.title}</span>
              <span className="text-muted-foreground">{selectedIntent.result_summary || selectedIntent.hypothesis}</span>
            </div>
            <Badge>{INTENT_STYLE[selectedIntent.state]?.label ?? selectedIntent.state}</Badge>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
