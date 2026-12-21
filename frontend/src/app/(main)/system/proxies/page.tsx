"use client";

import * as React from "react";
import {
  Activity,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { EmptyCanvas, MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { riddleApi, type ProxyNodeItem, type ProxyPoolSettings } from "@/lib/riddle-api";
import { cn } from "@/lib/utils";

export default function ProxyPoolPage() {
  const [settings, setSettings] = React.useState<ProxyPoolSettings | null>(null);
  const [items, setItems] = React.useState<ProxyNodeItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [probingAll, setProbingAll] = React.useState(false);

  const [importOpen, setImportOpen] = React.useState(false);
  const [rawText, setRawText] = React.useState("");
  const [subUrl, setSubUrl] = React.useState("");
  const [importing, setImporting] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await riddleApi.getProxies();
      setSettings(res.settings);
      setItems(res.items ?? []);
    } catch (err) {
      toast.error(`加载代理池失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleProbeAll = async () => {
    setProbingAll(true);
    try {
      const res = await riddleApi.probeAllProxies();
      toast.success(`探活完成：${res.alive} / ${res.tested} 存活`);
      await loadAll();
    } catch (err) {
      toast.error(`探活失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setProbingAll(false);
    }
  };

  const handleImport = async () => {
    setImporting(true);
    try {
      if (subUrl.trim()) {
        const res = await riddleApi.importProxySubscriptionUrl(subUrl.trim());
        toast.success(`订阅导入完成：新增 ${res.added} 个节点`);
      } else if (rawText.trim()) {
        const res = await riddleApi.importProxies({ raw_text: rawText.trim() });
        toast.success(`批量导入完成：新增 ${res.added}，跳过 ${res.skipped}`);
      } else {
        toast.error("请输入代理列表或订阅 URL");
        return;
      }
      setImportOpen(false);
      setRawText("");
      setSubUrl("");
      await loadAll();
    } catch (err) {
      toast.error(`导入失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImporting(false);
    }
  };

  const aliveCount = items.filter((n) => n.enabled && !n.circuit_open).length;

  return (
    <WorkspacePage
      title="出口代理池"
      badge="EGRESS"
      description="统一管理出口代理节点、健康探活与 WAF 403/429 触发时的自动轮换策略。"
      actions={
        <>
          <div className="flex items-center gap-2 rounded-lg border border-border/75 bg-card px-3 py-1.5 text-xs">
            <span className="font-medium">启用代理池</span>
            <Switch
              checked={Boolean(settings?.global_enabled)}
              onCheckedChange={async (v) => {
                await riddleApi.saveProxySettings({ global_enabled: v });
                toast.success(v ? "已启用代理池" : "已切换直连");
                await loadAll();
              }}
            />
          </div>
          <Button variant="outline" size="sm" disabled={probingAll || items.length === 0} onClick={() => void handleProbeAll()}>
            <Activity className={cn("mr-1.5 size-3.5", probingAll && "animate-spin")} />
            全部探活
          </Button>
          <Button size="sm" onClick={() => setImportOpen(true)}>
            <Plus className="mr-1.5 size-3.5" /> 导入节点
          </Button>
        </>
      }
    >
      <MetricStrip
        items={[
          { label: "节点总数", value: items.length, icon: Globe, hint: `已启用 ${items.filter((i) => i.enabled).length}` },
          { label: "存活可用", value: aliveCount, icon: Activity, accentClass: aliveCount > 0 ? "text-emerald-500" : undefined, hint: "基于最近探活结果" },
          { label: "轮换策略", value: settings?.strategy || "round_robin", icon: RotateCcw, hint: `403/429 自动切换` },
        ]}
      />

      {loading ? (
        <div className="py-16 text-center text-xs text-muted-foreground">加载代理节点…</div>
      ) : items.length === 0 ? (
        <EmptyCanvas
          icon={Globe}
          title="代理池为空"
          description="导入 HTTP / SOCKS5 代理列表或订阅 URL 后即可自动参与出站轮换。"
          action={
            <Button size="sm" onClick={() => setImportOpen(true)}>
              <Plus className="mr-1.5 size-3.5" /> 导入代理节点
            </Button>
          }
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>节点地址</TableHead>
                <TableHead>出口 IP</TableHead>
                <TableHead>状态 / 延迟</TableHead>
                <TableHead>启用</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((node) => (
                <TableRow key={node.id}>
                  <TableCell>
                    <div className="font-mono font-medium text-xs">{node.label || node.masked_url}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{node.masked_url}</div>
                  </TableCell>
                  <TableCell>
                    <span className="font-mono text-[11px] text-muted-foreground">{node.last_exit_ip || "—"}</span>
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2 text-xs">
                      <Badge
                        variant={node.circuit_open ? "destructive" : node.enabled ? "default" : "secondary"}
                        className="text-[10px]"
                      >
                        {node.circuit_open ? "熔断中" : node.enabled ? "可用" : "已停用"}
                      </Badge>
                      {node.last_latency_ms ? (
                        <span className="font-mono text-[11px] text-muted-foreground">{node.last_latency_ms}ms</span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Switch
                      checked={node.enabled}
                      onCheckedChange={async (v) => {
                        await riddleApi.manageProxy(node.id, v ? "enable" : "disable");
                        await loadAll();
                      }}
                    />
                  </TableCell>
                  <TableCell className="space-x-1 text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs"
                      onClick={async () => {
                        await riddleApi.probeProxy(node.id);
                        await loadAll();
                      }}
                    >
                      <RefreshCw className="mr-1 size-3" /> 探活
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7 text-destructive"
                      onClick={async () => {
                        await riddleApi.manageProxy(node.id, "delete");
                        toast.success("已删除节点");
                        await loadAll();
                      }}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>导入代理节点</DialogTitle>
            <DialogDescription>支持每行一条代理 URL 或填入订阅地址。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div className="space-y-1">
              <Label className="text-xs">订阅 URL（可选）</Label>
              <Input className="font-mono text-xs" placeholder="https://..." value={subUrl} onChange={(e) => setSubUrl(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">批量节点文本（每行一条）</Label>
              <Textarea
                rows={5}
                className="font-mono text-xs"
                placeholder={"http://127.0.0.1:7890\nsocks5://user:pass@1.2.3.4:1080"}
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setImportOpen(false)}>取消</Button>
            <Button disabled={importing} onClick={() => void handleImport()}>
              {importing ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : null}
              确认导入
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </WorkspacePage>
  );
}
