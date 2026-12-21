"use client";

import { WorkspacePage } from "@/components/riddle-ui";
import { ProxyPoolHubView } from "../settings/_components/extensions-config-tab";

export default function ProxyPoolPage() {
  return (
    <WorkspacePage
      title="出口代理池"
      badge="EGRESS"
      description="配置代理节点、健康探活与 WAF 403/429 触发时的蜂群自动轮换策略。"
    >
      <div className="rounded-xl border border-border/80 bg-card p-4">
        <ProxyPoolHubView showHeader={false} />
      </div>
    </WorkspacePage>
  );
}
