"use client";

import * as React from "react";
import { Cpu, KeyRound, RadioTower } from "lucide-react";

import { MetricStrip, WorkspacePage } from "@/components/riddle-ui";
import { v3Api, type V3SandboxStatus } from "@/lib/v3-api";
import { OobAndHostEnvView } from "../settings/_components/extensions-config-tab";

export default function OobAndHostEnvPage() {
  const [sandbox, setSandbox] = React.useState<V3SandboxStatus | null>(null);

  React.useEffect(() => {
    v3Api.getSandboxStatus().then(setSandbox).catch(() => {});
  }, []);

  const isContainer = sandbox?.sandbox.active_backend === "container";

  return (
    <WorkspacePage
      title="沙盒与带外回连"
      badge="ISOLATION"
      description="统一管理容器隔离执行面、零明文凭据代注代理与 DNS / HTTP / SMTP 带外回连通道。"
    >
      <MetricStrip
        items={[
          {
            label: "沙盒执行环境",
            value: isContainer ? "OCI Container" : "Hardened Local",
            hint: isContainer ? "容器强隔离模式" : "设置 RIDDLE_SANDBOX_MODE=container 可启用容器隔离",
            icon: Cpu,
            accentClass: isContainer ? "text-emerald-500" : "text-amber-500",
          },
          {
            label: "凭据代注代理",
            value: sandbox?.identity_broker.zero_secret_mode ? "零明文托管" : "已就绪",
            hint: "LLM 与工具全程不接触明文 Cookie / Token",
            icon: KeyRound,
            accentClass: "text-emerald-500",
          },
          {
            label: "独立回调面",
            value: sandbox?.callback_plane.hmac_configured ? "HMAC 签名已启用" : "本地直连模式",
            hint: "POST /api/p1/oob/ingest",
            icon: RadioTower,
            accentClass: "text-sky-500",
          },
        ]}
      />
      <div className="rounded-xl border border-border/80 bg-card p-4">
        <OobAndHostEnvView showHeader={false} />
      </div>
    </WorkspacePage>
  );
}
