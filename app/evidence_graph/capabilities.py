"""Zero-plaintext Capability Registry & Automatic Swarm Ticket Unlocker.

Whenever a Bee verifies a new capability (cookie, JWT, API key, role session,
JS signer, or internal route), the secret material is encrypted into the vault
(AES-256-GCM) / registered with an opaque handle (never stored in plaintext in
the evidence graph), a `CapabilityPheromone` is emitted, and derived
high-priority SwarmTickets are automatically enqueued.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.vault import encrypt_secret_payload

_DERIVED_PLANS: dict[str, list[tuple[str, str, str, float]]] = {
    "cookie": [
        ("capability_exploit", "多角色越权与权限矩阵验证", "使用已解锁会话验证水平/垂直越权与管理员接口暴露", 210.0),
    ],
    "jwt": [
        ("capability_exploit", "JWT 鉴权边界与跨租户越权测试", "使用已解锁 JWT 验证声明校验、租户隔离与高危管理路由", 215.0),
    ],
    "role_session": [
        ("capability_exploit", "A/B/C 多角色越权差分矩阵", "对比新角色会话与基线角色响应差异，核验对象级权限隔离", 220.0),
    ],
    "api_key": [
        ("capability_exploit", "API Key 作用域与敏感接口枚举", "使用零明文凭据句柄测试敏感读写端点与过度授权", 205.0),
    ],
    "js_signer": [
        ("capability_exploit", "已还原签名器的受保护 API 深度检测", "复用沙箱签名助手对加密/签名接口开展注入与越权验证", 225.0),
    ],
    "internal_route": [
        ("capability_exploit", "内网可达路由 SSRF/跳板边界验证", "对新发现内网入口执行无害化可达性与敏感元数据边界验证", 230.0),
    ],
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class CapabilityUnlocker:
    """Stores secret capabilities encrypted at rest and automatically unlocks Swarm tickets."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def register_capability(
        self,
        *,
        task_id: str,
        kind: str,
        label: str,
        secret_material: Any = None,
        scope: str = "*",
        source_bee_id: str = "",
        target_url: str = "",
        host: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_kind = str(kind or "session").strip().lower()
        cap_id = f"cap_{uuid.uuid4().hex[:12]}"
        now = _now_iso()

        # Zero-plaintext storage: encrypt secret material using AES-256-GCM vault
        vault_ref = ""
        encrypted_blob = ""
        if secret_material not in (None, "", {}):
            payload = secret_material if isinstance(secret_material, dict) else {"value": str(secret_material)}
            encrypted_blob = encrypt_secret_payload(payload)
            vault_ref = f"vault://{task_id}/{cap_id}"

        meta = dict(metadata or {})
        if encrypted_blob:
            meta["encrypted_secret"] = encrypted_blob  # AES-256-GCM v2 ciphertext ONLY
        meta["has_secret"] = bool(encrypted_blob)

        # Spawn derived Swarm tickets automatically
        spawned_tickets: list[str] = []
        try:
            from app.swarm.board import SwarmBoard
            from app.swarm.frontier import SwarmFrontier

            frontier = SwarmFrontier(db_path=self.db_path)
            plans = _DERIVED_PLANS.get(norm_kind, [
                ("capability_exploit", f"利用新能力扩展验证：{label[:40]}", f"围绕能力 `{norm_kind}:{label}` 探索下游攻击面", 185.0),
            ])
            for tk_kind, tk_title, tk_obj, prio in plans:
                tk = frontier.enqueue_ticket(
                    task_id=task_id,
                    kind=tk_kind,
                    target_url=target_url or (f"https://{host}" if host else ""),
                    host=host or (scope if scope != "*" else ""),
                    title=f"{tk_title} ({label[:24]})",
                    objective=tk_obj,
                    spawned_by_bee_id=source_bee_id,
                    priority=prio,
                    pheromone_boost=30.0,
                    context={"capability_id": cap_id, "capability_kind": norm_kind, "vault_ref": vault_ref},
                    dedup_surface=False,
                )
                if tk is not None:
                    spawned_tickets.append(tk.id)
            if host:
                frontier.boost_host_tickets(task_id, host, boost=35.0)
            SwarmBoard(db_path=self.db_path).publish_signal(
                task_id,
                "CapabilityPheromone",
                {
                    "capability_id": cap_id,
                    "kind": norm_kind,
                    "label": label,
                    "vault_ref": vault_ref,
                    "scope": scope,
                    "unlocked_tickets": spawned_tickets,
                },
                host=host,
                source_bee_id=source_bee_id,
                ttl_seconds=1800,
            )
        except Exception:
            pass

        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO evidence_capabilities (
                    id, task_id, kind, label, vault_ref, scope, verified,
                    unlocked_tickets_count, source_bee_id, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    cap_id,
                    str(task_id),
                    norm_kind,
                    str(label or norm_kind)[:255],
                    vault_ref,
                    str(scope or "*")[:500],
                    len(spawned_tickets),
                    str(source_bee_id or ""),
                    json.dumps(meta, ensure_ascii=False),
                    now,
                ),
            )

        return {
            "ok": True,
            "capability_id": cap_id,
            "kind": norm_kind,
            "label": label,
            "vault_ref": vault_ref,
            "scope": scope,
            "unlocked_tickets": spawned_tickets,
            "unlocked_tickets_count": len(spawned_tickets),
        }
