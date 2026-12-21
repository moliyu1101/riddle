"""Hypothesis-Driven Strategist Agent & Persistent Hypothesis Tree (v3.0).

Reads compact attack-surface state and coverage gaps, generates ranked
falsifiable verification hypotheses with explicit success/failure criteria,
tracks confidence updates, and prunes dead branches cleanly.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class HypothesisNode:
    id: str
    task_id: str
    title: str
    target_url: str = ""
    parent_id: str = ""
    dimension: str = "recon"
    rationale: str = ""
    success_criteria: str = ""
    failure_criteria: str = ""
    priority: float = 50.0
    confidence: float = 0.5
    status: str = "open"  # open | running | verified | refuted | pruned
    evidence: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "parent_id": self.parent_id,
            "target_url": self.target_url,
            "dimension": self.dimension,
            "title": self.title,
            "rationale": self.rationale,
            "success_criteria": self.success_criteria,
            "failure_criteria": self.failure_criteria,
            "priority": self.priority,
            "confidence": self.confidence,
            "status": self.status,
            "evidence": self.evidence,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class HypothesisTree:
    """Persistent tree of falsifiable security hypotheses backed by ``hypothesis_nodes``."""

    def __init__(self, task_id: str, *, db_path: str | Path | None = None) -> None:
        self.task_id = task_id
        self.db_path = db_path
        ensure_schema_once(db_path)

    def add_node(
        self,
        title: str,
        *,
        target_url: str = "",
        parent_id: str = "",
        dimension: str = "recon",
        rationale: str = "",
        success_criteria: str = "",
        failure_criteria: str = "",
        priority: float = 50.0,
        confidence: float = 0.5,
    ) -> HypothesisNode:
        now = _now_iso()
        nid = f"hyp_{uuid.uuid4().hex[:10]}"
        node = HypothesisNode(
            id=nid,
            task_id=self.task_id,
            parent_id=parent_id,
            target_url=target_url,
            dimension=dimension,
            title=title[:500],
            rationale=rationale,
            success_criteria=success_criteria,
            failure_criteria=failure_criteria,
            priority=float(priority),
            confidence=max(0.0, min(1.0, float(confidence))),
            status="open",
            evidence=[],
            created_at=now,
            updated_at=now,
        )
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO hypothesis_nodes
                (id, task_id, parent_id, target_url, dimension, title, rationale,
                 success_criteria, failure_criteria, priority, confidence, status,
                 evidence_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)
                """,
                (
                    node.id, node.task_id, node.parent_id, node.target_url, node.dimension,
                    node.title, node.rationale, node.success_criteria, node.failure_criteria,
                    node.priority, node.confidence, node.status, now, now,
                ),
            )
        return node

    def list_nodes(self, *, status: str = "") -> list[HypothesisNode]:
        sql = "SELECT * FROM hypothesis_nodes WHERE task_id = ?"
        params: list[Any] = [self.task_id]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY priority DESC, created_at ASC"
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[HypothesisNode] = []
        for r in rows:
            try:
                ev = json.loads(r["evidence_json"] or "[]")
            except Exception:
                ev = []
            out.append(
                HypothesisNode(
                    id=str(r["id"]),
                    task_id=str(r["task_id"]),
                    parent_id=str(r["parent_id"] or ""),
                    target_url=str(r["target_url"] or ""),
                    dimension=str(r["dimension"] or "recon"),
                    title=str(r["title"] or ""),
                    rationale=str(r["rationale"] or ""),
                    success_criteria=str(r["success_criteria"] or ""),
                    failure_criteria=str(r["failure_criteria"] or ""),
                    priority=float(r["priority"] or 50.0),
                    confidence=float(r["confidence"] or 0.5),
                    status=str(r["status"] or "open"),
                    evidence=ev if isinstance(ev, list) else [],
                    created_at=str(r["created_at"] or ""),
                    updated_at=str(r["updated_at"] or ""),
                )
            )
        return out

    def update_status(
        self,
        node_id: str,
        status: str,
        *,
        confidence: float | None = None,
        evidence_item: dict[str, Any] | None = None,
    ) -> HypothesisNode | None:
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            row = conn.execute(
                "SELECT * FROM hypothesis_nodes WHERE id = ? AND task_id = ?",
                (node_id, self.task_id),
            ).fetchone()
            if row is None:
                return None
            try:
                ev = json.loads(row["evidence_json"] or "[]")
            except Exception:
                ev = []
            if not isinstance(ev, list):
                ev = []
            if evidence_item is not None:
                ev.append(evidence_item)
            new_conf = float(row["confidence"] or 0.5) if confidence is None else max(0.0, min(1.0, float(confidence)))
            conn.execute(
                """
                UPDATE hypothesis_nodes
                SET status = ?, confidence = ?, evidence_json = ?, updated_at = ?
                WHERE id = ? AND task_id = ?
                """,
                (status, new_conf, json.dumps(ev, ensure_ascii=False), now, node_id, self.task_id),
            )
        nodes = [n for n in self.list_nodes() if n.id == node_id]
        return nodes[0] if nodes else None

    def next_open(self) -> HypothesisNode | None:
        opens = self.list_nodes(status="open")
        return opens[0] if opens else None


class Strategist:
    """High-level planner that synthesizes ranked hypotheses from surface state."""

    def __init__(self, task_id: str, *, db_path: str | Path | None = None) -> None:
        self.task_id = task_id
        self.tree = HypothesisTree(task_id, db_path=db_path)

    def seed_from_surface(
        self,
        target_url: str,
        *,
        endpoints: list[str] | None = None,
        has_credentials: bool = False,
        signals: list[str] | None = None,
    ) -> list[HypothesisNode]:
        """Generate structured falsifiable hypotheses deterministically from surface signals."""
        created: list[HypothesisNode] = []
        existing_titles = {n.title for n in self.tree.list_nodes()}

        def _ensure(title: str, dim: str, prio: float, rationale: str, ok_c: str, fail_c: str, parent: str = "") -> HypothesisNode | None:
            if title in existing_titles:
                return None
            existing_titles.add(title)
            n = self.tree.add_node(
                title,
                target_url=target_url,
                parent_id=parent,
                dimension=dim,
                rationale=rationale,
                success_criteria=ok_c,
                failure_criteria=fail_c,
                priority=prio,
            )
            created.append(n)
            return n

        root = _ensure(
            f"攻击面入口与配置暴露核验: {target_url}",
            "unauth_exposure",
            80.0,
            "基线盘点公开配置、契约文档与管理路由。",
            "未鉴权响应返回敏感配置、凭据或内部 API 契约",
            "全部敏感路径均严格返回 401/403/404",
        )
        root_id = root.id if root else ""
        if has_credentials:
            _ensure(
                f"多角色横向/纵向越权差分矩阵: {target_url}",
                "auth_idor",
                95.0,
                "已提供多角色身份，优先核验跨租户/跨角色边界隔离。",
                "低权或他人会话读取/修改了非归属资源且含敏感字段",
                "所有受保护对象均严格校验主体归属返回 403",
                parent=root_id,
            )
        for ep in (endpoints or [])[:8]:
            _ensure(
                f"接口边界与参数一致性核验: {ep}",
                "business_logic" if any(k in ep.lower() for k in ("order", "pay", "transfer", "approve", "coupon")) else "injection_rce",
                72.0,
                f"基于已发现路由 {ep} 验证鉴权、参数边界与状态一致性。",
                "复现确定性响应差异、越权数据或异常状态跃迁",
                "参数校验严格且未出现异常行为差异",
                parent=root_id,
            )
        for sig in (signals or [])[:6]:
            low = sig.lower()
            if "graphql" in low:
                _ensure(
                    f"GraphQL Schema 与字段级权限审计: {target_url}",
                    "unauth_exposure",
                    85.0,
                    "检测到 GraphQL 信号，验证匿名内省与敏感字段越权。",
                    "匿名/低权查询返回受限字段或全量敏感对象",
                    "禁用内省且字段级鉴权拦截有效",
                    parent=root_id,
                )
            elif "websocket" in low or "ws://" in low or "wss://" in low:
                _ensure(
                    f"WebSocket Origin 与 CSWSH 边界校验: {target_url}",
                    "auth_idor",
                    78.0,
                    "检测到 WebSocket 信号，核验跨站 Origin 握手拦截。",
                    "跨站恶意 Origin 仍完成握手并接收敏感消息",
                    "非白名单 Origin 握手被 403 拒绝",
                    parent=root_id,
                )
        return created

    def prune_low_confidence(self, *, threshold: float = 0.2) -> int:
        pruned = 0
        for node in self.tree.list_nodes(status="open"):
            if node.confidence < threshold:
                self.tree.update_status(node.id, "pruned")
                pruned += 1
        return pruned

    def ingest_static_source(
        self,
        source_text: str,
        *,
        base_url: str = "",
        filename: str = "",
    ) -> list[HypothesisNode]:
        """Bridge static source/JS findings directly into ranked HypothesisNodes."""
        from app.capabilities.static_to_dynamic import analyze_static_to_dynamic

        report = analyze_static_to_dynamic(source_text, base_url=base_url, filename=filename)
        created: list[HypothesisNode] = []
        existing = {n.title for n in self.tree.list_nodes()}
        for h in report.get("hypotheses") or []:
            title = str(h.get("title") or "")
            if not title or title in existing:
                continue
            existing.add(title)
            created.append(
                self.tree.add_node(
                    title,
                    target_url=str(h.get("target_url") or base_url),
                    dimension=str(h.get("dimension") or "injection_rce"),
                    rationale=str(h.get("rationale") or ""),
                    priority=float(h.get("priority") or 70.0),
                )
            )
        return created

    def synthesize_chains(self, facts: list[dict[str, Any]]) -> dict[str, Any]:
        """Correlate facts via chain_analyzer and enqueue top-priority chain hypotheses."""
        from app.capabilities.chain_analyzer import synthesize_risk_chains

        res = synthesize_risk_chains(facts)
        existing = {n.title for n in self.tree.list_nodes()}
        for chain in res.get("chains") or []:
            title = f"[攻击链] {chain['title']}"
            if title not in existing:
                existing.add(title)
                self.tree.add_node(
                    title,
                    dimension="chain_escalate",
                    rationale="; ".join(chain.get("verification_steps") or []),
                    priority=float(chain.get("score") or 90.0),
                )
        return res
