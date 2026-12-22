"""Riddle 1.0 Attention Inbox — surface ONLY items requiring human attention.

Buckets (strictly real DB state, zero mock items):
1. ``boundary_approvals``: pending Mandate-boundary decisions in ``intercept_pending``.
2. ``blocked_items``: blocked ``ExplorationIntent`` / ``swarm_tickets`` needing physical unblock.
3. ``verified_deliverables``: reproduced/confirmed findings ready for final delivery.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection


def _table_exists(conn: Any, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def build_attention_inbox(
    task_id: str | None = None,
    *,
    limit: int = 30,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    ensure_schema_once(db_path)
    tid = str(task_id or "").strip()
    lim = max(1, min(int(limit or 30), 100))

    boundary_approvals: list[dict[str, Any]] = []
    blocked_items: list[dict[str, Any]] = []
    verified_deliverables: list[dict[str, Any]] = []

    with sync_connection(db_path) as conn:
        # 1) Pending Mandate boundary approvals
        if _table_exists(conn, "intercept_pending"):
            if tid:
                rows = conn.execute(
                    "SELECT id, task_id, tool, command, rule, reason, tier, status, created_at "
                    "FROM intercept_pending WHERE status = 'pending' AND task_id = ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (tid, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, task_id, tool, command, rule, reason, tier, status, created_at "
                    "FROM intercept_pending WHERE status = 'pending' "
                    "ORDER BY created_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            boundary_approvals = [
                {
                    "id": str(r["id"]),
                    "source": "intercept",
                    "task_id": str(r["task_id"] or ""),
                    "tool": str(r["tool"] or ""),
                    "command": str(r["command"] or "")[:300],
                    "rule": str(r["rule"] or ""),
                    "reason": str(r["reason"] or ""),
                    "tier": str(r["tier"] or "ask"),
                    "created_at": str(r["created_at"] or ""),
                }
                for r in rows
            ]

        # 2) Blocked Swarm tickets & ExplorationIntents
        if _table_exists(conn, "swarm_tickets"):
            if tid:
                t_rows = conn.execute(
                    "SELECT id, task_id, host, title, result_summary, updated_at "
                    "FROM swarm_tickets WHERE state = 'blocked' AND task_id = ? "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (tid, lim),
                ).fetchall()
            else:
                t_rows = conn.execute(
                    "SELECT id, task_id, host, title, result_summary, updated_at "
                    "FROM swarm_tickets WHERE state = 'blocked' "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            for r in t_rows:
                blocked_items.append(
                    {
                        "id": str(r["id"]),
                        "source": "swarm_ticket",
                        "task_id": str(r["task_id"] or ""),
                        "host": str(r["host"] or ""),
                        "title": str(r["title"] or ""),
                        "reason": str(r["result_summary"] or ""),
                        "updated_at": str(r["updated_at"] or ""),
                    }
                )

        if _table_exists(conn, "exploration_intents"):
            if tid:
                i_rows = conn.execute(
                    "SELECT id, task_id, host, title, result_summary, updated_at "
                    "FROM exploration_intents WHERE state = 'blocked' AND task_id = ? "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (tid, lim),
                ).fetchall()
            else:
                i_rows = conn.execute(
                    "SELECT id, task_id, host, title, result_summary, updated_at "
                    "FROM exploration_intents WHERE state = 'blocked' "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            for r in i_rows:
                blocked_items.append(
                    {
                        "id": str(r["id"]),
                        "source": "exploration_intent",
                        "task_id": str(r["task_id"] or ""),
                        "host": str(r["host"] or ""),
                        "title": str(r["title"] or ""),
                        "reason": str(r["result_summary"] or ""),
                        "updated_at": str(r["updated_at"] or ""),
                    }
                )

        # 3) Verified deliverables (strictly reproduced/accepted findings)
        if _table_exists(conn, "findings") and _table_exists(conn, "reviews"):
            base_sql = (
                "SELECT f.id, f.task_id, f.title, f.vuln_type, f.target_url, f.status, "
                "COALESCE(r.user_severity, r.severity_final, f.severity_claimed) AS severity, "
                "r.reproduced, r.verdict, f.created_at "
                "FROM findings f JOIN reviews r ON r.finding_id = f.id "
                "WHERE r.verdict = 'accepted' AND r.reproduced = 1 "
                "AND COALESCE(r.user_status, '') != 'rejected' "
                "AND COALESCE(f.status, '') != 'superseded' "
            )
            params: list[Any] = []
            if tid:
                base_sql += "AND f.task_id = ? "
                params.append(tid)
            base_sql += "ORDER BY f.created_at DESC LIMIT ?"
            params.append(lim)
            f_rows = conn.execute(base_sql, params).fetchall()
            verified_deliverables = [
                {
                    "id": str(r["id"]),
                    "task_id": str(r["task_id"] or ""),
                    "title": str(r["title"] or ""),
                    "vuln_type": str(r["vuln_type"] or ""),
                    "target_url": str(r["target_url"] or ""),
                    "severity": str(r["severity"] or ""),
                    "reproduced": bool(r["reproduced"]),
                    "status": str(r["status"] or ""),
                    "created_at": str(r["created_at"] or ""),
                }
                for r in f_rows
            ]

    attention_count = len(boundary_approvals) + len(blocked_items)
    return {
        "task_id": tid,
        "attention_count": attention_count,
        "total_items": attention_count + len(verified_deliverables),
        "boundary_approvals": boundary_approvals,
        "blocked_items": blocked_items,
        "verified_deliverables": verified_deliverables,
    }
