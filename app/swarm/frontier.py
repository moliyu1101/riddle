"""SwarmFrontier — CAS atomic claim queue with shared surface deduplication."""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.db.gateway import ensure_schema_once, sync_connection
from app.swarm.models import SwarmTicket


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(str(raw or "{}"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def compute_surface_hash(
    task_id: str,
    host: str,
    method: str = "GET",
    path: str = "/",
    param_sig: str = "",
) -> str:
    """Canonical fingerprint preventing multiple Bees from duplicating work."""
    norm_path = re.sub(r"/\d+(?=/|$)", "/{id}", str(path or "/").strip().lower())
    norm_params = ",".join(sorted(p.strip().lower() for p in str(param_sig or "").split(",") if p.strip()))
    raw = f"{task_id}|{str(host or '').strip().lower()}|{str(method or 'GET').upper()}|{norm_path}|{norm_params}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _row_to_ticket(row: Any) -> SwarmTicket:
    return SwarmTicket(
        id=str(row["id"]),
        task_id=str(row["task_id"]),
        parent_ticket_id=str(row["parent_ticket_id"] or ""),
        spawned_by_bee_id=str(row["spawned_by_bee_id"] or ""),
        claimed_by_bee_id=str(row["claimed_by_bee_id"] or ""),
        kind=str(row["kind"] or "explore"),
        target_url=str(row["target_url"] or ""),
        host=str(row["host"] or ""),
        surface_hash=str(row["surface_hash"] or ""),
        title=str(row["title"] or ""),
        objective=str(row["objective"] or ""),
        depth=int(row["depth"] or 0),
        priority=float(row["priority"] or 100.0),
        pheromone_boost=float(row["pheromone_boost"] or 0.0),
        attempt_count=int(row["attempt_count"] or 0),
        max_attempts=int(row["max_attempts"] or 3),
        elapsed_ms=int(row["elapsed_ms"] or 0),
        state=str(row["state"] or "open"),
        result_summary=str(row["result_summary"] or ""),
        result=_loads_dict(row["result_json"]),
        context=_loads_dict(row["context_json"]),
        created_at=str(row["created_at"] or ""),
        updated_at=str(row["updated_at"] or ""),
    )


def _is_parent_task_runnable(conn: Any, task_id: str) -> bool:
    """Reject claiming/completing tickets unless parent task is explicitly ``running``.

    - If ``tasks`` table exists and has at least one row, a missing ``task_id``
      (deleted parent task) MUST fail closed (returns ``False``).
    - If no ``tasks`` table exists or the table is completely empty (isolated
      ticket-only unit tests), allow claim.
    """
    try:
        tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='tasks'").fetchone()
        if tbl is None:
            return True
        any_task = conn.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
        if any_task is None:
            return True
        row = conn.execute("SELECT status FROM tasks WHERE id = ? LIMIT 1", (str(task_id),)).fetchone()
    except Exception:
        return False
    if row is None:
        return False
    return str(row["status"] or "").strip().lower() == "running"


def _record_stale_result_audit(task_id: str, ticket_id: str, bee_id: str, attempt: int | None, state: str, summary: str) -> None:
    try:
        from app.rbac_audit import record_audit_event

        record_audit_event(
            "swarm.stale_result_rejected",
            actor=str(bee_id or "unknown_bee"),
            resource_type="swarm_ticket",
            resource_id=str(ticket_id),
            outcome="rejected",
            detail={
                "task_id": str(task_id),
                "expected_attempt": attempt,
                "attempted_state": str(state),
                "summary": str(summary or "")[:300],
            },
        )
    except Exception:
        pass


class SwarmFrontier:
    """Thread- and multi-process-safe Swarm ticket frontier backed by unified DB gateway."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def enqueue_ticket(
        self,
        *,
        task_id: str,
        kind: str = "explore",
        target_url: str = "",
        host: str = "",
        method: str = "GET",
        param_sig: str = "",
        title: str = "",
        objective: str = "",
        parent_ticket_id: str = "",
        spawned_by_bee_id: str = "",
        depth: int = 0,
        priority: float = 100.0,
        pheromone_boost: float = 0.0,
        max_attempts: int = 3,
        context: dict[str, Any] | None = None,
        dedup_surface: bool = True,
    ) -> SwarmTicket | None:
        parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}") if target_url else None
        norm_host = str(host or (parsed.hostname if parsed else "") or "").strip().lower()[:255]
        norm_path = (parsed.path if parsed else "/") or "/"
        shash = compute_surface_hash(task_id, norm_host, f"{method}:{kind}", norm_path, param_sig)
        now = _now_iso()
        tid = f"tk_{uuid.uuid4().hex[:12]}"

        with sync_connection(self.db_path, commit=True) as conn:
            if dedup_surface:
                dup = conn.execute(
                    "SELECT ticket_id FROM swarm_visited_surfaces WHERE surface_hash = ?",
                    (shash,),
                ).fetchone()
                if dup is not None:
                    return None
                conn.execute(
                    """
                    INSERT OR IGNORE INTO swarm_visited_surfaces
                    (surface_hash, task_id, host, method, norm_path, param_sig, ticket_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (shash, str(task_id), norm_host, method.upper()[:16], norm_path[:1000], param_sig[:255], tid, now),
                )
            conn.execute(
                """
                INSERT INTO swarm_tickets (
                    id, task_id, parent_ticket_id, spawned_by_bee_id, claimed_by_bee_id,
                    kind, target_url, host, surface_hash, title, objective, depth,
                    priority, pheromone_boost, attempt_count, max_attempts, elapsed_ms,
                    state, result_summary, result_json, context_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'open', '', '{}', ?, ?, ?)
                """,
                (
                    tid,
                    str(task_id),
                    str(parent_ticket_id or ""),
                    str(spawned_by_bee_id or ""),
                    str(kind or "explore"),
                    str(target_url or "")[:1000],
                    norm_host,
                    shash,
                    str(title or f"{kind}:{norm_host}")[:500],
                    str(objective or "")[:2000],
                    max(0, int(depth or 0)),
                    float(priority),
                    float(pheromone_boost),
                    max(1, int(max_attempts or 3)),
                    json.dumps(dict(context or {}), ensure_ascii=False),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM swarm_tickets WHERE id = ?", (tid,)).fetchone()
        return _row_to_ticket(row) if row is not None else None

    def claim_ticket_atomic(
        self,
        task_id: str,
        bee_id: str,
        *,
        exclude_spawned_by: str = "",
        prefer_kinds: tuple[str, ...] | None = None,
    ) -> SwarmTicket | None:
        """Atomically claim the highest dynamic-score open ticket using CAS update."""
        clauses = ["task_id = ?", "state = 'open'"]
        params: list[Any] = [str(task_id)]
        if exclude_spawned_by:
            clauses.append("spawned_by_bee_id != ?")
            params.append(str(exclude_spawned_by))
        if prefer_kinds:
            placeholders = ",".join("?" for _ in prefer_kinds)
            clauses.append(f"kind IN ({placeholders})")
            params.extend(prefer_kinds)
        sql = f"SELECT * FROM swarm_tickets WHERE {' AND '.join(clauses)} ORDER BY created_at ASC LIMIT 50"

        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            if not _is_parent_task_runnable(conn, task_id):
                return None
            candidates = [_row_to_ticket(r) for r in conn.execute(sql, params).fetchall()]
            if not candidates:
                return None
            candidates.sort(key=lambda t: t.dynamic_score, reverse=True)
            for cand in candidates:
                cur = conn.execute(
                    """
                    UPDATE swarm_tickets
                    SET state = 'running',
                        claimed_by_bee_id = ?,
                        attempt_count = attempt_count + 1,
                        updated_at = ?
                    WHERE id = ? AND state = 'open'
                    """,
                    (str(bee_id), now, cand.id),
                )
                if int(cur.rowcount or 0) == 1:
                    row = conn.execute("SELECT * FROM swarm_tickets WHERE id = ?", (cand.id,)).fetchone()
                    return _row_to_ticket(row) if row is not None else None
        return None

    def complete_ticket(
        self,
        ticket_id: str,
        state: str,
        *,
        summary: str = "",
        result: dict[str, Any] | None = None,
        elapsed_ms: int = 0,
        expected_bee_id: str = "",
        expected_attempt: int | None = None,
    ) -> SwarmTicket | None:
        st = state if state in ("done", "blocked", "failed", "exhausted", "open") else "failed"
        now = _now_iso()
        where_clauses = ["id = ?"]
        where_params: list[Any] = [str(ticket_id)]
        if expected_bee_id:
            where_clauses.append("state = 'running'")
            where_clauses.append("claimed_by_bee_id = ?")
            where_params.append(str(expected_bee_id))
        if expected_attempt is not None:
            where_clauses.append("attempt_count = ?")
            where_params.append(int(expected_attempt))

        stale_task_id = ""
        with sync_connection(self.db_path, commit=True) as conn:
            # Fail closed on late finalization when parent task is paused/stopped/deleted
            if expected_bee_id and st in ("done", "exhausted"):
                t_check = conn.execute("SELECT task_id FROM swarm_tickets WHERE id = ? LIMIT 1", (str(ticket_id),)).fetchone()
                if t_check is not None:
                    parent_tid = str(t_check["task_id"] or "")
                    if not _is_parent_task_runnable(conn, parent_tid):
                        stale_task_id = parent_tid
                        _record_stale_result_audit(stale_task_id, ticket_id, expected_bee_id, expected_attempt, st, f"parent_task_not_running:{summary}")
                        return None
            cur = conn.execute(
                f"""
                UPDATE swarm_tickets
                SET state = ?,
                    result_summary = ?,
                    result_json = ?,
                    elapsed_ms = COALESCE(elapsed_ms, 0) + ?,
                    updated_at = ?
                WHERE {' AND '.join(where_clauses)}
                """,
                (
                    st,
                    str(summary or "")[:2000],
                    json.dumps(dict(result or {}), ensure_ascii=False),
                    max(0, int(elapsed_ms or 0)),
                    now,
                    *where_params,
                ),
            )
            if int(cur.rowcount or 0) == 0:
                existing = conn.execute("SELECT task_id FROM swarm_tickets WHERE id = ? LIMIT 1", (str(ticket_id),)).fetchone()
                stale_task_id = str(existing["task_id"]) if existing is not None else ""
                row = None
            else:
                row = conn.execute("SELECT * FROM swarm_tickets WHERE id = ?", (str(ticket_id),)).fetchone()
        if row is None and (expected_bee_id or expected_attempt is not None):
            _record_stale_result_audit(stale_task_id, ticket_id, expected_bee_id, expected_attempt, st, summary)
        return _row_to_ticket(row) if row is not None else None

    def reopen_ticket(self, ticket_id: str, *, reason: str = "") -> SwarmTicket | None:
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            row = conn.execute("SELECT attempt_count, max_attempts FROM swarm_tickets WHERE id = ?", (str(ticket_id),)).fetchone()
            if row is None:
                return None
            new_state = "exhausted" if int(row["attempt_count"] or 0) >= int(row["max_attempts"] or 3) else "open"
            conn.execute(
                """
                UPDATE swarm_tickets
                SET state = ?, claimed_by_bee_id = '', result_summary = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_state, str(reason or "")[:500], now, str(ticket_id)),
            )
            out = conn.execute("SELECT * FROM swarm_tickets WHERE id = ?", (str(ticket_id),)).fetchone()
        return _row_to_ticket(out) if out is not None else None

    def list_tickets(self, task_id: str, *, state: str = "", limit: int = 100) -> list[SwarmTicket]:
        clauses = ["task_id = ?"]
        params: list[Any] = [str(task_id)]
        if state:
            clauses.append("state = ?")
            params.append(str(state))
        params.append(max(1, min(int(limit or 100), 500)))
        sql = f"SELECT * FROM swarm_tickets WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC LIMIT ?"
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_row_to_ticket(r) for r in rows]

    def boost_host_tickets(self, task_id: str, host: str, boost: float = 50.0) -> int:
        nh = str(host or "").strip().lower()
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            if nh:
                cur = conn.execute(
                    "UPDATE swarm_tickets SET pheromone_boost = COALESCE(pheromone_boost, 0) + ?, updated_at = ? "
                    "WHERE task_id = ? AND host = ? AND state = 'open'",
                    (float(boost), now, str(task_id), nh),
                )
            else:
                cur = conn.execute(
                    "UPDATE swarm_tickets SET pheromone_boost = COALESCE(pheromone_boost, 0) + ?, updated_at = ? "
                    "WHERE task_id = ? AND state = 'open'",
                    (float(boost), now, str(task_id)),
                )
            return int(cur.rowcount or 0)
