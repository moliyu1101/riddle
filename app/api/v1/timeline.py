"""Trusted Task Timeline API (/api/v1/tasks/{task_id}/timeline).

Single authoritative, strongly-typed timeline answering:
- Who authorized this task and under what Mandate boundaries?
- When did it truly start, pause, stop, or reject stale worker results?
- How much budget was consumed (measured vs estimated)?
- Which evidence version backs each conclusion, and which items remain unresolved?
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.db.gateway import ensure_schema_once, sync_connection
from app.superagent.mandate import get_mandate

router = APIRouter(prefix="/tasks", tags=["timeline-1.0"])


class TimelineEvent(BaseModel):
    id: str
    timestamp: str = ""
    category: str  # authorization | lifecycle | ticket | evidence | finding | stale_rejection
    actor: str = ""
    status: str = ""
    summary: str = ""
    evidence_version: int | None = None
    ref_id: str = ""
    detail: dict[str, Any] = Field(default_factory=dict)


class TaskTimelineResponse(BaseModel):
    task_id: str
    task_name: str = ""
    requested_status: str = "unknown"
    runtime_confirmed_status: str = "unknown"
    execution_mode: str = "single_process"
    task_version: int = 1
    mandate_id: str = ""
    scope_hosts: list[str] = Field(default_factory=list)
    forbidden_actions: list[str] = Field(default_factory=list)
    budget_used_tokens: int = 0
    max_token_budget: int = 0
    verified_count: int = 0
    rejected_count: int = 0
    unresolved_count: int = 0
    pending_input_count: int = 0
    stale_rejections: int = 0
    events: list[TimelineEvent] = Field(default_factory=list)


def _runtime_status_for_task(task_id: str, db_status: str) -> str:
    try:
        from app.orchestrator.manager import manager

        runner = manager._runners.get(task_id)
        t = manager._tasks.get(task_id)
        if runner is not None and t is not None and not t.done():
            return "paused" if getattr(runner, "_paused", None) and runner._paused.is_set() else "running"
    except Exception:
        pass
    if db_status == "running":
        return "running_unconfirmed"
    return db_status or "unknown"


@router.get("/{task_id}/timeline", response_model=TaskTimelineResponse)
def get_task_timeline(task_id: str, limit: int = 120) -> TaskTimelineResponse:
    tid = str(task_id or "").strip()
    if not tid:
        raise HTTPException(status_code=400, detail="task_id is required")
    ensure_schema_once()
    cap = max(1, min(int(limit or 120), 500))

    task_name = ""
    db_status = "unknown"
    task_version = 1
    task_scope_hosts: list[str] = []
    task_forbidden: list[str] = []
    events: list[TimelineEvent] = []
    verified_count = 0
    rejected_count = 0
    unresolved_count = 0
    pending_input_count = 0
    stale_rejections = 0

    import json as _json

    with sync_connection() as conn:
        tbls = {str(r["name"]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        # 1. Parent task row (Single Source of Truth — replaces separate Mandate authority)
        try:
            t_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(tasks)").fetchall()} if "tasks" in tbls else set()
            if "tasks" in tbls:
                ver_sel = "COALESCE(task_version, 1) AS task_version" if "task_version" in t_cols else "1 AS task_version"
                t_row = conn.execute(
                    f"SELECT name, status, manual_targets, guard_ops, created_at, {ver_sel} FROM tasks WHERE id = ? LIMIT 1",
                    (tid,),
                ).fetchone()
                if t_row is not None:
                    task_name = str(t_row["name"] or "")
                    db_status = str(t_row["status"] or "unknown")
                    task_version = int(t_row["task_version"] or 1)
                    try:
                        mt = _json.loads(str(t_row["manual_targets"] or "[]"))
                        if isinstance(mt, list):
                            task_scope_hosts = [str(x) for x in mt if x]
                    except Exception:
                        pass
                    try:
                        go = _json.loads(str(t_row["guard_ops"] or "[]"))
                        if isinstance(go, list):
                            task_forbidden = [str(x) for x in go if x]
                    except Exception:
                        pass
                    redline_note = f"（红线 {len(task_forbidden)} 项）" if task_forbidden else ""
                    events.append(
                        TimelineEvent(
                            id=f"task_created_{tid}",
                            timestamp=str(t_row["created_at"] or ""),
                            category="authorization",
                            actor="user",
                            status="created",
                            summary=f"任务创建即授权：{task_name}{redline_note}",
                            ref_id=tid,
                            detail={"task_version": task_version, "forbidden_actions": task_forbidden},
                        )
                    )
        except Exception:
            pass

        # 2. Audit events (auth, lifecycle, stale rejections)
        try:
            a_rows = conn.execute(
                "SELECT id, action, actor, resource_type, resource_id, outcome, detail_json, created_at "
                "FROM audit_events WHERE resource_id = ? OR detail_json LIKE ? ORDER BY created_at DESC LIMIT ?",
                (tid, f"%{tid}%", cap),
            ).fetchall()
            for r in a_rows:
                action = str(r["action"] or "")
                cat = "stale_rejection" if "stale_result_rejected" in action else "authorization" if "mandate" in action else "lifecycle"
                if cat == "stale_rejection":
                    stale_rejections += 1
                import json

                try:
                    det = json.loads(str(r["detail_json"] or "{}"))
                except Exception:
                    det = {}
                events.append(
                    TimelineEvent(
                        id=str(r["id"]),
                        timestamp=str(r["created_at"] or ""),
                        category=cat,
                        actor=str(r["actor"] or ""),
                        status=str(r["outcome"] or ""),
                        summary=f"{action} ({r['outcome']})",
                        ref_id=str(r["resource_id"] or ""),
                        detail=det if isinstance(det, dict) else {},
                    )
                )
        except Exception:
            pass

        # 3. Swarm tickets
        has_tickets = False
        try:
            tk_rows = conn.execute(
                "SELECT id, kind, title, state, claimed_by_bee_id, attempt_count, result_summary, updated_at "
                "FROM swarm_tickets WHERE task_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tid, cap),
            ).fetchall()
            has_tickets = len(tk_rows) > 0
            for r in tk_rows:
                st = str(r["state"] or "")
                if st in ("open", "running", "blocked"):
                    unresolved_count += 1
                events.append(
                    TimelineEvent(
                        id=f"tk_{r['id']}_{r['attempt_count']}",
                        timestamp=str(r["updated_at"] or ""),
                        category="ticket",
                        actor=str(r["claimed_by_bee_id"] or "unassigned"),
                        status=st,
                        summary=f"[{r['kind']}] {r['title']} — {str(r['result_summary'] or st)[:120]}",
                        ref_id=str(r["id"]),
                        detail={"attempt_count": int(r["attempt_count"] or 0)},
                    )
                )
        except Exception:
            pass

        # 4. Versioned Evidence Graph facts
        try:
            ef_rows = conn.execute(
                "SELECT id, fact_key, subject, predicate, version, validity, revision_reason, source_bee_id, updated_at "
                "FROM evidence_facts WHERE task_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tid, cap),
            ).fetchall()
            for r in ef_rows:
                ver = int(r["version"] or 1)
                val = str(r["validity"] or "valid")
                events.append(
                    TimelineEvent(
                        id=f"fact_{r['id']}_v{ver}",
                        timestamp=str(r["updated_at"] or ""),
                        category="evidence",
                        actor=str(r["source_bee_id"] or "engine"),
                        status=val,
                        summary=f"证据 v{ver} [{val}]：{r['subject']} {r['predicate']}" + (f"（修订原因：{r['revision_reason']}）" if r["revision_reason"] else ""),
                        evidence_version=ver,
                        ref_id=str(r["id"]),
                    )
                )
        except Exception:
            pass

        # 5. Findings & reviews (FIXED: use r.verdict & r.user_status, compute accurate full counts independent of LIMIT cap)
        if "findings" in tbls and "reviews" in tbls:
            try:
                agg = conn.execute(
                    "SELECT "
                    "SUM(CASE WHEN r.verdict = 'accepted' AND r.reproduced = 1 AND COALESCE(r.user_status, '') != 'rejected' AND COALESCE(f.status, '') != 'superseded' THEN 1 ELSE 0 END) AS verified_cnt, "
                    "SUM(CASE WHEN COALESCE(r.user_status, '') = 'rejected' THEN 1 ELSE 0 END) AS rejected_cnt, "
                    "SUM(CASE WHEN COALESCE(f.status, '') != 'superseded' AND COALESCE(r.user_status, '') != 'rejected' AND NOT (r.verdict = 'accepted' AND r.reproduced = 1) THEN 1 ELSE 0 END) AS unresolved_cnt "
                    "FROM findings f LEFT JOIN reviews r ON r.finding_id = f.id "
                    "WHERE f.task_id = ?",
                    (tid,),
                ).fetchone()
                if agg is not None:
                    verified_count = int(agg["verified_cnt"] or 0)
                    rejected_count = int(agg["rejected_cnt"] or 0)
                    unresolved_count += int(agg["unresolved_cnt"] or 0)
            except Exception:
                pass
            try:
                f_rows = conn.execute(
                    "SELECT f.id, f.title, f.severity_claimed, f.status, f.created_at, r.verdict, r.user_status, r.reproduced "
                    "FROM findings f LEFT JOIN reviews r ON r.finding_id = f.id "
                    "WHERE f.task_id = ? ORDER BY f.created_at DESC LIMIT ?",
                    (tid, cap),
                ).fetchall()
                for r in f_rows:
                    ver = str(r["verdict"] or "pending")
                    ust = str(r["user_status"] or "")
                    repro = bool(r["reproduced"])
                    if ust == "rejected":
                        st_label = "rejected_by_human"
                    elif str(r["status"] or "") == "superseded":
                        st_label = "superseded"
                    elif ver in ("accept", "accepted") and repro:
                        st_label = "verified"
                    else:
                        st_label = f"unverified:{ver}"
                    events.append(
                        TimelineEvent(
                            id=f"finding_{r['id']}",
                            timestamp=str(r["created_at"] or ""),
                            category="finding",
                            actor="user" if ust == "rejected" else ("reviewer" if r["verdict"] else "engine"),
                            status=st_label,
                            summary=f"[{r['severity_claimed']}] {r['title']}（{st_label}）",
                            ref_id=str(r["id"]),
                        )
                    )
            except Exception:
                pass

        # 6. Pending human input requests count (if table exists)
        if "task_input_requests" in tbls:
            try:
                ir = conn.execute(
                    "SELECT COUNT(*) AS c FROM task_input_requests WHERE task_id = ? AND status = 'pending'",
                    (tid,),
                ).fetchone()
                pending_input_count = int(ir["c"] or 0) if ir else 0
            except Exception:
                pass

    mandate = get_mandate(tid)
    rt_status = _runtime_status_for_task(tid, db_status)
    events.sort(key=lambda e: e.timestamp or "", reverse=True)
    return TaskTimelineResponse(
        task_id=tid,
        task_name=task_name,
        requested_status=db_status,
        runtime_confirmed_status=rt_status,
        execution_mode="hybrid_swarm_tickets" if has_tickets else "single_process_runner",
        task_version=task_version,
        mandate_id=mandate.id if mandate is not None else "",
        scope_hosts=task_scope_hosts or (list(mandate.scope_hosts) if mandate is not None else []),
        forbidden_actions=task_forbidden or (list(mandate.forbidden_actions) if mandate is not None else []),
        budget_used_tokens=int(mandate.budget_used_tokens or 0) if mandate is not None else 0,
        max_token_budget=int(mandate.max_token_budget or 0) if mandate is not None else 0,
        verified_count=verified_count,
        rejected_count=rejected_count,
        unresolved_count=unresolved_count,
        pending_input_count=pending_input_count,
        stale_rejections=stale_rejections,
        events=events[:cap],
    )
