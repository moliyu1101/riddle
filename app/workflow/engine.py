"""SQLite/PostgreSQL-friendly Durable Workflow Engine.

Supports:
- Persisted step definitions & execution checkpoints (crash-recoverable).
- True non-blocking ``awaiting_approval`` suspend & resume with actor attribution.
- Idempotent recovery of interrupted ``running`` runs back to ``pending``.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from app.db.gateway import ensure_schema_once, sync_connection
from app.workflow.models import WorkflowRun, WorkflowState, WorkflowStep


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def _row_to_step(row: Any) -> WorkflowStep:
    return WorkflowStep(
        id=str(row["id"]),
        run_id=str(row["run_id"]),
        step_index=int(row["step_index"] or 0),
        step_key=str(row["step_key"]),
        title=str(row["title"] or ""),
        step_type=str(row["step_type"] or "action"),
        state=str(row["state"] or WorkflowState.pending.value),
        input_data=_loads(row["input_json"], {}),
        output_data=_loads(row["output_json"], {}),
        checkpoint=_loads(row["checkpoint_json"], {}),
        approval_note=str(row["approval_note"] or ""),
        approved_by=str(row["approved_by"] or ""),
        error=str(row["error"] or ""),
        created_at=str(row["created_at"] or ""),
        updated_at=str(row["updated_at"] or ""),
    )


class DurableWorkflowEngine:
    """Persistent DAG/sequential workflow engine backed by unified DB gateway."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def start_workflow(
        self,
        name: str,
        steps: list[dict[str, Any]],
        *,
        task_id: str = "",
        context: dict[str, Any] | None = None,
    ) -> WorkflowRun:
        now = _now_iso()
        run_id = f"wf_{uuid.uuid4().hex[:12]}"
        ctx = dict(context or {})
        step_objs: list[WorkflowStep] = []
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO workflow_runs (id, task_id, name, state, current_step_index, context_json, error, created_at, updated_at)
                VALUES (?, ?, ?, ?, 0, ?, '', ?, ?)
                """,
                (run_id, task_id, name, WorkflowState.pending.value, json.dumps(ctx, ensure_ascii=False), now, now),
            )
            for idx, spec in enumerate(steps):
                sid = f"ws_{uuid.uuid4().hex[:12]}"
                skey = str(spec.get("step_key") or f"step_{idx}")
                title = str(spec.get("title") or skey)
                stype = str(spec.get("step_type") or "action")
                inp = dict(spec.get("input") or {})
                conn.execute(
                    """
                    INSERT INTO workflow_steps
                    (id, run_id, step_index, step_key, title, step_type, state, input_json, output_json, checkpoint_json, approval_note, approved_by, error, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', '{}', '', '', '', ?, ?)
                    """,
                    (sid, run_id, idx, skey, title, stype, WorkflowState.pending.value, json.dumps(inp, ensure_ascii=False), now, now),
                )
                step_objs.append(
                    WorkflowStep(
                        id=sid, run_id=run_id, step_index=idx, step_key=skey, title=title,
                        step_type=stype, state=WorkflowState.pending.value, input_data=inp,
                        created_at=now, updated_at=now,
                    )
                )
        return WorkflowRun(
            id=run_id, task_id=task_id, name=name, state=WorkflowState.pending.value,
            current_step_index=0, context=ctx, steps=step_objs, created_at=now, updated_at=now,
        )

    def get_run(self, run_id: str) -> WorkflowRun | None:
        with sync_connection(self.db_path) as conn:
            r = conn.execute("SELECT * FROM workflow_runs WHERE id = ?", (run_id,)).fetchone()
            if r is None:
                return None
            s_rows = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ? ORDER BY step_index ASC",
                (run_id,),
            ).fetchall()
        return WorkflowRun(
            id=str(r["id"]),
            task_id=str(r["task_id"] or ""),
            name=str(r["name"] or ""),
            state=str(r["state"] or WorkflowState.pending.value),
            current_step_index=int(r["current_step_index"] or 0),
            context=_loads(r["context_json"], {}),
            error=str(r["error"] or ""),
            steps=[_row_to_step(sr) for sr in s_rows],
            created_at=str(r["created_at"] or ""),
            updated_at=str(r["updated_at"] or ""),
        )

    def list_runs(
        self,
        *,
        task_id: str = "",
        state: str = "",
        limit: int = 50,
    ) -> list[WorkflowRun]:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if state:
            clauses.append("state = ?")
            params.append(state)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit or 50), 200)))
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT id FROM workflow_runs {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        runs: list[WorkflowRun] = []
        for row in rows:
            wr = self.get_run(str(row["id"]))
            if wr is not None:
                runs.append(wr)
        return runs

    def checkpoint_step(
        self,
        run_id: str,
        step_id: str,
        checkpoint: dict[str, Any],
    ) -> None:
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                "UPDATE workflow_steps SET checkpoint_json = ?, updated_at = ? WHERE id = ? AND run_id = ?",
                (json.dumps(checkpoint, ensure_ascii=False), now, step_id, run_id),
            )
            conn.execute("UPDATE workflow_runs SET updated_at = ? WHERE id = ?", (now, run_id))

    def pause_for_approval(self, run_id: str, step_id: str, *, reason: str = "") -> WorkflowRun | None:
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                "UPDATE workflow_steps SET state = ?, approval_note = ?, updated_at = ? WHERE id = ? AND run_id = ?",
                (WorkflowState.awaiting_approval.value, reason, now, step_id, run_id),
            )
            conn.execute(
                "UPDATE workflow_runs SET state = ?, updated_at = ? WHERE id = ?",
                (WorkflowState.awaiting_approval.value, now, run_id),
            )
        return self.get_run(run_id)

    def resume_approval(
        self,
        run_id: str,
        step_id: str,
        decision: str,
        *,
        actor: str = "operator",
        note: str = "",
    ) -> WorkflowRun | None:
        dec = decision.strip().lower()
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            if dec in ("approve", "approved", "allow"):
                conn.execute(
                    """
                    UPDATE workflow_steps
                    SET state = ?, approved_by = ?, approval_note = ?, output_json = ?, updated_at = ?
                    WHERE id = ? AND run_id = ?
                    """,
                    (
                        WorkflowState.completed.value,
                        actor,
                        note,
                        json.dumps({"decision": "approved", "actor": actor, "note": note}, ensure_ascii=False),
                        now,
                        step_id,
                        run_id,
                    ),
                )
                step_row = conn.execute(
                    "SELECT step_index FROM workflow_steps WHERE id = ? AND run_id = ?",
                    (step_id, run_id),
                ).fetchone()
                next_idx = int(step_row["step_index"]) + 1 if step_row else 0
                total_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM workflow_steps WHERE run_id = ?", (run_id,)
                ).fetchone()
                total = int(total_row["c"]) if total_row else 0
                new_run_state = WorkflowState.completed.value if next_idx >= total else WorkflowState.pending.value
                conn.execute(
                    "UPDATE workflow_runs SET state = ?, current_step_index = ?, updated_at = ? WHERE id = ?",
                    (new_run_state, next_idx, now, run_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE workflow_steps
                    SET state = ?, approved_by = ?, approval_note = ?, error = ?, updated_at = ?
                    WHERE id = ? AND run_id = ?
                    """,
                    (WorkflowState.cancelled.value, actor, note, f"Rejected by {actor}: {note}", now, step_id, run_id),
                )
                conn.execute(
                    "UPDATE workflow_runs SET state = ?, error = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.cancelled.value, f"Step rejected by {actor}: {note}", now, run_id),
                )
        return self.get_run(run_id)

    def advance_step(
        self,
        run_id: str,
        handlers: dict[str, Callable[[WorkflowRun, WorkflowStep], dict[str, Any]]],
    ) -> WorkflowRun | None:
        """Execute the next pending step durably; suspends automatically on ``approval`` steps."""
        run = self.get_run(run_id)
        if run is None or run.state in (
            WorkflowState.completed.value,
            WorkflowState.cancelled.value,
            WorkflowState.failed.value,
            WorkflowState.awaiting_approval.value,
        ):
            return run

        if run.current_step_index >= len(run.steps):
            now = _now_iso()
            with sync_connection(self.db_path, commit=True) as conn:
                conn.execute(
                    "UPDATE workflow_runs SET state = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.completed.value, now, run_id),
                )
            return self.get_run(run_id)

        step = run.steps[run.current_step_index]
        if step.step_type == "approval" and step.state != WorkflowState.completed.value:
            return self.pause_for_approval(run_id, step.id, reason=step.title or "Awaiting human approval")

        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                "UPDATE workflow_steps SET state = ?, updated_at = ? WHERE id = ?",
                (WorkflowState.running.value, now, step.id),
            )
            conn.execute(
                "UPDATE workflow_runs SET state = ?, updated_at = ? WHERE id = ?",
                (WorkflowState.running.value, now, run_id),
            )

        handler = handlers.get(step.step_key) or handlers.get(step.step_type)
        if handler is None:
            now = _now_iso()
            err = f"No handler registered for step '{step.step_key}'"
            with sync_connection(self.db_path, commit=True) as conn:
                conn.execute(
                    "UPDATE workflow_steps SET state = ?, error = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.failed.value, err, now, step.id),
                )
                conn.execute(
                    "UPDATE workflow_runs SET state = ?, error = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.failed.value, err, now, run_id),
                )
            return self.get_run(run_id)

        try:
            out = handler(run, step) or {}
            if out.get("require_approval"):
                self.checkpoint_step(run_id, step.id, dict(out.get("checkpoint") or {}))
                return self.pause_for_approval(run_id, step.id, reason=str(out.get("reason") or "Approval required"))
            merged_ctx = dict(run.context)
            merged_ctx.update(out.get("context_updates") or {})
            next_idx = run.current_step_index + 1
            new_run_state = (
                WorkflowState.completed.value if next_idx >= len(run.steps) else WorkflowState.pending.value
            )
            now = _now_iso()
            with sync_connection(self.db_path, commit=True) as conn:
                conn.execute(
                    "UPDATE workflow_steps SET state = ?, output_json = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.completed.value, json.dumps(out, ensure_ascii=False), now, step.id),
                )
                conn.execute(
                    """
                    UPDATE workflow_runs
                    SET state = ?, current_step_index = ?, context_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_run_state, next_idx, json.dumps(merged_ctx, ensure_ascii=False), now, run_id),
                )
        except Exception as exc:
            now = _now_iso()
            err = f"{type(exc).__name__}: {exc}"
            with sync_connection(self.db_path, commit=True) as conn:
                conn.execute(
                    "UPDATE workflow_steps SET state = ?, error = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.failed.value, err, now, step.id),
                )
                conn.execute(
                    "UPDATE workflow_runs SET state = ?, error = ?, updated_at = ? WHERE id = ?",
                    (WorkflowState.failed.value, err, now, run_id),
                )
        return self.get_run(run_id)

    def recover_interrupted_runs(self) -> int:
        """Reset crashed ``running`` steps & runs back to ``pending`` for deterministic resume."""
        now = _now_iso()
        with sync_connection(self.db_path, commit=True) as conn:
            c1 = conn.execute(
                "UPDATE workflow_steps SET state = ?, updated_at = ? WHERE state = ?",
                (WorkflowState.pending.value, now, WorkflowState.running.value),
            ).rowcount
            c2 = conn.execute(
                "UPDATE workflow_runs SET state = ?, updated_at = ? WHERE state = ?",
                (WorkflowState.pending.value, now, WorkflowState.running.value),
            ).rowcount
        return int(c2 or c1 or 0)
