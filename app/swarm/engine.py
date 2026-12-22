"""SwarmEngine — coordinates homogeneous Bees over SwarmFrontier & SwarmBoard."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.swarm.bee import SwarmBee, SwarmBeeResult, register_bee
from app.swarm.board import SwarmBoard
from app.swarm.fission import FissionGuard
from app.swarm.frontier import SwarmFrontier
from app.tools.registry import ToolRegistry


class SwarmEngine:
    """High-level coordinator draining open SwarmTickets with Mandate ceilings."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)
        self.board = SwarmBoard(db_path=db_path)
        self.frontier = SwarmFrontier(db_path=db_path)
        self.fission = FissionGuard(db_path=db_path)

    def run_single_tick(
        self,
        task_id: str,
        llm: Any,
        registry: ToolRegistry,
        *,
        executor: Any = None,
        max_rounds: int | None = None,
        worker_host: str = "local",
    ) -> SwarmBeeResult | None:
        from app.swarm.default_executor import DefaultSwarmExecutor

        gate = self.fission.can_spawn(task_id, parent_depth=-1)
        if not gate["allowed"]:
            return None
        bee_id = register_bee(task_id, focus="claiming", worker_host=worker_host, db_path=self.db_path)
        ticket = self.frontier.claim_ticket_atomic(task_id, bee_id)
        if ticket is None:
            with sync_connection(self.db_path, commit=True) as conn:
                conn.execute("UPDATE swarm_bees SET state = 'terminated' WHERE id = ?", (bee_id,))
            return None
        eff_executor = executor if executor is not None else DefaultSwarmExecutor(db_path=self.db_path)
        bee = SwarmBee(
            llm,
            registry,
            task_id=task_id,
            depth=ticket.depth,
            max_rounds=max_rounds,
            executor=eff_executor,
            db_path=self.db_path,
        )
        res = bee.run(ticket, bee_id=bee_id)
        if res.status == "done":
            final_state = "done"
        elif res.status in ("blocked", "incomplete"):
            final_state = "blocked"
        else:
            final_state = "failed"
        completed = self.frontier.complete_ticket(
            ticket.id,
            final_state,
            summary=res.summary,
            result=res.to_dict(),
            elapsed_ms=res.elapsed_ms,
            expected_bee_id=bee_id,
            expected_attempt=ticket.attempt_count,
        )
        # Only update experience/evolution if this completion was authoritatively accepted (CAS won)
        if completed is not None and res.status not in ("protocol_error", "incomplete", "error"):
            try:
                from app.knowledge_memory.evolution import distill_from_bee_result

                distill_from_bee_result(task_id, ticket, res, db_path=self.db_path)
            except Exception:
                pass
        return res

    def overview(self, task_id: str = "", *, limit: int = 50) -> dict[str, Any]:
        tid = str(task_id or "").strip()
        with sync_connection(self.db_path) as conn:
            if not tid:
                row = conn.execute(
                    "SELECT task_id FROM swarm_tickets ORDER BY updated_at DESC LIMIT 1"
                ).fetchone()
                if row is not None:
                    tid = str(row["task_id"])
            if not tid:
                return {
                    "task_id": "",
                    "bees": [],
                    "tickets": [],
                    "signals": [],
                    "budget": {
                        "max_active_bees": 6,
                        "active_bees": 0,
                        "max_fission_depth": 3,
                        "max_token_budget": 500000,
                        "budget_used_tokens": 0,
                    },
                }
            bee_rows = conn.execute(
                "SELECT * FROM swarm_bees WHERE task_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tid, max(1, min(int(limit), 200))),
            ).fetchall()
        bees = [
            {
                "id": str(r["id"]),
                "parent_bee_id": str(r["parent_bee_id"] or ""),
                "ticket_id": str(r["ticket_id"] or ""),
                "depth": int(r["depth"] or 0),
                "state": str(r["state"] or ""),
                "focus": str(r["focus"] or ""),
                "rounds_used": int(r["rounds_used"] or 0),
                "tokens_used": int(r["tokens_used"] or 0),
                "heartbeat_at": str(r["heartbeat_at"] or ""),
            }
            for r in bee_rows
        ]
        tickets = [t.to_dict() for t in self.frontier.list_tickets(tid, limit=limit)]
        signals = [s.to_dict() for s in self.board.list_signals(tid, active_only=False, limit=limit)]
        budget = self.fission.snapshot(tid).to_dict()
        return {
            "task_id": tid,
            "bees": bees,
            "tickets": tickets,
            "signals": signals,
            "budget": budget,
        }
