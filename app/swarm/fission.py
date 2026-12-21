"""FissionGuard — hard Mandate ceilings preventing runaway Swarm spawning."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.superagent.mandate import add_mandate_token_usage, get_mandate
from app.swarm.models import SwarmBudgetSnapshot


class FissionGuard:
    """Enforces max_active_bees, max_fission_depth, and max_token_budget."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def snapshot(self, task_id: str) -> SwarmBudgetSnapshot:
        mandate = get_mandate(task_id, db_path=self.db_path)
        from app.superagent.engine_policy import get_engine_policy

        pol = get_engine_policy(self.db_path)
        with sync_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM swarm_bees WHERE task_id = ? AND state IN ('running', 'idle')",
                (str(task_id),),
            ).fetchone()
        active = int(row["c"]) if row is not None else 0
        return SwarmBudgetSnapshot(
            task_id=str(task_id),
            max_active_bees=mandate.max_active_bees if mandate else pol.max_active_bees,
            active_bees=active,
            max_fission_depth=mandate.max_fission_depth if mandate else pol.max_fission_depth,
            max_token_budget=mandate.max_token_budget if mandate else pol.max_token_budget,
            budget_used_tokens=mandate.budget_used_tokens if mandate else 0,
        )

    def can_spawn(self, task_id: str, parent_depth: int = 0) -> dict[str, Any]:
        snap = self.snapshot(task_id)
        if snap.budget_used_tokens >= snap.max_token_budget:
            return {"allowed": False, "reason": "max_token_budget_reached", "budget": snap.to_dict()}
        if int(parent_depth) + 1 > snap.max_fission_depth:
            return {"allowed": False, "reason": "max_fission_depth_reached", "budget": snap.to_dict()}
        if snap.active_bees >= snap.max_active_bees:
            return {"allowed": False, "reason": "max_active_bees_reached", "budget": snap.to_dict()}
        return {"allowed": True, "reason": "within_mandate_ceilings", "budget": snap.to_dict()}

    def record_token_usage(self, task_id: str, tokens: int) -> int:
        return add_mandate_token_usage(task_id, tokens, db_path=self.db_path)
