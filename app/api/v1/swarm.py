"""Riddle 1.0 Swarm REST API (/api/v1/swarm/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query

from app.swarm.board import SwarmBoard
from app.swarm.engine import SwarmEngine
from app.swarm.frontier import SwarmFrontier

router = APIRouter(prefix="/swarm", tags=["swarm-1.0"])


@router.get("/overview")
def swarm_overview(task_id: str = Query(default=""), limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    return SwarmEngine().overview(task_id=task_id, limit=limit)


@router.get("/bees")
def swarm_bees(task_id: str = Query(default=""), limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    ov = SwarmEngine().overview(task_id=task_id, limit=limit)
    return {"task_id": ov["task_id"], "count": len(ov["bees"]), "items": ov["bees"], "budget": ov["budget"]}


@router.get("/tickets")
def swarm_tickets(
    task_id: str = Query(default=""),
    state: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    if not task_id:
        ov = SwarmEngine().overview(limit=limit)
        task_id = ov["task_id"]
    if not task_id:
        return {"task_id": "", "count": 0, "items": []}
    items = [t.to_dict() for t in SwarmFrontier().list_tickets(task_id, state=state, limit=limit)]
    return {"task_id": task_id, "count": len(items), "items": items}


@router.get("/signals")
def swarm_signals(
    task_id: str = Query(default=""),
    kind: str = Query(default=""),
    active_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    if not task_id:
        ov = SwarmEngine().overview(limit=limit)
        task_id = ov["task_id"]
    if not task_id:
        return {"task_id": "", "count": 0, "items": []}
    items = [s.to_dict() for s in SwarmBoard().list_signals(task_id, kind=kind, active_only=active_only, limit=limit)]
    return {"task_id": task_id, "count": len(items), "items": items}
