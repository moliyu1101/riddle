"""Riddle 1.0 Evidence Graph REST API (/api/v1/evidence/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query

from app.evidence_graph.graph import EvidenceGraph

router = APIRouter(prefix="/evidence", tags=["evidence-1.0"])


@router.get("/graph")
def get_evidence_graph(task_id: str = Query(..., min_length=1), limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    return EvidenceGraph().snapshot(task_id, limit=limit)


@router.get("/facts")
def list_evidence_facts(
    task_id: str = Query(..., min_length=1),
    validity: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=500),
) -> dict[str, Any]:
    items = EvidenceGraph().list_facts(task_id, validity=validity, limit=limit)
    return {"task_id": task_id, "count": len(items), "items": items}


@router.get("/capabilities")
def list_evidence_capabilities(
    task_id: str = Query(..., min_length=1),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    snap = EvidenceGraph().snapshot(task_id, limit=limit)
    return {"task_id": task_id, "count": len(snap["capabilities"]), "items": snap["capabilities"]}
