"""v1 Hypothesis Tree, Strategist & Multi-Hop Chain Analysis API."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.agents.strategist import HypothesisTree, Strategist

router = APIRouter(prefix="/hypotheses", tags=["v1-hypotheses"])


class SeedSurfaceBody(BaseModel):
    task_id: str
    target_url: str
    endpoints: list[str] = Field(default_factory=list)
    has_credentials: bool = False
    signals: list[str] = Field(default_factory=list)


class UpdateHypothesisBody(BaseModel):
    task_id: str
    status: str
    confidence: float | None = None
    evidence_item: dict[str, Any] | None = None


class ChainSynthesizeBody(BaseModel):
    task_id: str = ""
    facts: list[dict[str, Any]] = Field(default_factory=list)


@router.get("")
def list_hypotheses(task_id: str = Query(...), status: str = Query("")):
    tree = HypothesisTree(task_id.strip())
    nodes = tree.list_nodes(status=status.strip())
    return {"task_id": task_id, "items": [n.to_dict() for n in nodes], "count": len(nodes)}


@router.post("/seed")
def seed_hypotheses(body: SeedSurfaceBody):
    st = Strategist(body.task_id)
    created = st.seed_from_surface(
        body.target_url,
        endpoints=body.endpoints,
        has_credentials=body.has_credentials,
        signals=body.signals,
    )
    return {"ok": True, "created": [n.to_dict() for n in created], "count": len(created)}


@router.patch("/{node_id}")
def update_hypothesis(node_id: str, body: UpdateHypothesisBody):
    node = HypothesisTree(body.task_id).update_status(
        node_id,
        body.status,
        confidence=body.confidence,
        evidence_item=body.evidence_item,
    )
    if node is None:
        raise HTTPException(404, "Hypothesis node not found")
    return node.to_dict()


@router.post("/chains/synthesize")
def synthesize_chains(body: ChainSynthesizeBody):
    if body.task_id:
        return Strategist(body.task_id).synthesize_chains(body.facts)
    from app.capabilities.chain_analyzer import synthesize_risk_chains

    return synthesize_risk_chains(body.facts)
