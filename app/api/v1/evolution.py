"""Riddle 1.0 Autonomous Evolution & Condition-Checked Experience Memory API."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.knowledge_memory.evolution import (
    compile_vulnintel_to_experiences,
    maybe_promote_to_skill,
)
from app.knowledge_memory.vector_store import (
    VectorExperienceStore,
    list_evolution_events,
)

router = APIRouter(prefix="/evolution", tags=["evolution-1.0"])


class RecallBody(BaseModel):
    query: str
    target_context: dict[str, Any] = Field(default_factory=dict)
    top_k: int = 6
    require_preconditions: bool = False
    polarity: str = ""


class LockBody(BaseModel):
    locked: bool = True


@router.get("/overview")
def get_evolution_overview() -> dict[str, Any]:
    store = VectorExperienceStore()
    return {
        "ok": True,
        "counts": store.overview_counts(),
        "events": list_evolution_events(limit=60),
    }


@router.get("/experiences")
def list_experiences(
    polarity: str = "",
    status: str = "",
    origin: str = "",
    q: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    store = VectorExperienceStore()
    items = store.list_experiences(polarity=polarity, status=status, origin=origin, q=q, limit=limit)
    return {"ok": True, "count": len(items), "items": items}


@router.post("/recall")
def recall_experiences(body: RecallBody) -> dict[str, Any]:
    store = VectorExperienceStore()
    items = store.recall_verified_experiences(
        body.query,
        body.target_context,
        top_k=body.top_k,
        require_preconditions=body.require_preconditions,
        polarity=body.polarity,
    )
    return {"ok": True, "count": len(items), "items": items}


@router.post("/experiences/{exp_id}/lock")
def lock_experience(exp_id: str, body: LockBody) -> dict[str, Any]:
    store = VectorExperienceStore()
    ok = store.set_experience_lock(exp_id, body.locked)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Experience not found: {exp_id}")
    return {"ok": True, "id": exp_id, "locked": body.locked}


@router.post("/experiences/{exp_id}/promote")
def promote_experience(exp_id: str) -> dict[str, Any]:
    res = maybe_promote_to_skill(exp_id, force=True)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("reason") or "promote_failed"))
    return res


@router.post("/compile-intel")
async def compile_intel_now() -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    try:
        from sqlalchemy import select

        from app.db.models import Intel
        from app.db.session import AsyncSessionLocal

        async with AsyncSessionLocal() as session:
            rows = (
                await session.execute(
                    select(Intel).where(Intel.kind == "cve_feed").order_by(Intel.last_seen.desc()).limit(200)
                )
            ).scalars().all()
            for r in rows:
                pl = dict(r.payload or {})
                pl.setdefault("cve_id", r.match_key)
                pl.setdefault("summary", r.summary)
                items.append(pl)
    except Exception:
        items = []
    return compile_vulnintel_to_experiences(items)
