"""Riddle 1.0 Super-Agent REST API (/api/v1/superagent/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.superagent.inbox import build_attention_inbox
from app.superagent.mandate import count_active_mandates, get_mandate, list_mandates, upsert_mandate
from app.superagent.router import launch_mandate_task

router = APIRouter(prefix="/superagent", tags=["superagent-1.0"])


class MandateUpdateRequest(BaseModel):
    goal: str = ""
    scope_hosts: list[str] = Field(default_factory=list)
    forbidden_actions: list[str] = Field(default_factory=list)
    auto_approve_readonly: bool = True
    auto_approve_oob: bool = True
    auto_approve_poc_verify: bool = True
    max_active_bees: int = 6
    max_fission_depth: int = 3
    max_token_budget: int = 500000


class MandateLaunchRequest(BaseModel):
    goal: str = "自主安全评估与漏洞实证"
    name: str = ""
    targets: list[str] = Field(default_factory=list)
    forbidden_actions: list[str] = Field(default_factory=list)
    src_type: str = ""
    max_active_bees: int = 6
    max_fission_depth: int = 3
    max_token_budget: int = 500000
    auto_start: bool = True


@router.get("/status")
def superagent_status() -> dict[str, Any]:
    active_count = count_active_mandates()
    inbox = build_attention_inbox(limit=20)
    return {
        "name": "Riddle 1.0 Super-Agent × Swarm",
        "version": "1.0.0",
        "architecture": "role-free-superagent-swarm",
        "unified_agent_key": "superagent",
        "active_mandates": active_count,
        "inbox_summary": {
            "attention_count": inbox["attention_count"],
            "boundary_approvals": len(inbox["boundary_approvals"]),
            "blocked_items": len(inbox["blocked_items"]),
            "verified_deliverables": len(inbox["verified_deliverables"]),
        },
    }


@router.get("/inbox")
def get_attention_inbox(task_id: str = Query(default=""), limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    return build_attention_inbox(task_id=task_id or None, limit=limit)


@router.get("/mandates")
def get_all_mandates(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    items = [m.to_dict() for m in list_mandates(limit=limit)]
    return {"count": len(items), "items": items}


@router.get("/mandates/{task_id}")
def get_task_mandate(task_id: str) -> dict[str, Any]:
    m = get_mandate(task_id)
    if m is None:
        raise HTTPException(status_code=404, detail=f"未找到任务 Mandate：{task_id}")
    return m.to_dict()


@router.put("/mandates/{task_id}")
def put_task_mandate(task_id: str, req: MandateUpdateRequest) -> dict[str, Any]:
    saved = upsert_mandate(
        task_id,
        goal=req.goal,
        scope_hosts=req.scope_hosts,
        forbidden_actions=req.forbidden_actions,
        auto_approve_readonly=req.auto_approve_readonly,
        auto_approve_oob=req.auto_approve_oob,
        auto_approve_poc_verify=req.auto_approve_poc_verify,
        max_active_bees=req.max_active_bees,
        max_fission_depth=req.max_fission_depth,
        max_token_budget=req.max_token_budget,
    )
    return saved.to_dict()


@router.post("/launch")
async def launch_with_mandate(req: MandateLaunchRequest) -> dict[str, Any]:
    if not req.targets:
        raise HTTPException(status_code=400, detail="targets 不能为空")
    try:
        return await launch_mandate_task(
            goal=req.goal,
            name=req.name,
            targets=req.targets,
            forbidden_actions=req.forbidden_actions,
            src_type=req.src_type,
            max_active_bees=req.max_active_bees,
            max_fission_depth=req.max_fission_depth,
            max_token_budget=req.max_token_budget,
            auto_start=req.auto_start,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
