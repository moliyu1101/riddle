"""Riddle 1.0 Unified Engine Policy, Atomic Primitives, Model Tiers & Tool-Forge API."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.superagent.engine_policy import get_engine_policy, update_engine_policy
from app.tools.atomic_primitives import (
    ATOMIC_PRIMITIVE_NAMES,
    list_atomic_primitives_catalog,
)
from app.tools.custom_tools import save_builtin_tool_override

router = APIRouter(prefix="/engine", tags=["engine-1.0"])


class EnginePolicyPatch(BaseModel):
    custom_prompt: str | None = None
    prompt_mode: str | None = None
    reasoning_effort: str | None = None
    max_rounds_per_bee: int | None = None
    max_active_bees: int | None = None
    max_fission_depth: int | None = None
    max_token_budget: int | None = None
    auto_evolve_enabled: bool | None = None
    auto_tool_forge_enabled: bool | None = None
    auto_tier_routing_enabled: bool | None = None
    disabled_primitives: list[str] | None = None
    active_skills: list[str] | None = None
    active_mcps: list[str] | None = None


class PrimitiveUpdateBody(BaseModel):
    enabled: bool = True
    custom_description: str = ""


class ToolForgeBody(BaseModel):
    name: str
    description: str
    script_code: str
    sample_args: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""
    task_id: str = ""


@router.get("/policy")
def get_policy() -> dict[str, Any]:
    pol = get_engine_policy()
    return {"ok": True, "policy": pol.to_dict()}


@router.put("/policy")
def put_policy(body: EnginePolicyPatch) -> dict[str, Any]:
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        pol = update_engine_policy(patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "policy": pol.to_dict()}


@router.get("/primitives")
def get_primitives() -> dict[str, Any]:
    items = list_atomic_primitives_catalog()
    return {"ok": True, "count": len(items), "items": items}


@router.put("/primitives/{name}")
def put_primitive(name: str, body: PrimitiveUpdateBody) -> dict[str, Any]:
    if name not in ATOMIC_PRIMITIVE_NAMES:
        raise HTTPException(status_code=404, detail=f"Unknown atomic primitive: {name}")
    pol = get_engine_policy()
    disabled = set(pol.disabled_primitives)
    if body.enabled:
        disabled.discard(name)
    else:
        disabled.add(name)
    update_engine_policy({"disabled_primitives": sorted(disabled)})
    try:
        save_builtin_tool_override(
            name,
            enabled=body.enabled,
            custom_description=body.custom_description,
        )
    except Exception:
        pass
    items = list_atomic_primitives_catalog()
    updated = next((x for x in items if x["name"] == name), None)
    return {"ok": True, "item": updated}


@router.get("/model-tiers")
def get_model_tiers() -> dict[str, Any]:
    from app.llm.tier_router import list_model_tier_profiles

    items = list_model_tier_profiles()
    return {"ok": True, "count": len(items), "items": items}


@router.post("/model-tiers/probe")
def post_probe_model_tiers() -> dict[str, Any]:
    from app.llm.tier_router import probe_and_classify_endpoints

    return probe_and_classify_endpoints()


@router.get("/tools/forged")
def get_forged_tools() -> dict[str, Any]:
    from app.tools.tool_forge import list_forged_tools

    items = list_forged_tools()
    return {"ok": True, "count": len(items), "items": items}


@router.post("/tools/forge")
def post_forge_tool(body: ToolForgeBody) -> dict[str, Any]:
    from app.tools.tool_forge import forge_reusable_tool

    res = forge_reusable_tool(
        name=body.name,
        description=body.description,
        script_code=body.script_code,
        sample_args=body.sample_args,
        fingerprint=body.fingerprint,
        task_id=body.task_id,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("error") or "forge_rejected"))
    return res
