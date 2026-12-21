"""v1 Durable Workflows & Human Approval Suspend/Resume API."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.rbac_audit import record_audit_event
from app.workflow import DurableWorkflowEngine

router = APIRouter(prefix="/workflows", tags=["v1-workflows"])


class CreateWorkflowBody(BaseModel):
    name: str
    task_id: str = ""
    steps: list[dict[str, Any]] = Field(default_factory=list)
    context: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecisionBody(BaseModel):
    decision: str = "approve"
    actor: str = "operator"
    note: str = ""


@router.get("")
def list_workflows(task_id: str = Query(""), state: str = Query(""), limit: int = Query(50, ge=1, le=200)):
    eng = DurableWorkflowEngine()
    runs = eng.list_runs(task_id=task_id.strip(), state=state.strip(), limit=limit)
    return {"items": [r.to_dict() for r in runs], "count": len(runs)}


@router.post("")
def create_workflow(body: CreateWorkflowBody):
    if not body.steps:
        raise HTTPException(400, "Workflow steps cannot be empty")
    eng = DurableWorkflowEngine()
    run = eng.start_workflow(body.name, body.steps, task_id=body.task_id, context=body.context)
    record_audit_event("workflow.create", resource_type="workflow", resource_id=run.id, detail={"name": run.name})
    return run.to_dict()


@router.get("/{run_id}")
def get_workflow(run_id: str):
    run = DurableWorkflowEngine().get_run(run_id)
    if run is None:
        raise HTTPException(404, "Workflow run not found")
    return run.to_dict()


@router.post("/{run_id}/steps/{step_id}/approve")
def decide_workflow_step(run_id: str, step_id: str, body: ApprovalDecisionBody):
    eng = DurableWorkflowEngine()
    run = eng.resume_approval(run_id, step_id, body.decision, actor=body.actor, note=body.note)
    if run is None:
        raise HTTPException(404, "Workflow run not found")
    record_audit_event(
        f"workflow.approval.{body.decision}",
        actor=body.actor,
        resource_type="workflow_step",
        resource_id=step_id,
        detail={"run_id": run_id, "note": body.note},
    )
    return run.to_dict()


@router.post("/recover")
def recover_workflows():
    count = DurableWorkflowEngine().recover_interrupted_runs()
    return {"ok": True, "recovered": count}
