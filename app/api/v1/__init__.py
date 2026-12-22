"""Unified Riddle 1.0 domain API (/api/v1/*)."""
from fastapi import APIRouter

from app.api.v1 import audit, autonomy, capabilities, engine, evidence, evolution, hypotheses, input_requests, sandbox, superagent, swarm, timeline, vuln_kb, workflows
from app.mcp_server.server import router as mcp_router
from app.reporting.sarif_export import export_task_sarif

router = APIRouter(prefix="/api/v1")
router.include_router(superagent.router)
router.include_router(swarm.router)
router.include_router(engine.router)
router.include_router(evolution.router)
router.include_router(timeline.router)
router.include_router(input_requests.router)
router.include_router(vuln_kb.router)
router.include_router(evidence.router)
router.include_router(mcp_router)
router.include_router(autonomy.router)
router.include_router(workflows.router)
router.include_router(hypotheses.router)
router.include_router(capabilities.router)
router.include_router(sandbox.router)
router.include_router(audit.router)


@router.get("/tasks/{task_id}/sarif", tags=["reporting-1.0"])
def get_task_sarif_report(task_id: str) -> dict:
    return export_task_sarif(task_id)


__all__ = ["router"]
