"""Unified Riddle 1.0 domain API (/api/v1/*)."""
from fastapi import APIRouter

from app.api.v1 import audit, autonomy, capabilities, evidence, hypotheses, sandbox, superagent, swarm, workflows

router = APIRouter(prefix="/api/v1")
router.include_router(superagent.router)
router.include_router(swarm.router)
router.include_router(evidence.router)
router.include_router(autonomy.router)
router.include_router(workflows.router)
router.include_router(hypotheses.router)
router.include_router(capabilities.router)
router.include_router(sandbox.router)
router.include_router(audit.router)

__all__ = ["router"]
