"""Real Autonomous Operations Overview API (/api/v1/autonomy/*).

Zero mock/demo data: reads exclusively from real SQLAlchemy tables
(Task, Target, ExplorationIntent, Finding), live OrchestratorManager state,
Autopilot watchdog, and real approval queues (intercept_pending,
internal_recon_approvals).
"""
from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import desc, select

from app.agents.planner import compute_coverage_matrix, intent_to_dto
from app.db.models import ExplorationIntent, Finding, Target, Task
from app.db.session import SessionLocal
from app.fusion import intercept
from app.orchestrator.autopilot import evaluate_autopilot_controller, evaluate_autopilot_watchdog
from app.orchestrator.manager import manager
from app.rbac_audit import record_audit_event
from app.sandbox.factory import sandbox_runtime_status
from app.sandbox.identity_broker import IdentityBroker
from app.tools import internal_recon
from app.tools.registry import default_registry

router = APIRouter(prefix="/autonomy", tags=["v1-autonomy"])


class ApprovalDecisionBody(BaseModel):
    source: str  # "intercept" | "internal_recon"
    item_id: str
    decision: str  # "approve" | "deny"
    note: str = ""
    actor: str = "operator"


@router.get("/overview")
async def get_autonomy_overview(task_id: str = Query("")) -> dict[str, Any]:
    """Return real autonomous execution snapshot for a task (or latest active task)."""
    async with SessionLocal() as session:
        task_rows = (
            await session.execute(select(Task).order_by(desc(Task.created_at)).limit(50))
        ).scalars().all()

        selected: Task | None = None
        tid = task_id.strip()
        if tid:
            selected = await session.get(Task, tid)
        if selected is None and task_rows:
            running = [t for t in task_rows if t.status == "running"]
            selected = running[0] if running else task_rows[0]

        targets: list[Target] = []
        intents: list[ExplorationIntent] = []
        findings: list[Finding] = []
        if selected is not None:
            targets = list(
                (
                    await session.execute(
                        select(Target)
                        .where(Target.task_id == selected.id)
                        .order_by(desc(Target.priority_score), Target.created_at)
                        .limit(100)
                    )
                ).scalars().all()
            )
            intents = list(
                (
                    await session.execute(
                        select(ExplorationIntent)
                        .where(ExplorationIntent.task_id == selected.id)
                        .order_by(desc(ExplorationIntent.priority), ExplorationIntent.created_at)
                        .limit(150)
                    )
                ).scalars().all()
            )
            findings = list(
                (
                    await session.execute(
                        select(Finding)
                        .where(Finding.task_id == selected.id, Finding.status != "superseded")
                        .order_by(desc(Finding.created_at))
                        .limit(100)
                    )
                ).scalars().all()
            )

    coverage = compute_coverage_matrix(
        intents,
        findings,
        hosts=[t.host or t.url for t in targets if (t.host or t.url)],
    )

    live_workers: list[dict[str, Any]] = []
    autopilot_ctrl: dict[str, Any] = {}
    autopilot_wd: dict[str, Any] = {}
    intercept_pending: list[dict[str, Any]] = []
    recon_pending: list[dict[str, Any]] = []

    if selected is not None:
        runner = manager.get_runner(selected.id)
        if runner is not None:
            live_workers = runner.live_workers()
        try:
            autopilot_ctrl = evaluate_autopilot_controller(selected.id, auto_apply=False)
        except Exception:
            autopilot_ctrl = {}
        try:
            autopilot_wd = evaluate_autopilot_watchdog(selected.id, auto_apply=False)
        except Exception:
            autopilot_wd = {}
        try:
            intercept_pending = intercept.list_intercepts(task_id=selected.id, status="pending")
        except Exception:
            intercept_pending = []
        try:
            all_recon = internal_recon.list_internal_recon_approvals(status="pending", limit=50)
            recon_pending = [r for r in all_recon if not r.get("task_id") or r.get("task_id") == selected.id]
        except Exception:
            recon_pending = []
    else:
        try:
            intercept_pending = intercept.list_intercepts(status="pending")
        except Exception:
            intercept_pending = []
        try:
            recon_pending = internal_recon.list_internal_recon_approvals(status="pending", limit=50)
        except Exception:
            recon_pending = []

    from app.agents.tool_handlers import register_v3_core_tools

    reg = register_v3_core_tools(default_registry)
    return {
        "tasks": [
            {
                "id": t.id,
                "name": t.name,
                "status": t.status,
                "track_mode": t.track_mode or "src_sweep",
                "src_type": t.src_type or "edusrc",
                "engine": t.engine or "",
            }
            for t in task_rows
        ],
        "selected_task": (
            {
                "id": selected.id,
                "name": selected.name,
                "status": selected.status,
                "track_mode": selected.track_mode or "src_sweep",
                "src_type": selected.src_type or "edusrc",
                "engine": selected.engine or "",
            }
            if selected is not None
            else None
        ),
        "targets": [
            {
                "id": t.id,
                "host": t.host or "",
                "url": t.url or "",
                "status": t.status or "",
                "verdict": t.verdict or "",
                "priority_score": float(t.priority_score or 0.0),
            }
            for t in targets
        ],
        "intents": [intent_to_dto(i) for i in intents],
        "findings": [
            {
                "id": f.id,
                "target_id": f.target_id or "",
                "title": f.title or "",
                "vuln_type": f.vuln_type or "",
                "severity": f.severity_claimed or "",
                "status": f.status or "",
                "target_url": f.target_url or "",
            }
            for f in findings
        ],
        "coverage_matrix": coverage,
        "live_workers": live_workers,
        "autopilot": {
            "controller": autopilot_ctrl,
            "watchdog": autopilot_wd,
        },
        "pending_approvals": {
            "intercept": intercept_pending,
            "internal_recon": recon_pending,
            "total": len(intercept_pending) + len(recon_pending),
        },
        "runtime": {
            "sandbox": sandbox_runtime_status(),
            "identity_broker": IdentityBroker().status(),
            "callback_plane": {
                "decoupled_url": os.environ.get("RIDDLE_OOB_BASE_URL", ""),
                "hmac_configured": bool(os.environ.get("RIDDLE_CALLBACK_SECRET", "").strip()),
                "service_module": "app.callback_service:app",
            },
            "autonomous_tools": [s.name for s in reg.list_specs()],
        },
    }


@router.post("/approvals/decide")
def decide_real_approval(body: ApprovalDecisionBody) -> dict[str, Any]:
    """Approve or deny a real pending command intercept or internal recon approval."""
    src = body.source.strip().lower()
    dec = body.decision.strip().lower()
    approve = dec in ("approve", "approved", "allow")
    if src == "intercept":
        res = intercept.decide_intercept(body.item_id, "approve" if approve else "deny", body.note)
        if res is None:
            raise HTTPException(404, "审批项不存在或已处理")
    elif src == "internal_recon":
        res = internal_recon.decide_internal_recon_approval(body.item_id, approve=approve, note=body.note)
        if not res.get("ok"):
            raise HTTPException(404, str(res.get("error") or "内网审批项不存在"))
    else:
        raise HTTPException(400, f"不支持的审批来源：{body.source}")

    record_audit_event(
        f"approval.{src}.{'approve' if approve else 'deny'}",
        actor=body.actor or "operator",
        resource_type=src,
        resource_id=body.item_id,
        detail={"note": body.note},
    )
    return {"ok": True, "source": src, "item_id": body.item_id, "approved": approve, "result": res}
