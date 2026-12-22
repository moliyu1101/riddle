"""Riddle 1.0 Super-Agent autonomous task launcher (Mandate -> Task + Swarm seeds)."""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from app.db.models import ExplorationIntent, Target, Task
from app.db.session import SessionLocal
from app.rbac_audit import record_audit_event
from app.superagent.mandate import upsert_mandate

logger = logging.getLogger("riddle.superagent")


def _normalize_target_url(raw: str) -> tuple[str, str]:
    text = str(raw or "").strip()
    if not text:
        return "", ""
    url = text if "://" in text else f"https://{text}"
    parsed = urlparse(url)
    host = (parsed.hostname or text.split("/")[0]).strip().lower()
    return url[:500], host[:255]


def _infer_src_type(hosts: list[str], explicit: str = "") -> str:
    ex = str(explicit or "").strip().lower()
    if ex in ("edusrc", "enterprise"):
        return ex
    if hosts and any(h.endswith(".edu.cn") or ".edu." in h for h in hosts):
        return "edusrc"
    return "enterprise"


async def launch_mandate_task(
    *,
    goal: str,
    targets: list[str],
    name: str = "",
    forbidden_actions: list[str] | None = None,
    src_type: str = "",
    max_active_bees: int = 6,
    max_fission_depth: int = 3,
    max_token_budget: int = 500000,
    auto_start: bool = True,
    actor: str = "superagent",
    session_factory: Any = None,
) -> dict[str, Any]:
    """Create a real Task + Mandate + initial Swarm/Intent seeds from minimal input."""
    clean_goal = str(goal or "").strip() or "自主安全评估与漏洞实证"
    norm_targets: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    for raw in targets or []:
        url, host = _normalize_target_url(raw)
        if url and url not in seen_urls:
            seen_urls.add(url)
            norm_targets.append((url, host))
    if not norm_targets:
        raise ValueError("至少需要提供一个有效目标地址")

    hosts = list(dict.fromkeys(h for _, h in norm_targets if h))
    resolved_src = _infer_src_type(hosts, src_type)
    task_name = (name or f"[1.0 Swarm] {clean_goal[:36]}").strip()[:120]
    guard_ops = [str(x).strip() for x in (forbidden_actions or []) if str(x).strip()]

    sf = session_factory or SessionLocal
    async with sf() as session:
        task = Task(
            name=task_name,
            src_type=resolved_src,
            track_mode="deep_pentest",
            target_source="manual",
            concurrency=max(1, min(int(max_active_bees or 6), 16)),
            guard_ops=guard_ops,
            status="created",
        )
        session.add(task)
        await session.flush()

        for url, host in norm_targets:
            session.add(
                Target(
                    task_id=task.id,
                    url=url,
                    host=host,
                    source="manual",
                    priority_score=100.0,
                    priority_reason="Riddle 1.0 Mandate 初始目标",
                    status="queued",
                )
            )
            session.add(
                ExplorationIntent(
                    task_id=task.id,
                    target_url=url,
                    host=host,
                    dimension="recon",
                    title=f"自主测绘与攻击面建模：{host}",
                    hypothesis=clean_goal[:500],
                    directive=f"遵循 Mandate 目标自主探索并实证高价值风险：{clean_goal[:400]}",
                    priority=200.0,
                    state="open",
                )
            )
        await session.commit()
        task_id = task.id

    mandate = upsert_mandate(
        task_id,
        goal=clean_goal,
        scope_hosts=hosts,
        forbidden_actions=guard_ops,
        auto_approve_readonly=True,
        auto_approve_oob=True,
        auto_approve_poc_verify=True,
        max_active_bees=max_active_bees,
        max_fission_depth=max_fission_depth,
        max_token_budget=max_token_budget,
    )

    seeded_tickets: list[str] = []
    try:
        from app.swarm.frontier import SwarmFrontier

        frontier = SwarmFrontier()
        for url, host in norm_targets:
            tk = frontier.enqueue_ticket(
                task_id=task_id,
                kind="explore",
                target_url=url,
                host=host,
                title=f"自主探索与暴露面建模：{host}",
                objective=clean_goal,
                priority=120.0,
            )
            if tk is not None:
                seeded_tickets.append(tk.id)
    except Exception:
        # Phase B introduces app.swarm; ignore cleanly until present.
        pass

    started = False
    start_error = ""
    if auto_start:
        try:
            from app.orchestrator.manager import manager

            async with sf() as session:
                t_row = await session.get(Task, task_id)
                if t_row is not None:
                    t_row.status = "running"
                    await session.commit()
            await manager.ensure_running(task_id)
            started = True
        except Exception as exc:
            start_error = f"{type(exc).__name__}: {exc}"
            logger.warning("superagent auto_start failed task=%s err=%s", task_id, exc)
            try:
                async with sf() as session:
                    t_row = await session.get(Task, task_id)
                    if t_row is not None and t_row.status == "running":
                        t_row.status = "created"
                        await session.commit()
            except Exception:
                pass

    record_audit_event(
        "superagent.mandate.launch",
        actor=actor,
        resource_type="task",
        resource_id=task_id,
        detail={
            "goal": clean_goal[:300],
            "targets": len(norm_targets),
            "src_type": resolved_src,
            "started": started,
            "swarm_tickets": len(seeded_tickets),
        },
    )
    return {
        "ok": True,
        "task_id": task_id,
        "name": task_name,
        "src_type": resolved_src,
        "targets_added": len(norm_targets),
        "swarm_tickets_seeded": len(seeded_tickets),
        "started": started,
        "start_error": start_error,
        "mandate": mandate.to_dict(),
        "detail_url": f"/function/tasks/detail?id={task_id}",
    }
