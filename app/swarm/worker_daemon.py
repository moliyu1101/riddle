"""Standalone Distributed Swarm Worker Daemon (decoupled from FastAPI web server).

Usage:
    python -m app.swarm.worker_daemon --concurrency 4 --poll-interval 2.0
"""
from __future__ import annotations

import argparse
import logging
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.swarm.engine import SwarmEngine
from app.tools.atomic_primitives import build_atomic_primitive_registry

logger = logging.getLogger("riddle.swarm_daemon")


def list_active_swarm_tasks(*, db_path: str | Path | None = None, limit: int = 50) -> list[str]:
    """Return tasks with open tickets whose parent Task is strictly ``running``.

    Explicitly excludes ``created``, ``paused``, ``stopped``, ``done``, and ``error``
    tasks. If a ticket has no matching row in ``tasks`` (isolated ticket-only unit
    tests), it remains eligible unless a ``tasks`` row forbids it.
    """
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        try:
            rows = conn.execute(
                """
                SELECT DISTINCT st.task_id
                FROM swarm_tickets st
                LEFT JOIN tasks t ON st.task_id = t.id
                WHERE st.state = 'open'
                  AND (t.id IS NULL OR LOWER(COALESCE(t.status, '')) = 'running')
                ORDER BY st.created_at ASC
                LIMIT ?
                """,
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        except Exception:
            rows = conn.execute(
                "SELECT DISTINCT task_id FROM swarm_tickets WHERE state = 'open' ORDER BY created_at ASC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
    return [str(r["task_id"]) for r in rows]


def run_once(
    llm: Any,
    *,
    task_id: str = "",
    db_path: str | Path | None = None,
    executor: Any = None,
    max_rounds: int | None = None,
    worker_host: str = "",
) -> dict[str, Any]:
    """Execute one distributed worker claim/run cycle across open SwarmTickets."""
    from app.swarm.default_executor import DefaultSwarmExecutor

    host = worker_host or socket.gethostname()
    engine = SwarmEngine(db_path=db_path)
    reg = build_atomic_primitive_registry(
        with_firewall=True,
        include_custom_tools=True,
        respect_policy=True,
        db_path=db_path,
    )
    eff_executor = executor if executor is not None else DefaultSwarmExecutor(db_path=db_path)
    targets = [task_id] if task_id else list_active_swarm_tasks(db_path=db_path)
    for tid in targets:
        res = engine.run_single_tick(
            tid,
            llm,
            reg,
            executor=eff_executor,
            max_rounds=max_rounds,
            worker_host=host,
        )
        if res is not None:
            return {"claimed": True, "task_id": tid, "result": res.to_dict()}
    return {"claimed": False, "task_id": "", "result": None}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Riddle 1.0 Distributed Swarm Worker Daemon")
    parser.add_argument("--concurrency", type=int, default=int(os.environ.get("RIDDLE_SWARM_CONCURRENCY", "4")))
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--max-rounds", type=int, default=12)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from app.settings_service import llm_client_for_task

    host = socket.gethostname()
    pool_size = max(1, min(args.concurrency, 32))
    logger.info("Riddle 1.0 Swarm worker daemon starting: host=%s concurrency=%d", host, pool_size)

    def _resolve_llm_for_task(task_id: str) -> Any:
        try:
            from app.db.models import Task
            from app.db.session import SessionLocal
            import asyncio

            async def _fetch():
                async with SessionLocal() as s:
                    return await s.get(Task, task_id)

            task_obj = asyncio.run(_fetch())
            if task_obj is not None:
                return llm_client_for_task(task_obj)
        except Exception:
            logger.debug("falling back to default LLM client for task=%s", task_id, exc_info=True)
        try:
            from app.llm.client import LLMClient

            return LLMClient()
        except Exception:
            return None

    def _worker_slot() -> bool:
        tasks = list_active_swarm_tasks()
        if not tasks:
            return False
        llm = _resolve_llm_for_task(tasks[0])
        if llm is None:
            return False
        out = run_once(llm, task_id=tasks[0], max_rounds=args.max_rounds, worker_host=host)
        return bool(out["claimed"])

    with ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix="swarm-bee") as pool:
        try:
            while True:
                futs = [pool.submit(_worker_slot) for _ in range(pool_size)]
                any_work = any(f.result() for f in futs)
                if not any_work:
                    time.sleep(max(0.5, args.poll_interval))
        except KeyboardInterrupt:
            logger.info("Swarm worker daemon shutting down cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
