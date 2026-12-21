"""持续自治巡检：周期回收失联意图 / 自动收尾空闲任务 / 清理过期租约与审批 / 重排临时失败目标。

默认每 120 秒执行一次（``RIDDLE_AUTONOMY_SWEEP_SECONDS``，0 关闭），由应用 lifespan 启动；
不自动创建任务、不自动审批策略，仅在既有任务与台账范围内做自愈与清理。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import asyncio
import logging
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.orchestrator import autopilot

logger = logging.getLogger("riddle.autonomy")
_MAX_TASKS_PER_SWEEP = 200
_MAX_REQUEUE_PER_TASK = 20


def _db_path(db_path: str | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


def _requeue_transient_targets(task_id: str, conn: sqlite3.Connection, *, max_retry: int = 2) -> int:
    """把错误终态但重试次数未超限的目标自动放回队列（防止临时网络/LLM 错误丢目标）。"""
    try:
        cur = conn.execute(
            "UPDATE targets SET status = 'queued', verdict = '', retry_count = COALESCE(retry_count, 0) + 1,"
            " last_error = COALESCE(last_error, '')"
            " WHERE task_id = ? AND status IN ('done', 'skipped') AND verdict = 'error'"
            " AND COALESCE(retry_count, 0) < ?",
            (task_id, max_retry),
        )
        n = int(cur.rowcount or 0)
        return min(n, _MAX_REQUEUE_PER_TASK)
    except Exception:
        return 0


def run_autonomy_sweep(db_path: str | None = None, *, now: datetime | None = None) -> dict[str, Any]:
    """执行一次持续自治巡检（同步，可在后台线程/API 调用）。"""
    path = _db_path(db_path)
    result: dict[str, Any] = {
        "ok": True, "tasks": 0, "recovered_intents": 0, "finalize_enqueued": 0,
        "requeued_targets": 0, "swept_listeners": 0, "swept_forwards": 0, "swept_intercepts": 0,
        "errors": [],
    }
    if not path or not Path(path).exists():
        result["ok"] = False
        result["errors"].append("数据库不可用")
        return result

    # 1) 过期租约与审批清理
    try:
        from app.tools import c2_lab, c2_transfer

        result["swept_listeners"] = int(c2_lab.sweep_expired_listeners().get("stopped") or 0)
        result["swept_forwards"] = int(c2_transfer.sweep_expired_forwards(db_path=path, now=now).get("stopped") or 0)
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"lease_sweep:{type(exc).__name__}")
    try:
        from app.fusion import intercept

        result["swept_intercepts"] = int(intercept.sweep_expired_intercepts(now=now).get("swept") or 0)
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"intercept_sweep:{type(exc).__name__}")

    # 1.5) Riddle 1.0 External Swarm Watchdog（死循环/失联工蜂/孤立 Ticket/预算硬闸门自愈）
    try:
        from app.swarm.watchdog import SwarmWatchdog

        result["swarm_watchdog"] = SwarmWatchdog(db_path=path).inspect_and_heal(now=now)
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"swarm_watchdog:{type(exc).__name__}")

    # 2) 对活跃/空闲任务做 Autopilot 总控评估（回收失联意图/看门狗/空闲自动收尾入队）
    conn = _gateway_connect(path, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "tasks" not in tables:
            result["errors"].append("tasks 表不存在")
            return result
        rows = conn.execute(
            "SELECT id, status FROM tasks WHERE status IN ('running', 'idle', 'incomplete')"
            " ORDER BY COALESCE(last_active_at, created_at) DESC LIMIT ?",
            (_MAX_TASKS_PER_SWEEP,),
        ).fetchall() if "last_active_at" in {
            str(c[1]) for c in conn.execute("PRAGMA table_info(tasks)").fetchall()
        } else conn.execute(
            "SELECT id, status FROM tasks WHERE status IN ('running', 'idle', 'incomplete')"
            " ORDER BY created_at DESC LIMIT ?",
            (_MAX_TASKS_PER_SWEEP,),
        ).fetchall()
        for r in rows:
            tid = str(r["id"])
            result["tasks"] += 1
            try:
                ctl = autopilot.evaluate_autopilot_controller(tid, auto_apply=True, db_path=path)
                rec = ctl.get("recovered_intents") or {}
                result["recovered_intents"] += int(rec.get("recovered") or 0)
                for act in ctl.get("actions") or []:
                    if act.get("kind") == "finalize_task_enqueued":
                        result["finalize_enqueued"] += 1
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"controller:{tid[:8]}:{type(exc).__name__}")
            if str(r["status"]) == "running" and "targets" in tables:
                result["requeued_targets"] += _requeue_transient_targets(tid, conn)
        conn.commit()
    finally:
        conn.close()
    return result


async def run_periodic_autonomy_sweep(poll_seconds: float | None = None) -> None:
    """后台周期自治巡检循环；RIDDLE_AUTONOMY_SWEEP_SECONDS=0 可关闭。"""
    if poll_seconds is None:
        try:
            poll_seconds = float(os.environ.get("RIDDLE_AUTONOMY_SWEEP_SECONDS", "120") or 120)
        except ValueError:
            poll_seconds = 120.0
    if poll_seconds <= 0:
        return
    interval = max(10.0, float(poll_seconds))
    while True:
        try:
            res = await asyncio.to_thread(run_autonomy_sweep)
            if any(int(res.get(k) or 0) > 0 for k in (
                "recovered_intents", "finalize_enqueued", "requeued_targets",
                "swept_listeners", "swept_forwards", "swept_intercepts",
            )):
                logger.info(
                    "自治巡检: tasks=%s recovered=%s finalize=%s requeued=%s listeners=%s forwards=%s intercepts=%s",
                    res.get("tasks"), res.get("recovered_intents"), res.get("finalize_enqueued"),
                    res.get("requeued_targets"), res.get("swept_listeners"), res.get("swept_forwards"),
                    res.get("swept_intercepts"),
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("autonomy sweep skipped", exc_info=True)
        await asyncio.sleep(interval)
