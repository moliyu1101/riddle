"""Autopilot 无人值守进展熵停滞看门狗（Progress-Entropy Stagnation Watchdog）。

核心机制：
1. 计算任务实质进展向量 `(assets_count, facts_count, findings_count)` 及其哈希指纹；
2. 跟踪连续多少条终态探索意图完成后实质进展向量保持零增长（`stagnant_streak`）；
3. 分级响应：
   - `stagnant_streak >= soft_threshold (默认 3)`：触发 `compact_exploration_graph` 释放热区上下文，并提示 Planner 强制切换未覆盖维度（`pivot_dimension`）；
   - `stagnant_streak >= hard_threshold (默认 6)`：判定当前攻击面进入低收益空转区，自动将队列中低优先级（`priority < 170`）的待跑意图置为 `paused` 止损（`idle_stop_converge`），高危跟进意图不受影响。
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.agents.context_budget import compact_exploration_graph
from app.db.session import DB_PATH

_WATCHDOG_LOCK = threading.Lock()
_TASK_STATE: dict[str, dict[str, Any]] = {}


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def compute_progress_snapshot(task_id: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    """统计任务当前的实质产出指标与进展指纹。"""
    target_db = _resolve_db_path(db_path)
    if not task_id or not Path(target_db).exists():
        return {
            "task_id": task_id,
            "completed_intents": 0,
            "open_intents": 0,
            "facts_count": 0,
            "findings_count": 0,
            "graph_assets_count": 0,
            "progress_fingerprint": "empty",
        }

    conn = sqlite3.connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        completed_intents = 0
        open_intents = 0
        intent_facts = 0
        if "exploration_intents" in tables:
            i_rows = conn.execute(
                "SELECT state, facts FROM exploration_intents WHERE task_id = ?",
                (task_id,),
            ).fetchall()
            for r in i_rows:
                st = str(r["state"] or "")
                if st in ("done", "exhausted", "blocked", "stopped"):
                    completed_intents += 1
                elif st == "open":
                    open_intents += 1
                raw_f = r["facts"]
                if isinstance(raw_f, str) and raw_f.strip():
                    try:
                        arr = json.loads(raw_f)
                        if isinstance(arr, list):
                            intent_facts += len(arr)
                    except Exception:
                        pass

        graph_facts = 0
        graph_assets = 0
        if "fusion_graph_nodes" in tables:
            g_rows = conn.execute(
                "SELECT graph, kind, COUNT(*) AS c FROM fusion_graph_nodes WHERE task_id = ? GROUP BY graph, kind",
                (task_id,),
            ).fetchall()
            for gr in g_rows:
                if gr["kind"] == "fact":
                    graph_facts += int(gr["c"] or 0)
                elif gr["graph"] == "asset":
                    graph_assets += int(gr["c"] or 0)

        findings_count = 0
        if "findings" in tables:
            frow = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE task_id = ? AND status != 'superseded'",
                (task_id,),
            ).fetchone()
            findings_count = int(frow["c"] or 0) if frow else 0

        total_facts = intent_facts + graph_facts
        vec = f"assets={graph_assets}|facts={total_facts}|findings={findings_count}"
        fp = hashlib.sha256(vec.encode("utf-8")).hexdigest()[:16]
        return {
            "task_id": task_id,
            "completed_intents": completed_intents,
            "open_intents": open_intents,
            "facts_count": total_facts,
            "findings_count": findings_count,
            "graph_assets_count": graph_assets,
            "progress_fingerprint": fp,
        }
    finally:
        conn.close()


def evaluate_autopilot_watchdog(
    task_id: str,
    *,
    soft_threshold: int = 3,
    hard_threshold: int = 6,
    auto_apply: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """评估任务的进展熵停滞状态，并在达到阈值时自动执行冷图压缩或低优先级意图止损暂停。"""
    snap = compute_progress_snapshot(task_id, db_path=db_path)
    if not task_id:
        return {"ok": False, "action": "none", "stagnant_streak": 0, "snapshot": snap}

    soft_t = max(2, int(soft_threshold or 3))
    hard_t = max(soft_t + 1, int(hard_threshold or 6))

    with _WATCHDOG_LOCK:
        prev = _TASK_STATE.get(task_id)
        if prev is None:
            _TASK_STATE[task_id] = {
                "last_fp": snap["progress_fingerprint"],
                "last_completed": snap["completed_intents"],
                "stagnant_streak": 0,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            stagnant_streak = 0
        else:
            delta_completed = max(0, snap["completed_intents"] - int(prev["last_completed"]))
            if snap["progress_fingerprint"] != prev["last_fp"]:
                # 有新增资产、事实或漏洞：进展熵恢复，连续空转计数归零
                stagnant_streak = 0
                prev["last_fp"] = snap["progress_fingerprint"]
                prev["last_completed"] = snap["completed_intents"]
                prev["stagnant_streak"] = 0
            elif delta_completed > 0:
                stagnant_streak = int(prev["stagnant_streak"]) + delta_completed
                prev["last_completed"] = snap["completed_intents"]
                prev["stagnant_streak"] = stagnant_streak
            else:
                stagnant_streak = int(prev["stagnant_streak"])
            prev["updated_at"] = datetime.now(timezone.utc).isoformat()

    action = "healthy"
    paused_low_prio = 0
    compacted_digests = 0

    if stagnant_streak >= hard_t:
        action = "idle_stop_converge"
        if auto_apply and snap["open_intents"] > 0:
            target_db = _resolve_db_path(db_path)
            conn = sqlite3.connect(target_db, timeout=6.0)
            try:
                cur = conn.execute(
                    """
                    UPDATE exploration_intents
                    SET state = 'paused',
                        result_summary = 'Autopilot 停滞看门狗：连续多轮零新事实/新资产产出，自动暂停低优意图防空转'
                    WHERE task_id = ? AND state = 'open' AND priority < 170.0
                    """,
                    (task_id,),
                )
                paused_low_prio = int(cur.rowcount or 0)
                conn.commit()
            finally:
                conn.close()
    elif stagnant_streak >= soft_t:
        action = "pivot_and_compact"
        if auto_apply:
            comp = compact_exploration_graph(task_id, hot_keep=3, min_batch=2, db_path=db_path)
            compacted_digests = int(comp.get("created_count") or 0)

    return {
        "ok": True,
        "task_id": task_id,
        "action": action,
        "stagnant_streak": stagnant_streak,
        "soft_threshold": soft_t,
        "hard_threshold": hard_t,
        "paused_low_priority_intents": paused_low_prio,
        "compacted_digests": compacted_digests,
        "snapshot": snap,
    }


def reset_autopilot_state(task_id: str) -> None:
    with _WATCHDOG_LOCK:
        _TASK_STATE.pop(task_id, None)
