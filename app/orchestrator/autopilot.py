"""Autopilot 无人值守进展熵停滞看门狗（Progress-Entropy Stagnation Watchdog）。

核心机制：
1. 计算任务实质进展向量 `(assets_count, facts_count, findings_count)` 及其哈希指纹；
2. 跟踪连续多少条终态探索意图完成后实质进展向量保持零增长（`stagnant_streak`）；
3. 分级响应：
   - `stagnant_streak >= soft_threshold (默认 3)`：触发 `compact_exploration_graph` 释放热区上下文，并提示 Planner 强制切换未覆盖维度（`pivot_dimension`）；
   - `stagnant_streak >= hard_threshold (默认 6)`：判定当前攻击面进入低收益空转区，自动将队列中低优先级（`priority < 170`）的待跑意图置为 `paused` 止损（`idle_stop_converge`），高危跟进意图不受影响。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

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

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        completed_intents = 0
        open_intents = 0
        waiting_intents = 0
        unique_intent_facts: set[str] = set()
        if "exploration_intents" in tables:
            i_rows = conn.execute(
                "SELECT state, facts FROM exploration_intents WHERE task_id = ?",
                (task_id,),
            ).fetchall()
            for r in i_rows:
                st = str(r["state"] or "")
                # Exclude blocked / waiting_input so waiting for human input never inflates stagnation streak
                if st in ("done", "exhausted", "stopped"):
                    completed_intents += 1
                elif st in ("blocked", "waiting_input"):
                    waiting_intents += 1
                elif st == "open":
                    open_intents += 1
                raw_f = r["facts"]
                if isinstance(raw_f, str) and raw_f.strip():
                    try:
                        arr = json.loads(raw_f)
                        if isinstance(arr, list):
                            for item in arr:
                                norm_item = str(item or "").strip().lower()
                                if norm_item:
                                    unique_intent_facts.add(norm_item)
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

        evidence_valid_facts = 0
        if "evidence_facts" in tables:
            ev_row = conn.execute(
                "SELECT COUNT(*) AS c FROM evidence_facts WHERE task_id = ? AND validity = 'valid'",
                (task_id,),
            ).fetchone()
            evidence_valid_facts = int(ev_row["c"] or 0) if ev_row else 0

        findings_count = 0
        if "findings" in tables:
            frow = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE task_id = ? AND status != 'superseded'",
                (task_id,),
            ).fetchone()
            findings_count = int(frow["c"] or 0) if frow else 0

        total_facts = len(unique_intent_facts) + graph_facts + evidence_valid_facts
        vec = f"assets={graph_assets}|facts={total_facts}|findings={findings_count}"
        fp = hashlib.sha256(vec.encode("utf-8")).hexdigest()[:16]
        return {
            "task_id": task_id,
            "completed_intents": completed_intents,
            "open_intents": open_intents,
            "waiting_intents": waiting_intents,
            "facts_count": total_facts,
            "evidence_valid_facts": evidence_valid_facts,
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

    # Persist watchdog state in SQLite so stagnation streak survives restarts
    target_db = _resolve_db_path(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    with _WATCHDOG_LOCK:
        prev: dict[str, Any] | None = None
        if Path(target_db).exists():
            try:
                pconn = _gateway_connect(target_db, timeout=6.0)
                pconn.row_factory = sqlite3.Row
                try:
                    pconn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS autopilot_watchdog_state (
                            task_id TEXT PRIMARY KEY,
                            last_fp TEXT NOT NULL DEFAULT '',
                            last_completed INTEGER NOT NULL DEFAULT 0,
                            stagnant_streak INTEGER NOT NULL DEFAULT 0,
                            updated_at TEXT NOT NULL DEFAULT ''
                        )
                        """
                    )
                    prow = pconn.execute(
                        "SELECT * FROM autopilot_watchdog_state WHERE task_id = ? LIMIT 1",
                        (task_id,),
                    ).fetchone()
                    if prow is not None:
                        prev = {
                            "last_fp": str(prow["last_fp"] or ""),
                            "last_completed": int(prow["last_completed"] or 0),
                            "stagnant_streak": int(prow["stagnant_streak"] or 0),
                        }
                finally:
                    pconn.close()
            except Exception:
                prev = _TASK_STATE.get(task_id)
        else:
            prev = _TASK_STATE.get(task_id)

        if prev is None:
            new_state = {
                "last_fp": snap["progress_fingerprint"],
                "last_completed": snap["completed_intents"],
                "stagnant_streak": 0,
                "updated_at": now_iso,
            }
            stagnant_streak = 0
        else:
            delta_completed = max(0, snap["completed_intents"] - int(prev["last_completed"]))
            if snap["progress_fingerprint"] != prev["last_fp"]:
                stagnant_streak = 0
                new_state = {
                    "last_fp": snap["progress_fingerprint"],
                    "last_completed": snap["completed_intents"],
                    "stagnant_streak": 0,
                    "updated_at": now_iso,
                }
            elif delta_completed > 0:
                stagnant_streak = int(prev["stagnant_streak"]) + delta_completed
                new_state = {
                    "last_fp": prev["last_fp"],
                    "last_completed": snap["completed_intents"],
                    "stagnant_streak": stagnant_streak,
                    "updated_at": now_iso,
                }
            else:
                stagnant_streak = int(prev["stagnant_streak"])
                new_state = {
                    "last_fp": prev["last_fp"],
                    "last_completed": prev["last_completed"],
                    "stagnant_streak": stagnant_streak,
                    "updated_at": now_iso,
                }
        _TASK_STATE[task_id] = new_state
        if Path(target_db).exists():
            try:
                pconn = _gateway_connect(target_db, timeout=6.0)
                try:
                    pconn.execute(
                        """
                        INSERT INTO autopilot_watchdog_state (task_id, last_fp, last_completed, stagnant_streak, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(task_id) DO UPDATE SET
                            last_fp = excluded.last_fp,
                            last_completed = excluded.last_completed,
                            stagnant_streak = excluded.stagnant_streak,
                            updated_at = excluded.updated_at
                        """,
                        (task_id, new_state["last_fp"], new_state["last_completed"], new_state["stagnant_streak"], now_iso),
                    )
                    pconn.commit()
                finally:
                    pconn.close()
            except Exception:
                pass

    action = "healthy"
    paused_low_prio = 0
    compacted_digests = 0

    if stagnant_streak >= hard_t:
        action = "idle_stop_converge"
        if auto_apply and snap["open_intents"] > 0:
            target_db = _resolve_db_path(db_path)
            conn = _gateway_connect(target_db, timeout=6.0)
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


# ===========================================================================
# Autopilot 总控控制面：持久化副作用队列 / 阶段判定 / 失联意图回收 / 自愈评估
# ===========================================================================

from datetime import timedelta as _timedelta
from typing import Callable as _Callable

_EFFECT_BACKOFF_SECONDS = (5, 15, 30, 60, 120)
_EFFECTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS autopilot_effects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    effect_key TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_autopilot_effects_due ON autopilot_effects(status, next_attempt_at);
"""


def _effects_conn(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = _resolve_db_path(db_path)
    conn = _gateway_connect(path, timeout=6.0)
    conn.row_factory = sqlite3.Row
    conn.executescript(_EFFECTS_SCHEMA)
    return conn


def _parse_db_dt(raw: Any) -> datetime | None:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(text[:26], "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def enqueue_effect(
    kind: str,
    effect_key: str,
    payload: dict[str, Any] | None = None,
    *,
    db_path: str | Path | None = None,
    max_attempts: int = 5,
    now: datetime | None = None,
) -> dict[str, Any]:
    """写入一条持久化副作用（同 kind+key 在 pending/running 期间幂等去重）。"""
    k = str(kind or "").strip()[:64]
    key = str(effect_key or "").strip()[:160]
    if not k or not key:
        return {"ok": False, "error": "kind / effect_key 不能为空"}
    try:
        conn = _effects_conn(db_path)
    except Exception as exc:
        return {"ok": False, "error": f"数据库不可用：{type(exc).__name__}"}
    cur = now or datetime.now(timezone.utc)
    now_s = cur.isoformat()
    body = json.dumps(payload or {}, ensure_ascii=False)
    try:
        row = conn.execute(
            "SELECT id, status FROM autopilot_effects WHERE kind = ? AND effect_key = ?"
            " AND status IN ('pending','running') ORDER BY id DESC LIMIT 1",
            (k, key),
        ).fetchone()
        if row is not None:
            conn.execute(
                "UPDATE autopilot_effects SET payload = ?, updated_at = ? WHERE id = ?",
                (body, now_s, row["id"]),
            )
            conn.commit()
            return {"ok": True, "deduped": True, "id": int(row["id"]), "status": str(row["status"])}
        cur_exec = conn.execute(
            "INSERT INTO autopilot_effects (kind, effect_key, payload, status, attempts, max_attempts,"
            " next_attempt_at, last_error, created_at, updated_at) VALUES (?, ?, ?, 'pending', 0, ?, ?, '', ?, ?)",
            (k, key, body, max(1, int(max_attempts or 5)), now_s, now_s, now_s),
        )
        conn.commit()
        return {"ok": True, "deduped": False, "id": int(cur_exec.lastrowid), "status": "pending"}
    finally:
        conn.close()


def run_due_effects(
    handlers: dict[str, _Callable[[dict[str, Any]], Any]],
    *,
    db_path: str | Path | None = None,
    now: datetime | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """执行到期的持久化副作用；失败按指数退避重试，超过 max_attempts 标记 failed。"""
    try:
        conn = _effects_conn(db_path)
    except Exception as exc:
        return {"ok": False, "error": f"数据库不可用：{type(exc).__name__}", "processed": 0}
    cur = now or datetime.now(timezone.utc)
    now_s = cur.isoformat()
    try:
        rows = conn.execute(
            "SELECT * FROM autopilot_effects WHERE status = 'pending' AND next_attempt_at <= ?"
            " ORDER BY created_at ASC, id ASC LIMIT ?",
            (now_s, max(1, min(int(limit or 10), 100))),
        ).fetchall()
    finally:
        conn.close()

    succeeded = 0
    failed = 0
    deferred = 0
    results: list[dict[str, Any]] = []
    for row in rows:
        eid = int(row["id"])
        kind = str(row["kind"])
        try:
            payload = json.loads(row["payload"] or "{}")
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            payload = {}
        handler = handlers.get(kind)
        ok = False
        defer_s = 0
        err = ""
        if handler is None:
            err = f"no handler for {kind}"
        else:
            try:
                res = handler(payload)
                if isinstance(res, dict) and res.get("defer"):
                    defer_s = max(1, int(float(res.get("defer") or 1)))
                    ok = True
                elif isinstance(res, dict):
                    ok = bool(res.get("ok", True))
                    err = str(res.get("error") or "")
                else:
                    ok = bool(res)
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"[:300]
        conn = _effects_conn(db_path)
        try:
            if defer_s > 0:
                deferred += 1
                nxt = (cur + _timedelta(seconds=defer_s)).isoformat()
                conn.execute(
                    "UPDATE autopilot_effects SET status = 'pending', next_attempt_at = ?, updated_at = ? WHERE id = ?",
                    (nxt, now_s, eid),
                )
            elif ok:
                succeeded += 1
                conn.execute(
                    "UPDATE autopilot_effects SET status = 'done', last_error = '', updated_at = ? WHERE id = ?",
                    (now_s, eid),
                )
            else:
                failed += 1
                attempts = int(row["attempts"] or 0) + 1
                max_att = int(row["max_attempts"] or 5)
                if attempts >= max_att:
                    conn.execute(
                        "UPDATE autopilot_effects SET status = 'failed', attempts = ?, last_error = ?, updated_at = ?"
                        " WHERE id = ?",
                        (attempts, err[:300], now_s, eid),
                    )
                else:
                    backoff = _EFFECT_BACKOFF_SECONDS[min(attempts - 1, len(_EFFECT_BACKOFF_SECONDS) - 1)]
                    nxt = (cur + _timedelta(seconds=backoff)).isoformat()
                    conn.execute(
                        "UPDATE autopilot_effects SET status = 'pending', attempts = ?, next_attempt_at = ?,"
                        " last_error = ?, updated_at = ? WHERE id = ?",
                        (attempts, nxt, err[:300], now_s, eid),
                    )
            conn.commit()
        finally:
            conn.close()
        results.append({
            "id": eid, "kind": kind, "effect_key": str(row["effect_key"]),
            "ok": bool(ok) and defer_s == 0, "deferred": defer_s > 0, "error": err[:200],
        })
    return {
        "ok": True,
        "processed": len(rows),
        "succeeded": succeeded,
        "failed": failed,
        "deferred": deferred,
        "results": results,
    }


def list_effects(
    *,
    db_path: str | Path | None = None,
    status: str = "",
    kind: str = "",
    limit: int = 50,
) -> list[dict[str, Any]]:
    try:
        conn = _effects_conn(db_path)
    except Exception:
        return []
    try:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM autopilot_effects{where} ORDER BY id DESC LIMIT ?",
            [*params, max(1, min(int(limit or 50), 200))],
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                payload = json.loads(r["payload"] or "{}")
            except Exception:
                payload = {}
            out.append({
                "id": int(r["id"]), "kind": r["kind"], "effect_key": r["effect_key"],
                "payload": payload, "status": r["status"], "attempts": int(r["attempts"] or 0),
                "max_attempts": int(r["max_attempts"] or 0), "next_attempt_at": r["next_attempt_at"] or "",
                "last_error": r["last_error"] or "", "created_at": r["created_at"] or "",
                "updated_at": r["updated_at"] or "",
            })
        return out
    finally:
        conn.close()


def recover_stale_intents(
    task_id: str,
    *,
    stale_seconds: int = 900,
    max_attempts: int = 4,
    db_path: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """看门狗回收：把长时间无进展的 running 探索意图重置 open，多次失败则 blocked。"""
    if not task_id:
        return {"ok": False, "recovered": 0, "blocked": 0, "intent_ids": []}
    target_db = _resolve_db_path(db_path)
    if not Path(target_db).exists():
        return {"ok": True, "recovered": 0, "blocked": 0, "intent_ids": []}
    cur = now or datetime.now(timezone.utc)
    cutoff = cur - _timedelta(seconds=max(30, int(stale_seconds or 900)))
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "exploration_intents" not in tables:
            return {"ok": True, "recovered": 0, "blocked": 0, "intent_ids": []}
        rows = conn.execute(
            "SELECT id, updated_at, attempt_count FROM exploration_intents WHERE task_id = ? AND state = 'running'",
            (task_id,),
        ).fetchall()
        recovered = 0
        blocked = 0
        ids: list[str] = []
        for r in rows:
            dt = _parse_db_dt(r["updated_at"])
            if dt is not None and dt > cutoff:
                continue
            attempt = int(r["attempt_count"] or 0) + 1
            ids.append(str(r["id"]))
            if attempt >= max(2, int(max_attempts or 4)):
                conn.execute(
                    "UPDATE exploration_intents SET state = 'blocked', attempt_count = ?, assigned_worker = '',"
                    " result_summary = ?, updated_at = ? WHERE id = ?",
                    (attempt, "Autopilot 回收：多次超时未完成，已自动阻塞止损",
                     cur.strftime("%Y-%m-%d %H:%M:%S.%f"), r["id"]),
                )
                blocked += 1
            else:
                conn.execute(
                    "UPDATE exploration_intents SET state = 'open', attempt_count = ?, assigned_worker = '',"
                    " result_summary = ?, updated_at = ? WHERE id = ?",
                    (attempt, "Autopilot 回收：长时间无进展已重置待派发",
                     cur.strftime("%Y-%m-%d %H:%M:%S.%f"), r["id"]),
                )
                recovered += 1
        if ids:
            conn.commit()
        return {"ok": True, "recovered": recovered, "blocked": blocked, "intent_ids": ids}
    finally:
        conn.close()


def controller_snapshot(task_id: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    """计算任务控制面阶段与队列水位（只读）。"""
    out: dict[str, Any] = {"task_id": task_id, "task_status": "", "stage": "missing", "counts": {}}
    if not task_id:
        return out
    target_db = _resolve_db_path(db_path)
    if not Path(target_db).exists():
        return out
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "tasks" not in tables:
            return out
        trow = conn.execute("SELECT status, track_mode FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if trow is None:
            return out
        task_status = str(trow["status"] or "")
        out["task_status"] = task_status
        counts: dict[str, int] = {}
        if "targets" in tables:
            for r in conn.execute(
                "SELECT status, COUNT(*) AS c FROM targets WHERE task_id = ? GROUP BY status", (task_id,)
            ).fetchall():
                counts[f"targets_{r['status']}"] = int(r["c"] or 0)
        if "exploration_intents" in tables:
            for r in conn.execute(
                "SELECT state, COUNT(*) AS c FROM exploration_intents WHERE task_id = ? GROUP BY state", (task_id,)
            ).fetchall():
                counts[f"intents_{r['state']}"] = int(r["c"] or 0)
        if "swarm_tickets" in tables:
            for r in conn.execute(
                "SELECT state, COUNT(*) AS c FROM swarm_tickets WHERE task_id = ? GROUP BY state", (task_id,)
            ).fetchall():
                counts[f"tickets_{r['state']}"] = int(r["c"] or 0)
        if "findings" in tables:
            frow = conn.execute(
                "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'pending_review' THEN 1 ELSE 0 END) AS pending"
                " FROM findings WHERE task_id = ? AND status != 'superseded'",
                (task_id,),
            ).fetchone()
            counts["findings_total"] = int(frow["total"] or 0) if frow else 0
            counts["findings_pending_review"] = int(frow["pending"] or 0) if frow else 0
        out["counts"] = counts
        if task_status in ("paused", "stopped"):
            stage = task_status
        elif task_status == "created":
            stage = "idle"
        else:
            active = (
                counts.get("targets_queued", 0) > 0
                or counts.get("targets_assigned", 0) > 0
                or counts.get("targets_scanning", 0) > 0
                or counts.get("intents_open", 0) > 0
                or counts.get("intents_running", 0) > 0
                or counts.get("tickets_open", 0) > 0
                or counts.get("tickets_running", 0) > 0
            )
            if active:
                stage = "working"
            elif counts.get("findings_pending_review", 0) > 0:
                stage = "waiting_review"
            elif task_status == "running":
                stage = "working"
            elif task_status == "incomplete":
                stage = "incomplete"
            elif task_status == "idle":
                stage = "idle"
            else:
                stage = task_status or "idle"
        out["stage"] = stage
        return out
    finally:
        conn.close()


def evaluate_autopilot_controller(
    task_id: str,
    *,
    auto_apply: bool = True,
    db_path: str | Path | None = None,
    stale_seconds: int = 900,
) -> dict[str, Any]:
    """Autopilot 总控评估：回收失联意图 + 进展熵看门狗 + 阶段快照 + 自动收尾入队。"""
    snap = controller_snapshot(task_id, db_path=db_path)
    actions: list[dict[str, Any]] = []
    rec: dict[str, Any] = {"ok": True, "recovered": 0, "blocked": 0, "intent_ids": []}
    if auto_apply and snap.get("task_status") not in ("", "paused", "stopped", "created"):
        rec = recover_stale_intents(task_id, stale_seconds=stale_seconds, db_path=db_path)
        if rec.get("recovered") or rec.get("blocked"):
            actions.append({"kind": "recover_intents", **rec})
    wd: dict[str, Any] = {}
    if snap.get("task_status") not in ("", "missing"):
        try:
            wd = evaluate_autopilot_watchdog(task_id, auto_apply=auto_apply, db_path=db_path)
        except Exception:
            wd = {}
    if auto_apply and snap.get("stage") in ("idle", "incomplete") and snap.get("task_status") in ("idle", "incomplete"):
        eff = enqueue_effect("finalize_task", task_id, {"task_id": task_id}, db_path=db_path)
        if eff.get("ok") and not eff.get("deduped"):
            actions.append({"kind": "finalize_task_enqueued", "effect_id": eff.get("id")})
    return {
        "ok": True,
        "task_id": task_id,
        "stage": snap,
        "recovered_intents": rec,
        "watchdog": wd,
        "actions": actions,
    }
