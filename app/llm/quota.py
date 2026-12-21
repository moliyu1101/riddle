"""LLM 配额与调用台账：按 provider/model 时间窗限制 token/调用次数，并记录每次调用明细。

- ``llm_call_records``：每次 LLM 调用明细（task/provider/model/tokens/latency/ok/error，SQLite 持久化）；
- ``llm_quotas``：配额策略（provider/model 支持 "" 或 "*" 通配；window_hours + max_tokens + max_calls）；
- ``check_quota`` 在 LLMClient.chat 调每个端点前执行，超配额则跳过该端点（可故障转移到其它端点）。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path(db_path: str | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS llm_call_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    status_code INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_llm_records_provider_model ON llm_call_records(provider, model, created_at);
CREATE INDEX IF NOT EXISTS ix_llm_records_task ON llm_call_records(task_id, created_at);

CREATE TABLE IF NOT EXISTS llm_quotas (
    id TEXT PRIMARY KEY,
    profile TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '*',
    model TEXT NOT NULL DEFAULT '*',
    window_hours REAL NOT NULL DEFAULT 24.0,
    max_tokens INTEGER NOT NULL DEFAULT 0,
    max_calls INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
"""


def _ensure_columns(conn) -> None:
    try:
        qcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(llm_quotas)").fetchall()}
        if "profile" not in qcols:
            conn.execute("ALTER TABLE llm_quotas ADD COLUMN profile TEXT NOT NULL DEFAULT ''")
            conn.commit()
        rcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(llm_call_records)").fetchall()}
        if "profile" not in rcols:
            conn.execute("ALTER TABLE llm_call_records ADD COLUMN profile TEXT NOT NULL DEFAULT ''")
            conn.commit()
    except Exception:
        pass


def _conn(db_path: str | None = None):
    path = _db_path(db_path)
    if not path:
        return None
    try:
        conn = _gateway_connect(path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.executescript(_CREATE_SQL)
        _ensure_columns(conn)
        return conn
    except Exception:
        return None


def record_call(
    task_id: str | None,
    provider: str,
    model: str,
    *,
    protocol: str = "",
    profile: str = "",
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    total_tokens: int = 0,
    latency_ms: int = 0,
    ok: bool = True,
    status_code: int = 0,
    error: str = "",
    db_path: str | None = None,
) -> bool:
    conn = _conn(db_path)
    if conn is None:
        return False
    try:
        conn.execute(
            "INSERT INTO llm_call_records (task_id, provider, model, protocol, profile, prompt_tokens, completion_tokens,"
            " total_tokens, latency_ms, ok, status_code, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                str(task_id or ""), str(provider or "")[:300], str(model or "")[:200], str(protocol or "")[:32],
                str(profile or "")[:120],
                int(prompt_tokens or 0), int(completion_tokens or 0),
                int(total_tokens or 0) or int(prompt_tokens or 0) + int(completion_tokens or 0),
                int(latency_ms or 0), 1 if ok else 0, int(status_code or 0), str(error or "")[:300], _now_iso(),
            ),
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def list_records(
    *,
    task_id: str = "",
    provider: str = "",
    model: str = "",
    profile: str = "",
    limit: int = 50,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    conn = _conn(db_path)
    if conn is None:
        return []
    try:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if provider:
            clauses.append("provider = ?")
            params.append(provider)
        if model:
            clauses.append("model = ?")
            params.append(model)
        if profile:
            clauses.append("LOWER(profile) = ?")
            params.append(profile.strip().lower())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM llm_call_records{where} ORDER BY id DESC LIMIT ?",
            [*params, max(1, min(int(limit or 50), 500))],
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _row_dto(row: Any) -> dict[str, Any]:
    keys = row.keys() if hasattr(row, "keys") else []
    return {
        "id": row["id"], "profile": (row["profile"] if "profile" in keys else "") or "",
        "provider": row["provider"], "model": row["model"],
        "window_hours": float(row["window_hours"] or 0), "max_tokens": int(row["max_tokens"] or 0),
        "max_calls": int(row["max_calls"] or 0), "enabled": bool(row["enabled"]),
        "note": row["note"] or "", "created_at": row["created_at"] or "", "updated_at": row["updated_at"] or "",
    }


def upsert_quota(
    *,
    quota_id: str = "",
    profile: str = "",
    provider: str = "*",
    model: str = "*",
    window_hours: float = 24.0,
    max_tokens: int = 0,
    max_calls: int = 0,
    enabled: bool = True,
    note: str = "",
    db_path: str | None = None,
) -> dict[str, Any]:
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    try:
        qid = str(quota_id or "").strip() or uuid.uuid4().hex[:12]
        prof = str(profile or "").strip()[:120]
        prov = str(provider or "*").strip() or "*"
        mdl = str(model or "*").strip() or "*"
        wh = max(0.1, min(float(window_hours or 24.0), 24 * 365))
        now = _now_iso()
        try:
            mt = max(0, int(max_tokens or 0))
            mc = max(0, int(max_calls or 0))
        except (TypeError, ValueError):
            return {"ok": False, "error": "max_tokens / max_calls 必须为非负整数"}
        existing = conn.execute("SELECT id FROM llm_quotas WHERE id = ?", (qid,)).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO llm_quotas (id, profile, provider, model, window_hours, max_tokens, max_calls, enabled, note, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (qid, prof, prov[:300], mdl[:200], wh, mt, mc, 1 if enabled else 0, str(note or "")[:300], now, now),
            )
        else:
            conn.execute(
                "UPDATE llm_quotas SET profile = ?, provider = ?, model = ?, window_hours = ?, max_tokens = ?, max_calls = ?,"
                " enabled = ?, note = ?, updated_at = ? WHERE id = ?",
                (prof, prov[:300], mdl[:200], wh, mt, mc, 1 if enabled else 0, str(note or "")[:300], now, qid),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM llm_quotas WHERE id = ?", (qid,)).fetchone()
        return {"ok": True, "quota": _row_dto(row)}
    finally:
        conn.close()


def list_quotas(db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _conn(db_path)
    if conn is None:
        return []
    try:
        rows = conn.execute("SELECT * FROM llm_quotas ORDER BY created_at DESC").fetchall()
        return [_row_dto(r) for r in rows]
    finally:
        conn.close()


def delete_quota(quota_id: str, db_path: str | None = None) -> bool:
    conn = _conn(db_path)
    if conn is None:
        return False
    try:
        cur = conn.execute("DELETE FROM llm_quotas WHERE id = ?", (quota_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def _match(quota: dict[str, Any], provider: str, model: str, profile: str = "") -> bool:
    qp = str(quota.get("provider") or "*").strip().lower()
    qm = str(quota.get("model") or "*").strip().lower()
    qprof = str(quota.get("profile") or "").strip().lower()
    p = str(provider or "").strip().lower()
    m = str(model or "").strip().lower()
    prof = str(profile or "").strip().lower()
    ok_p = qp in ("", "*") or p == qp or p.endswith("//" + qp) or p.startswith(qp) or qp in p
    ok_m = qm in ("", "*") or m == qm
    ok_prof = qprof in ("", "*") or (bool(prof) and prof == qprof)
    return ok_p and ok_m and ok_prof


def check_quota(
    provider: str,
    model: str,
    *,
    profile: str = "",
    now: datetime | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """检查 provider/model/通道档案 profile 在窗口内的配额是否允许继续调用。"""
    conn = _conn(db_path)
    if conn is None:
        return {"allowed": True}
    try:
        quotas = [dict(r) for r in conn.execute("SELECT * FROM llm_quotas WHERE enabled = 1").fetchall()]
        matching = [q for q in quotas if _match(q, provider, model, profile)]
        if not matching:
            return {"allowed": True}
        now_dt = now or datetime.now(timezone.utc)
        for q in matching:
            since = (now_dt - timedelta(hours=float(q["window_hours"] or 24.0))).isoformat()
            where_parts = ["created_at >= ?"]
            params: list[Any] = [since]
            if str(q["provider"]) not in ("*", ""):
                where_parts.append("provider = ?")
                params.append(str(q["provider"]))
            if str(q["model"]) not in ("*", ""):
                where_parts.append("model = ?")
                params.append(str(q["model"]))
            qprof = str(q.get("profile") or "").strip().lower()
            if qprof not in ("", "*"):
                where_parts.append("LOWER(profile) = ?")
                params.append(qprof)
            row = conn.execute(
                "SELECT COALESCE(SUM(total_tokens),0) AS tokens, COUNT(*) AS calls, COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END),0) AS errs"
                " FROM llm_call_records WHERE " + " AND ".join(where_parts),
                params,
            ).fetchone()
            used_tokens = int(row["tokens"] or 0)
            calls = int(row["calls"] or 0)
            max_tokens = int(q["max_tokens"] or 0)
            max_calls = int(q["max_calls"] or 0)
            if max_tokens > 0 and used_tokens >= max_tokens:
                return {
                    "allowed": False, "quota_id": q["id"], "profile": q.get("profile") or "",
                    "reason": f"配额 {q['id']}：{q['window_hours']}h 内 token 用量 {used_tokens} 已达上限 {max_tokens}",
                    "used_tokens": used_tokens, "max_tokens": max_tokens, "calls": calls, "max_calls": max_calls,
                }
            if max_calls > 0 and calls >= max_calls:
                return {
                    "allowed": False, "quota_id": q["id"], "profile": q.get("profile") or "",
                    "reason": f"配额 {q['id']}：{q['window_hours']}h 内调用次数 {calls} 已达上限 {max_calls}",
                    "used_tokens": used_tokens, "max_tokens": max_tokens, "calls": calls, "max_calls": max_calls,
                }
        return {"allowed": True, "matched_quotas": len(matching)}
    except Exception:
        return {"allowed": True}
    finally:
        conn.close()


def quota_summary(
    *, provider: str, model: str, profile: str = "", db_path: str | None = None
) -> dict[str, Any]:
    chk = check_quota(provider, model, profile=profile, db_path=db_path)
    return {"provider": provider, "model": model, "profile": profile, **chk}
