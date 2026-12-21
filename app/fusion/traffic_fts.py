"""实证流量库全文检索：SQLite FTS5 trigram 索引 + LIKE 兜底。

- ``ensure_fts`` 为 ``fusion_traffic`` 建立外部内容 FTS5 虚拟表（优先 trigram
  分词以支持中文/URL 子串）及 INSERT/UPDATE/DELETE 同步触发器；首次建立时自动
  rebuild 回填历史流量。
- ``search_traffic`` 支持多 token AND 查询、任务过滤与命中片段 ``snippet``；
  当 FTS5 不可用、查询 token 少于 3 字符或 MATCH 语法异常时自动回退 LIKE。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

_FTS_SQL = """
CREATE VIRTUAL TABLE {name} USING fts5(
    url, request_head, response_head, body, notes,
    content='fusion_traffic', content_rowid='rowid', tokenize='{tokenizer}'
);
CREATE TRIGGER IF NOT EXISTS fusion_traffic_fts_ai AFTER INSERT ON fusion_traffic BEGIN
    INSERT INTO fusion_traffic_fts(rowid, url, request_head, response_head, body, notes)
    VALUES (new.rowid, new.url, new.request_head, new.response_head, coalesce(new.body, ''), coalesce(new.notes, ''));
END;
CREATE TRIGGER IF NOT EXISTS fusion_traffic_fts_ad AFTER DELETE ON fusion_traffic BEGIN
    INSERT INTO fusion_traffic_fts(fusion_traffic_fts, rowid, url, request_head, response_head, body, notes)
    VALUES ('delete', old.rowid, old.url, old.request_head, old.response_head, coalesce(old.body, ''), coalesce(old.notes, ''));
END;
CREATE TRIGGER IF NOT EXISTS fusion_traffic_fts_au AFTER UPDATE ON fusion_traffic BEGIN
    INSERT INTO fusion_traffic_fts(fusion_traffic_fts, rowid, url, request_head, response_head, body, notes)
    VALUES ('delete', old.rowid, old.url, old.request_head, old.response_head, coalesce(old.body, ''), coalesce(old.notes, ''));
    INSERT INTO fusion_traffic_fts(rowid, url, request_head, response_head, body, notes)
    VALUES (new.rowid, new.url, new.request_head, new.response_head, coalesce(new.body, ''), coalesce(new.notes, ''));
END;
CREATE TABLE IF NOT EXISTS fusion_fts_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
"""

_REQUIRED_COLUMNS = frozenset({"url", "request_head", "response_head", "body", "notes"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path(db_path: str | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.fusion import traffic_ledger

        p = str(getattr(traffic_ledger, "DB_PATH", "") or "")
        if p:
            return p
    except Exception:
        pass
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


def _connect(db_path: str | None = None) -> sqlite3.Connection | None:
    path = _db_path(db_path)
    if not path or not os.path.exists(path):
        return None
    try:
        conn = _gateway_connect(path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception:
        return None


def _ensure_fts_conn(conn: sqlite3.Connection) -> dict[str, Any]:
    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')").fetchall()
    }
    if "fusion_traffic" not in tables:
        return {"ok": False, "error": "fusion_traffic 表不存在"}
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(fusion_traffic)").fetchall()}
    missing = _REQUIRED_COLUMNS - cols
    if missing:
        return {"ok": False, "error": f"fusion_traffic 缺少列：{','.join(sorted(missing))}"}

    tokenizer = "trigram"
    escaped_fts = "fusion_traffic_fts" in tables
    if escaped_fts:
        try:
            row = conn.execute("SELECT value FROM fusion_fts_meta WHERE key = 'tokenizer'").fetchone()
            if row is not None and str(row[0]):
                tokenizer = str(row[0])
        except Exception:
            pass
    else:
        created = False
        for tok in ("trigram", "unicode61"):
            try:
                conn.executescript(_FTS_SQL.format(name="fusion_traffic_fts", tokenizer=tok))
                tokenizer = tok
                created = True
                break
            except sqlite3.Error:
                try:
                    conn.execute("DROP TABLE IF EXISTS fusion_traffic_fts")
                except sqlite3.Error:
                    pass
        if not created:
            return {"ok": False, "error": "FTS5 不可用"}
        conn.execute(
            "INSERT OR REPLACE INTO fusion_fts_meta (key, value) VALUES ('tokenizer', ?)",
            (tokenizer,),
        )
        conn.execute("INSERT INTO fusion_traffic_fts(fusion_traffic_fts) VALUES('rebuild')")
        conn.execute(
            "INSERT OR REPLACE INTO fusion_fts_meta (key, value) VALUES ('rebuilt_at', ?)",
            (_now_iso(),),
        )
        conn.commit()
        rebuilt = True
    if escaped_fts:
        rebuilt = False
        try:
            meta = conn.execute("SELECT value FROM fusion_fts_meta WHERE key = 'rebuilt_at'").fetchone()
            if meta is None:
                conn.execute("INSERT INTO fusion_traffic_fts(fusion_traffic_fts) VALUES('rebuild')")
                conn.execute(
                    "INSERT OR REPLACE INTO fusion_fts_meta (key, value) VALUES ('rebuilt_at', ?)",
                    (_now_iso(),),
                )
                conn.commit()
                rebuilt = True
        except sqlite3.Error:
            pass
    return {"ok": True, "tokenizer": tokenizer, "rebuilt": rebuilt}


def ensure_fts(db_path: str | None = None) -> dict[str, Any]:
    """确保流量 FTS5 索引与同步触发器存在；首次创建时回填全量历史流量。"""
    conn = _connect(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    try:
        return _ensure_fts_conn(conn)
    except Exception as exc:
        return {"ok": False, "error": f"FTS 初始化失败：{type(exc).__name__}"}
    finally:
        conn.close()


def _build_fts_query(tokens: list[str]) -> str:
    parts = []
    for tok in tokens:
        safe = tok.replace('"', '""')
        parts.append(f'"{safe}"')
    return " AND ".join(parts)


def _make_snippet(row: dict[str, Any], tokens: list[str], width: int = 180) -> str:
    hay = "\n".join(
        str(row.get(key) or "") for key in ("url", "body", "notes", "request_head", "response_head")
    )
    low = hay.lower()
    pos = -1
    matched = ""
    for tok in tokens:
        p = low.find(tok.lower())
        if p >= 0 and (pos < 0 or p < pos):
            pos = p
            matched = tok
    if pos < 0:
        return hay[:width].replace("\n", " ")
    start = max(0, pos - width // 3)
    end = min(len(hay), pos + len(matched) + width // 2)
    frag = hay[start:end].replace("\n", " ")
    rel = pos - start
    rel = max(0, min(rel, len(frag)))
    return frag[:rel] + "[" + frag[rel : rel + len(matched)] + "]" + frag[rel + len(matched) :]


def _to_item(row: sqlite3.Row | dict[str, Any], tokens: list[str]) -> dict[str, Any]:
    d = dict(row)
    return {
        "id": str(d.get("id") or ""),
        "task_id": str(d.get("task_id") or ""),
        "finding_id": str(d.get("finding_id") or ""),
        "role": str(d.get("role") or ""),
        "method": str(d.get("method") or ""),
        "url": str(d.get("url") or ""),
        "status_code": int(d.get("status_code") or 0),
        "request_head": str(d.get("request_head") or "")[:400],
        "response_head": str(d.get("response_head") or "")[:400],
        "body": str(d.get("body") or "")[:800],
        "notes": str(d.get("notes") or "")[:400],
        "body_sha256": str(d.get("body_sha256") or ""),
        "body_blob_sha": str(d.get("body_blob_sha") or ""),
        "created_at": str(d.get("created_at") or ""),
        "snippet": _make_snippet(d, tokens),
    }


def _search_like(
    conn: sqlite3.Connection, tokens: list[str], task_id: str, limit: int
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    for tok in tokens:
        esc = tok.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pat = f"%{esc}%"
        clauses.append(
            "(url LIKE ? ESCAPE '\\' OR request_head LIKE ? ESCAPE '\\' OR response_head LIKE ? ESCAPE '\\'"
            " OR body LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\')"
        )
        params.extend([pat] * 5)
    where = " AND ".join(clauses) if clauses else "1=1"
    if task_id:
        where += " AND task_id = ?"
        params.append(task_id)
    total = int(conn.execute(f"SELECT COUNT(*) FROM fusion_traffic WHERE {where}", params).fetchone()[0] or 0)
    rows = conn.execute(
        f"SELECT * FROM fusion_traffic WHERE {where} ORDER BY created_at DESC LIMIT ?",
        [*params, limit],
    ).fetchall()
    return {
        "ok": True,
        "engine": "like_fallback",
        "total": total,
        "items": [_to_item(r, tokens) for r in rows],
    }


def search_traffic(
    query: str,
    *,
    task_id: str = "",
    limit: int = 50,
    db_path: str | None = None,
) -> dict[str, Any]:
    """全文检索实证流量库。返回 {ok, engine, total, items, query}。"""
    q = str(query or "").strip()
    if not q:
        return {"ok": True, "engine": "empty", "total": 0, "items": [], "query": ""}
    try:
        lim = max(1, min(int(limit or 50), 200))
    except (TypeError, ValueError):
        lim = 50
    tokens = [t for t in q.split() if t][:8]
    conn = _connect(db_path)
    if conn is None:
        return {"ok": False, "engine": "none", "total": 0, "items": [], "query": q, "error": "数据库不可用"}
    try:
        fts_state = _ensure_fts_conn(conn)
        if fts_state.get("ok") and all(len(t) >= 3 for t in tokens):
            try:
                fts_query = _build_fts_query(tokens)
                where = "fusion_traffic_fts MATCH ?"
                params: list[Any] = [fts_query]
                if task_id:
                    where += " AND t.task_id = ?"
                    params.append(task_id)
                base = (
                    "FROM fusion_traffic_fts JOIN fusion_traffic t ON t.rowid = fusion_traffic_fts.rowid"
                    f" WHERE {where}"
                )
                total = int(conn.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0] or 0)
                rows = conn.execute(
                    f"SELECT t.* {base} ORDER BY bm25(fusion_traffic_fts) LIMIT ?",
                    [*params, lim],
                ).fetchall()
                return {
                    "ok": True,
                    "engine": f"fts5_{fts_state.get('tokenizer', 'trigram')}",
                    "total": total,
                    "items": [_to_item(r, tokens) for r in rows],
                    "query": q,
                }
            except sqlite3.Error:
                pass
        res = _search_like(conn, tokens, task_id, lim)
        res["query"] = q
        return res
    except Exception as exc:
        return {"ok": False, "engine": "none", "total": 0, "items": [], "query": q,
                "error": f"检索失败：{type(exc).__name__}"}
    finally:
        conn.close()
