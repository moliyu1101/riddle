"""内置轻量带外回连验证器（OOB Callback Verifier）。

用于对无回显 SSRF、Webhook 外发、盲 XXE 等场景提供 100% 确定性的机械回连取证：
1. 为任务/Worker 生成具备密码学随机性的唯一关联 Token（oob_<hex>）及 HTTP 回调地址；
2. 平台内置 `/oob/{token}` 只读接收路由（仅记录来源 IP、方法、路径、脱敏头与时间戳并返回固定无害 JSON，不托管任何可执行载荷）；
3. Worker 调用 `oob_check` 查询真实回连命中记录并自动记入 `ToolOutputLedger`，彻底消除盲测误报与幻觉。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH


def _ensure_oob_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS oob_tokens (
            token TEXT PRIMARY KEY,
            task_id TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS oob_interactions (
            id TEXT PRIMARY KEY,
            token TEXT NOT NULL,
            task_id TEXT NOT NULL DEFAULT '',
            protocol TEXT NOT NULL DEFAULT 'http',
            remote_ip TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL DEFAULT 'GET',
            path TEXT NOT NULL DEFAULT '',
            headers_json TEXT NOT NULL DEFAULT '{}',
            body_preview TEXT NOT NULL DEFAULT '',
            proof_sha256 TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_oob_inter_token ON oob_interactions(token)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_oob_inter_task ON oob_interactions(task_id)")


def default_oob_base_url() -> str:
    env_url = os.environ.get("RIDDLE_OOB_BASE_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    port = os.environ.get("RIDDLE_PORT", "8000").strip() or "8000"
    return f"http://127.0.0.1:{port}"


def generate_oob_token(
    *,
    task_id: str = "",
    label: str = "",
    base_url: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """创建一条新的带外回连验证 Token 并返回对应的回调 URL。"""
    tok = f"oob_{secrets.token_hex(10)}"
    now_str = datetime.now(timezone.utc).isoformat()
    target_db = str(db_path or DB_PATH)

    conn = sqlite3.connect(target_db, timeout=5.0)
    try:
        _ensure_oob_tables(conn)
        conn.execute(
            "INSERT INTO oob_tokens (token, task_id, label, created_at) VALUES (?, ?, ?, ?)",
            (tok, (task_id or "").strip(), (label or "").strip()[:160], now_str),
        )
        conn.commit()
    finally:
        conn.close()

    eff_base = (base_url or default_oob_base_url()).rstrip("/")
    cb_url = f"{eff_base}/oob/{tok}"
    return {
        "ok": True,
        "token": tok,
        "task_id": task_id,
        "label": label,
        "callback_url": cb_url,
        "created_at": now_str,
        "guidance": f"请将 `{cb_url}` 作为只读回连探测目标发送，随后调用 `oob_check(token='{tok}')` 核验真实带外回连记录。",
    }


def record_oob_interaction(
    token: str,
    *,
    protocol: str = "http",
    remote_ip: str = "",
    method: str = "GET",
    path: str = "",
    headers: dict[str, str] | None = None,
    body_preview: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """记录一次真实到达的 OOB 回调请求（仅对已注册的合法 token 落库，防止任意垃圾灌库）。"""
    clean_tok = (token or "").strip()
    if not clean_tok.startswith("oob_"):
        return None

    target_db = str(db_path or DB_PATH)
    now_str = datetime.now(timezone.utc).isoformat()
    safe_hdrs = {
        str(k)[:60]: str(v)[:200]
        for k, v in (headers or {}).items()
        if str(k).lower() not in {"cookie", "authorization"}
    }
    preview = (body_preview or "")[:500]
    proof_raw = f"{clean_tok}|{protocol}|{remote_ip}|{method}|{path}|{now_str}"
    proof_sha = hashlib.sha256(proof_raw.encode("utf-8")).hexdigest()

    conn = sqlite3.connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_oob_tables(conn)
        tok_row = conn.execute("SELECT task_id, label FROM oob_tokens WHERE token = ?", (clean_tok,)).fetchone()
        if tok_row is None:
            return None
        hit_id = uuid.uuid4().hex
        conn.execute(
            """
            INSERT INTO oob_interactions (
                id, token, task_id, protocol, remote_ip, method, path,
                headers_json, body_preview, proof_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                hit_id,
                clean_tok,
                tok_row["task_id"] or "",
                protocol[:16],
                (remote_ip or "")[:64],
                (method or "GET").upper()[:12],
                (path or "")[:300],
                json.dumps(safe_hdrs, ensure_ascii=False),
                preview,
                proof_sha,
                now_str,
            ),
        )
        conn.commit()
        return {
            "id": hit_id,
            "token": clean_tok,
            "task_id": tok_row["task_id"] or "",
            "remote_ip": remote_ip,
            "method": method.upper(),
            "path": path,
            "proof_sha256": proof_sha,
            "created_at": now_str,
        }
    finally:
        conn.close()


def check_oob_interactions(
    token: str = "",
    *,
    task_id: str = "",
    limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """查询指定 token 或整个任务的带外回连验证记录。"""
    target_db = str(db_path or DB_PATH)
    clean_tok = (token or "").strip()
    conn = sqlite3.connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_oob_tables(conn)
        if clean_tok:
            rows = conn.execute(
                "SELECT * FROM oob_interactions WHERE token = ? ORDER BY created_at DESC LIMIT ?",
                (clean_tok, max(1, min(limit, 200))),
            ).fetchall()
        elif task_id:
            rows = conn.execute(
                "SELECT * FROM oob_interactions WHERE task_id = ? ORDER BY created_at DESC LIMIT ?",
                (task_id, max(1, min(limit, 200))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM oob_interactions ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()

        tokens_rows = (
            conn.execute(
                "SELECT * FROM oob_tokens WHERE task_id = ? ORDER BY created_at DESC LIMIT 50",
                (task_id,),
            ).fetchall()
            if task_id
            else conn.execute("SELECT * FROM oob_tokens ORDER BY created_at DESC LIMIT 50").fetchall()
        )
    finally:
        conn.close()

    interactions = []
    for r in rows:
        try:
            hdrs = json.loads(r["headers_json"] or "{}")
        except Exception:
            hdrs = {}
        interactions.append({
            "id": r["id"],
            "token": r["token"],
            "task_id": r["task_id"],
            "protocol": r["protocol"],
            "remote_ip": r["remote_ip"],
            "method": r["method"],
            "path": r["path"],
            "headers": hdrs,
            "body_preview": r["body_preview"],
            "proof_sha256": r["proof_sha256"],
            "created_at": r["created_at"],
        })

    base = default_oob_base_url().rstrip("/")
    tokens_out = [
        {
            "token": tr["token"],
            "task_id": tr["task_id"],
            "label": tr["label"],
            "callback_url": f"{base}/oob/{tr['token']}",
            "created_at": tr["created_at"],
        }
        for tr in tokens_rows
    ]

    summary_lines = [
        f"OOB_PROOF token={it['token']} remote={it['remote_ip']} {it['method']} {it['path']} sha256={it['proof_sha256']}"
        for it in interactions[:10]
    ]
    return {
        "ok": True,
        "hit": len(interactions) > 0,
        "interaction_count": len(interactions),
        "interactions": interactions,
        "tokens": tokens_out,
        "body": "\n".join(summary_lines) if summary_lines else "NO_OOB_INTERACTION",
    }
