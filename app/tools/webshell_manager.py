"""Webshell 台账与受控执行（红队能力）：注册 / 列表 / 连通性测试 / 命令执行（confirm 门控）。

- 口令经凭据保险库认证加密落库，列表与返回值永不回显明文；
- 测试/执行记录状态码、响应 sha256 与输出预览到台账；
- 命令执行必须显式 confirm=True（对应 ask 层人工确认语义）。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx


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
CREATE TABLE IF NOT EXISTS webshell_ledger (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'php',
    method TEXT NOT NULL DEFAULT 'POST',
    param_name TEXT NOT NULL DEFAULT 'cmd',
    password_param TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    extra_params TEXT NOT NULL DEFAULT '{}',
    headers TEXT NOT NULL DEFAULT '{}',
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'untested',
    last_test_at TEXT NOT NULL DEFAULT '',
    last_output_preview TEXT NOT NULL DEFAULT '',
    last_response_sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
)
"""


def _conn(db_path: str | None = None):
    path = _db_path(db_path)
    if not path:
        return None
    try:
        conn = _gateway_connect(path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_SQL)
        return conn
    except Exception:
        return None


def _row_to_dto(row: Any) -> dict[str, Any]:
    try:
        extra = json.loads(row["extra_params"] or "{}")
    except Exception:
        extra = {}
    try:
        headers = json.loads(row["headers"] or "{}")
    except Exception:
        headers = {}
    return {
        "id": row["id"], "task_id": row["task_id"] or "", "url": row["url"], "kind": row["kind"],
        "method": row["method"], "param_name": row["param_name"],
        "password_param": row["password_param"] or "",
        "password_set": bool(row["password_enc"]),
        "extra_params": extra, "headers": headers, "note": row["note"] or "",
        "status": row["status"] or "untested", "last_test_at": row["last_test_at"] or "",
        "last_output_preview": row["last_output_preview"] or "",
        "last_response_sha256": row["last_response_sha256"] or "",
        "created_at": row["created_at"] or "", "updated_at": row["updated_at"] or "",
    }


def register_webshell(
    url: str,
    *,
    task_id: str = "",
    kind: str = "php",
    method: str = "POST",
    param_name: str = "cmd",
    password: str = "",
    password_param: str = "",
    extra_params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    note: str = "",
    db_path: str | None = None,
) -> dict[str, Any]:
    u = str(url or "").strip()
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "error": "url 必须是合法的 http(s) 地址"}
    pname = str(param_name or "cmd").strip()[:32] or "cmd"
    meth = str(method or "POST").strip().upper()
    if meth not in ("GET", "POST"):
        return {"ok": False, "error": "method 仅支持 GET / POST"}
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    password_enc = ""
    if password:
        try:
            from app.vault import encrypt_secret_payload

            password_enc = encrypt_secret_payload({"password": str(password)})
        except Exception as exc:  # noqa: BLE001
            conn.close()
            return {"ok": False, "error": f"口令加密失败: {exc}"}
    ws_id = uuid.uuid4().hex[:16]
    now = _now_iso()
    try:
        conn.execute(
            "INSERT INTO webshell_ledger (id, task_id, url, kind, method, param_name, password_param, password_enc,"
            " extra_params, headers, note, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untested', ?, ?)",
            (
                ws_id, str(task_id or ""), u[:1000], str(kind or "php")[:16], meth, pname,
                str(password_param or "").strip()[:32], password_enc,
                json.dumps(extra_params or {}, ensure_ascii=False), json.dumps(headers or {}, ensure_ascii=False),
                str(note or "")[:300], now, now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM webshell_ledger WHERE id = ?", (ws_id,)).fetchone()
        return {"ok": True, "webshell": _row_to_dto(row)}
    finally:
        conn.close()


def list_webshells(*, task_id: str = "", limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _conn(db_path)
    if conn is None:
        return []
    try:
        if task_id:
            rows = conn.execute(
                "SELECT * FROM webshell_ledger WHERE task_id = ? ORDER BY created_at DESC LIMIT ?",
                (task_id, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM webshell_ledger ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit or 50), 200)),),
            ).fetchall()
        return [_row_to_dto(r) for r in rows]
    finally:
        conn.close()


def delete_webshell(ws_id: str, db_path: str | None = None) -> bool:
    conn = _conn(db_path)
    if conn is None:
        return False
    try:
        cur = conn.execute("DELETE FROM webshell_ledger WHERE id = ?", (ws_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def _load_row(ws_id: str, db_path: str | None = None):
    conn = _conn(db_path)
    if conn is None:
        return None
    try:
        return conn.execute("SELECT * FROM webshell_ledger WHERE id = ?", (ws_id,)).fetchone()
    finally:
        conn.close()


def _update_ledger(ws_id: str, *, status: str, text: str, db_path: str | None = None, mark_test: bool = False) -> None:
    conn = _conn(db_path)
    if conn is None:
        return
    now = _now_iso()
    sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest() if text else ""
    try:
        if mark_test:
            conn.execute(
                "UPDATE webshell_ledger SET status = ?, last_test_at = ?, last_output_preview = ?,"
                " last_response_sha256 = ?, updated_at = ? WHERE id = ?",
                (status, now, text[:400], sha, now, ws_id),
            )
        else:
            conn.execute(
                "UPDATE webshell_ledger SET last_output_preview = ?, last_response_sha256 = ?, updated_at = ? WHERE id = ?",
                (text[:400], sha, now, ws_id),
            )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _send_command(row: Any, command: str, timeout: float = 10.0) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    try:
        extra = json.loads(row["extra_params"] or "{}")
        if isinstance(extra, dict):
            payload.update(extra)
    except Exception:
        pass
    payload[str(row["param_name"] or "cmd")] = command
    pw_param = str(row["password_param"] or "").strip()
    enc = str(row["password_enc"] or "").strip()
    if pw_param and enc:
        try:
            from app.vault import decrypt_secret_payload

            secret = decrypt_secret_payload(enc)
            payload[pw_param] = str(secret.get("password") or "")
        except Exception:
            pass
    try:
        headers = json.loads(row["headers"] or "{}")
        if not isinstance(headers, dict):
            headers = {}
    except Exception:
        headers = {}
    try:
        from app.tools.opsec import resolve_default_ua

        if not any(str(k).lower() == "user-agent" for k in headers):
            headers["User-Agent"] = resolve_default_ua(None)
    except Exception:
        pass
    method = str(row["method"] or "POST").upper()
    url = str(row["url"])
    cfg = httpx.Client(verify=False, timeout=timeout, follow_redirects=True, trust_env=False)
    try:
        if method == "GET":
            resp = cfg.get(url, params=payload, headers=headers)
        else:
            resp = cfg.post(url, data=payload, headers=headers)
        text = resp.text or ""
        return {"ok": True, "status_code": resp.status_code, "text": text, "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status_code": 0, "text": "", "sha256": "", "error": str(exc)[:240]}
    finally:
        cfg.close()


def test_webshell(ws_id: str, *, timeout: float = 8.0, db_path: str | None = None) -> dict[str, Any]:
    """用随机标记做一次无害连通性验证（echo <marker>）。"""
    row = _load_row(ws_id, db_path)
    if row is None:
        return {"ok": False, "error": "webshell 不存在"}
    marker = f"riddle_ok_{secrets.token_hex(4)}"
    res = _send_command(row, f"echo {marker}", timeout=timeout)
    if not res.get("ok"):
        _update_ledger(ws_id, status="fail", text=str(res.get("error") or ""), db_path=db_path, mark_test=True)
        return {"ok": False, "status_code": res.get("status_code", 0), "error": res.get("error"), "webshell_id": ws_id}
    text = res["text"]
    matched = marker in text
    _update_ledger(ws_id, status="ok" if matched else "fail", text=text, db_path=db_path, mark_test=True)
    return {
        "ok": True, "webshell_id": ws_id, "status_code": res["status_code"],
        "marker_matched": matched, "status": "ok" if matched else "fail",
        "response_sha256": res["sha256"], "evidence": text[:400],
    }


def exec_webshell_command(
    ws_id: str, command: str, *, confirm: bool = False, timeout: float = 10.0, db_path: str | None = None
) -> dict[str, Any]:
    """向台账中的 webshell 下发单条命令并回读输出（必须 confirm=True）。"""
    cmd = str(command or "").strip()
    if not cmd:
        return {"ok": False, "error": "command 不能为空"}
    if not confirm:
        return {"ok": False, "approval_required": True, "error": "Webshell 命令执行属于主动操作，必须显式 confirm=true 确认后执行"}
    row = _load_row(ws_id, db_path)
    if row is None:
        return {"ok": False, "error": "webshell 不存在"}
    res = _send_command(row, cmd, timeout=timeout)
    if not res.get("ok"):
        return {"ok": False, "webshell_id": ws_id, "status_code": res.get("status_code", 0), "error": res.get("error")}
    text = res["text"]
    _update_ledger(ws_id, status=str(row["status"] or "untested"), text=text, db_path=db_path)
    return {
        "ok": True, "webshell_id": ws_id, "command": cmd, "status_code": res["status_code"],
        "output": text[:4000], "output_sha256": res["sha256"],
    }
