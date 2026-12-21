"""内置轻量带外回连验证器与公网中继/SSH 反向隧道托管（OOB Callback & Public Relay）。

核心能力：
1. 生成唯一密码学 Token（`oob_<hex>`）并自动拼接生效的回调基址（支持本机直连、公网反向代理域名、或平台自动托管的 SSH 反向隧道 `ssh -R` 中继）；
2. 平台内置 `/oob/{token}` 只读接收路由，记录真实回连 IP、请求头与 SHA-256 证据摘要；
3. 支持配置并托管公网跳板机 SSH 反向隧道子进程（状态查询、一键启停、回环自检），解决内网/NAT 主机测试公网资产无法直接收包的问题。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.db.session import DB_PATH

_TUNNEL_LOCK = threading.Lock()
_SSH_PROC: subprocess.Popen[str] | None = None
_SSH_STARTED_AT: str = ""
_SSH_LAST_ERROR: str = ""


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
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS oob_relay_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            mode TEXT NOT NULL DEFAULT 'local',
            public_base_url TEXT NOT NULL DEFAULT '',
            ssh_host TEXT NOT NULL DEFAULT '',
            ssh_port INTEGER NOT NULL DEFAULT 22,
            ssh_user TEXT NOT NULL DEFAULT 'root',
            ssh_key_path TEXT NOT NULL DEFAULT '',
            remote_bind_port INTEGER NOT NULL DEFAULT 18899,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_oob_inter_token ON oob_interactions(token)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_oob_inter_task ON oob_interactions(task_id)")


def get_oob_relay_settings(*, db_path: str | Path | None = None) -> dict[str, Any]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_oob_tables(conn)
        row = conn.execute("SELECT * FROM oob_relay_settings WHERE id = 1").fetchone()
    finally:
        conn.close()

    with _TUNNEL_LOCK:
        tunnel_alive = _SSH_PROC is not None and _SSH_PROC.poll() is None
        tunnel_pid = _SSH_PROC.pid if tunnel_alive and _SSH_PROC else None
        last_err = _SSH_LAST_ERROR
        started_at = _SSH_STARTED_AT

    if row is None:
        base = _raw_local_base_url()
        return {
            "mode": "local",
            "public_base_url": "",
            "ssh_host": "",
            "ssh_port": 22,
            "ssh_user": "root",
            "ssh_key_path": "",
            "remote_bind_port": 18899,
            "effective_base_url": base,
            "tunnel_running": tunnel_alive,
            "tunnel_pid": tunnel_pid,
            "tunnel_started_at": started_at,
            "tunnel_last_error": last_err,
        }

    r = dict(row)
    eff = default_oob_base_url(db_path=db_path)
    return {
        "mode": r.get("mode") or "local",
        "public_base_url": r.get("public_base_url") or "",
        "ssh_host": r.get("ssh_host") or "",
        "ssh_port": int(r.get("ssh_port") or 22),
        "ssh_user": r.get("ssh_user") or "root",
        "ssh_key_path": r.get("ssh_key_path") or "",
        "remote_bind_port": int(r.get("remote_bind_port") or 18899),
        "effective_base_url": eff,
        "tunnel_running": tunnel_alive,
        "tunnel_pid": tunnel_pid,
        "tunnel_started_at": started_at,
        "tunnel_last_error": last_err,
    }


def save_oob_relay_settings(
    data: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    cur = get_oob_relay_settings(db_path=db_path)
    mode = str(data.get("mode") if "mode" in data else cur["mode"]).strip().lower()
    if mode not in ("local", "public_url", "ssh_tunnel"):
        mode = "local"
    pub_url = str(data.get("public_base_url") if "public_base_url" in data else cur["public_base_url"]).strip().rstrip("/")
    ssh_host = str(data.get("ssh_host") if "ssh_host" in data else cur["ssh_host"]).strip()
    ssh_port = max(1, min(int(data.get("ssh_port") or cur["ssh_port"] or 22), 65535))
    ssh_user = str(data.get("ssh_user") if "ssh_user" in data else cur["ssh_user"]).strip() or "root"
    ssh_key = str(data.get("ssh_key_path") if "ssh_key_path" in data else cur["ssh_key_path"]).strip()
    rem_port = max(1024, min(int(data.get("remote_bind_port") or cur["remote_bind_port"] or 18899), 65535))
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_oob_tables(conn)
        conn.execute(
            """
            INSERT INTO oob_relay_settings (
                id, mode, public_base_url, ssh_host, ssh_port, ssh_user, ssh_key_path, remote_bind_port, updated_at
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                mode = excluded.mode,
                public_base_url = excluded.public_base_url,
                ssh_host = excluded.ssh_host,
                ssh_port = excluded.ssh_port,
                ssh_user = excluded.ssh_user,
                ssh_key_path = excluded.ssh_key_path,
                remote_bind_port = excluded.remote_bind_port,
                updated_at = excluded.updated_at
            """,
            (mode, pub_url[:300], ssh_host[:160], ssh_port, ssh_user[:64], ssh_key[:300], rem_port, now_iso),
        )
        conn.commit()
    finally:
        conn.close()
    return get_oob_relay_settings(db_path=db_path)


def manage_ssh_oob_tunnel(action: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    """启动或停止托管的 `ssh -N -R` 公网反向回连隧道。"""
    global _SSH_PROC, _SSH_STARTED_AT, _SSH_LAST_ERROR
    cfg = get_oob_relay_settings(db_path=db_path)

    with _TUNNEL_LOCK:
        if action == "stop":
            if _SSH_PROC is not None and _SSH_PROC.poll() is None:
                try:
                    _SSH_PROC.terminate()
                except Exception:
                    pass
            _SSH_PROC = None
            _SSH_STARTED_AT = ""
            return {"ok": True, "tunnel_running": False}

        if _SSH_PROC is not None and _SSH_PROC.poll() is None:
            return {"ok": True, "tunnel_running": True, "pid": _SSH_PROC.pid}

        if not cfg["ssh_host"]:
            return {"ok": False, "error": "请先填写公网中转机 SSH 主机地址"}

        local_port = os.environ.get("RIDDLE_PORT", "18800").strip() or "18800"
        cmd = [
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-N",
            "-p", str(cfg["ssh_port"]),
            "-R", f"0.0.0.0:{cfg['remote_bind_port']}:127.0.0.1:{local_port}",
        ]
        if cfg["ssh_key_path"]:
            cmd.extend(["-i", cfg["ssh_key_path"]])
        cmd.append(f"{cfg['ssh_user']}@{cfg['ssh_host']}")

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            try:
                _out, err = proc.communicate(timeout=1.2)
                _SSH_LAST_ERROR = (err or "SSH 隧道进程立即退出，请检查密钥免密登录与 GatewayPorts 配置").strip()[:240]
                return {"ok": False, "tunnel_running": False, "error": _SSH_LAST_ERROR}
            except subprocess.TimeoutExpired:
                # 1.2s 后仍存活说明 ssh -N 隧道已在后台稳定建立或握手中
                _SSH_PROC = proc
                _SSH_STARTED_AT = datetime.now(timezone.utc).isoformat()
                _SSH_LAST_ERROR = ""
                return {"ok": True, "tunnel_running": True, "pid": proc.pid}
        except Exception as exc:
            _SSH_LAST_ERROR = str(exc)[:240]
            return {"ok": False, "tunnel_running": False, "error": _SSH_LAST_ERROR}


def _raw_local_base_url() -> str:
    env_url = os.environ.get("RIDDLE_OOB_BASE_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    port = os.environ.get("RIDDLE_PORT", "8000").strip() or "8000"
    return f"http://127.0.0.1:{port}"


def default_oob_base_url(*, db_path: str | Path | None = None) -> str:
    try:
        conn = _gateway_connect(str(db_path or DB_PATH), timeout=3.0)
        conn.row_factory = sqlite3.Row
        try:
            _ensure_oob_tables(conn)
            row = conn.execute("SELECT * FROM oob_relay_settings WHERE id = 1").fetchone()
        finally:
            conn.close()
        if row is not None:
            mode = str(row["mode"] or "local")
            pub = str(row["public_base_url"] or "").strip().rstrip("/")
            if mode == "public_url" and pub:
                return pub
            if mode == "ssh_tunnel":
                if pub:
                    return pub
                host = str(row["ssh_host"] or "").strip()
                rport = int(row["remote_bind_port"] or 18899)
                if host:
                    return f"http://{host}:{rport}"
    except Exception:
        pass
    return _raw_local_base_url()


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

    conn = _gateway_connect(target_db, timeout=5.0)
    try:
        _ensure_oob_tables(conn)
        conn.execute(
            "INSERT INTO oob_tokens (token, task_id, label, created_at) VALUES (?, ?, ?, ?)",
            (tok, (task_id or "").strip(), (label or "").strip()[:160], now_str),
        )
        conn.commit()
    finally:
        conn.close()

    eff_base = (base_url or default_oob_base_url(db_path=db_path)).rstrip("/")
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

    conn = _gateway_connect(target_db, timeout=5.0)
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
    conn = _gateway_connect(target_db, timeout=5.0)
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

    base = default_oob_base_url(db_path=db_path).rstrip("/")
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


def self_test_oob_callback(*, db_path: str | Path | None = None) -> dict[str, Any]:
    """一键自检当前生效的 OOB 回连地址是否可从外部/本机闭环命中并落库。"""
    gen = generate_oob_token(label="relay_self_test", db_path=db_path)
    cb_url = gen["callback_url"]
    try:
        with httpx.Client(timeout=8.0, verify=False, follow_redirects=True) as client:
            r = client.get(cb_url)
        chk = check_oob_interactions(gen["token"], db_path=db_path)
        return {
            "ok": bool(chk.get("hit")),
            "callback_url": cb_url,
            "http_status": r.status_code,
            "hit_recorded": bool(chk.get("hit")),
        }
    except Exception as exc:
        return {"ok": False, "callback_url": cb_url, "error": str(exc)[:240]}
