"""MCP (Model Context Protocol) JSON-RPC 2.0 客户端与动态工具注册管理。

支持两种标准传输模式：
1. `http`：Streamable HTTP / JSON-RPC 2.0 POST（发送 initialize -> tools/list -> tools/call）；
2. `stdio`：本地子进程标准输入输出换行分隔 JSON-RPC 2.0 交互（带超时与进程回收）。
所有服务器配置与已发现工具缓存持久化在 SQLite `mcp_servers` 表，请求头敏感值在公开接口自动脱敏。
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.db.session import DB_PATH

MCP_PROTOCOL_VERSION = "2024-11-05"


def _ensure_mcp_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mcp_servers (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            transport TEXT NOT NULL DEFAULT 'http',
            endpoint TEXT NOT NULL,
            args_json TEXT NOT NULL DEFAULT '[]',
            headers_json TEXT NOT NULL DEFAULT '{}',
            enabled INTEGER NOT NULL DEFAULT 1,
            cached_tools_json TEXT NOT NULL DEFAULT '[]',
            last_status TEXT NOT NULL DEFAULT 'untested',
            last_error TEXT NOT NULL DEFAULT '',
            last_checked_at TEXT,
            created_at TEXT NOT NULL
        )
        """
    )


def _public_server_dto(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    try:
        tools = json.loads(r.get("cached_tools_json") or "[]")
        if not isinstance(tools, list):
            tools = []
    except Exception:
        tools = []
    try:
        args = json.loads(r.get("args_json") or "[]")
        if not isinstance(args, list):
            args = []
    except Exception:
        args = []
    try:
        hdrs = json.loads(r.get("headers_json") or "{}")
        header_keys = sorted(hdrs.keys()) if isinstance(hdrs, dict) else []
    except Exception:
        header_keys = []

    return {
        "id": r["id"],
        "name": r["name"],
        "transport": r["transport"],
        "endpoint": r["endpoint"],
        "args": args,
        "header_keys": header_keys,
        "enabled": bool(r.get("enabled", 1)),
        "tools_count": len(tools),
        "tools": tools,
        "last_status": r.get("last_status") or "untested",
        "last_error": r.get("last_error") or "",
        "last_checked_at": r.get("last_checked_at") or "",
        "created_at": r.get("created_at") or "",
    }


def list_mcp_servers(*, enabled_only: bool = False, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        sql = "SELECT * FROM mcp_servers WHERE enabled = 1 ORDER BY created_at DESC" if enabled_only else "SELECT * FROM mcp_servers ORDER BY created_at DESC"
        rows = conn.execute(sql).fetchall()
        return [_public_server_dto(r) for r in rows]
    finally:
        conn.close()


def create_mcp_server(
    *,
    name: str,
    transport: str,
    endpoint: str,
    args: list[str] | None = None,
    headers: dict[str, str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    nm = (name or "").strip()[:80]
    tp = (transport or "http").strip().lower()
    ep = (endpoint or "").strip()[:500]
    if not nm or not ep:
        return {"ok": False, "error": "MCP 服务名称与端点/命令不能为空"}
    if tp not in ("http", "stdio"):
        return {"ok": False, "error": "transport 必须是 http 或 stdio"}

    sid = f"mcp_{uuid.uuid4().hex[:10]}"
    now_str = datetime.now(timezone.utc).isoformat()
    clean_args = [str(x) for x in (args or []) if str(x).strip()][:20]
    clean_hdrs = {str(k).strip(): str(v).strip() for k, v in (headers or {}).items() if str(k).strip()}

    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        conn.execute(
            """
            INSERT INTO mcp_servers (id, name, transport, endpoint, args_json, headers_json, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (sid, nm, tp, ep, json.dumps(clean_args, ensure_ascii=False), json.dumps(clean_hdrs, ensure_ascii=False), now_str),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (sid,)).fetchone()
        return {"ok": True, "server": _public_server_dto(row)}
    finally:
        conn.close()


def delete_mcp_server(server_id: str, *, db_path: str | Path | None = None) -> bool:
    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_mcp_table(conn)
        cur = conn.execute("DELETE FROM mcp_servers WHERE id = ?", (server_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def _rpc_http_call(endpoint: str, headers: dict[str, str], method: str, params: dict[str, Any] | None = None, timeout: float = 12.0) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex[:8],
        "method": method,
        "params": params or {},
    }
    req_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {})}
    with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
        r = client.post(endpoint, json=payload, headers=req_headers)
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")
        text = r.text.strip()
        # 兼容 SSE data: 包裹的 Streamable HTTP MCP 响应
        if text.startswith("event:") or "data:" in text[:40]:
            for ln in text.splitlines():
                if ln.startswith("data:"):
                    cand = ln[5:].strip()
                    if cand:
                        return json.loads(cand)
        return r.json()


def _rpc_stdio_session(command: str, args: list[str], env_extra: dict[str, str], requests_seq: list[dict[str, Any]], timeout: float = 15.0) -> list[dict[str, Any]]:
    cmd_list = [command, *(args or [])]
    merged_env = {**os.environ, **(env_extra or {})}
    proc = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=merged_env,
    )
    try:
        stdin_payload = "\n".join(json.dumps(req, ensure_ascii=False) for req in requests_seq) + "\n"
        out, err = proc.communicate(input=stdin_payload, timeout=timeout)
        responses: list[dict[str, Any]] = []
        for ln in (out or "").splitlines():
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    responses.append(json.loads(s))
                except Exception:
                    continue
        if not responses and err:
            raise RuntimeError(err.strip()[:240])
        return responses
    finally:
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass


def probe_and_sync_mcp_server(server_id: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    """向 MCP Server 发起标准 initialize + tools/list 握手，刷新可用工具列表与健康状态。"""
    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"ok": False, "error": "MCP 服务不存在"}

    tp = row["transport"]
    ep = row["endpoint"]
    args = json.loads(row["args_json"] or "[]")
    hdrs = json.loads(row["headers_json"] or "{}")
    now_str = datetime.now(timezone.utc).isoformat()

    try:
        init_params = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "riddle-mcp-client", "version": "1.0.0"},
        }
        if tp == "http":
            _rpc_http_call(ep, hdrs, "initialize", init_params)
            tools_resp = _rpc_http_call(ep, hdrs, "tools/list", {})
        else:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            ]
            resps = _rpc_stdio_session(ep, args, hdrs, reqs)
            tools_resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})

        if "error" in tools_resp:
            raise RuntimeError(str(tools_resp["error"])[:240])
        raw_tools = (tools_resp.get("result") or {}).get("tools") or []
        norm_tools = [
            {
                "name": str(t.get("name") or ""),
                "description": str(t.get("description") or "")[:240],
                "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {"type": "object"},
            }
            for t in raw_tools
            if isinstance(t, dict) and t.get("name")
        ][:80]

        conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                """
                UPDATE mcp_servers
                   SET cached_tools_json = ?,
                       last_status = 'online',
                       last_error = '',
                       last_checked_at = ?
                 WHERE id = ?
                """,
                (json.dumps(norm_tools, ensure_ascii=False), now_str, server_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
            return {"ok": True, "server": _public_server_dto(updated)}
        finally:
            conn.close()
    except Exception as exc:
        err_msg = str(exc)[:260]
        conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
        try:
            conn.execute(
                "UPDATE mcp_servers SET last_status = 'error', last_error = ?, last_checked_at = ? WHERE id = ?",
                (err_msg, now_str, server_id),
            )
            conn.commit()
        finally:
            conn.close()
        return {"ok": False, "id": server_id, "error": err_msg}


def call_mcp_tool_sync(
    server_id_or_name: str,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """调用已注册且启用的 MCP Server 上的指定工具（tools/call）。"""
    key = (server_id_or_name or "").strip()
    tname = (tool_name or "").strip()
    if not key or not tname:
        return {"ok": False, "error": "必须指定 server 与 tool_name"}

    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        row = conn.execute(
            "SELECT * FROM mcp_servers WHERE (id = ? OR name = ?) AND enabled = 1 LIMIT 1",
            (key, key),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"ok": False, "error": f"未找到已启用的 MCP 服务 `{key}`"}

    tp = row["transport"]
    ep = row["endpoint"]
    args = json.loads(row["args_json"] or "[]")
    hdrs = json.loads(row["headers_json"] or "{}")

    try:
        call_params = {"name": tname, "arguments": arguments or {}}
        if tp == "http":
            resp = _rpc_http_call(ep, hdrs, "tools/call", call_params, timeout=30.0)
        else:
            init_params = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "riddle-mcp-client", "version": "1.0.0"},
            }
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call_params},
            ]
            resps = _rpc_stdio_session(ep, args, hdrs, reqs, timeout=30.0)
            resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})

        if "error" in resp:
            return {"ok": False, "server": row["name"], "tool": tname, "error": str(resp["error"])[:300]}
        res_obj = resp.get("result") or {}
        content_blocks = res_obj.get("content") or []
        texts = [str(b.get("text") or "") for b in content_blocks if isinstance(b, dict) and b.get("text")]
        body_text = "\n".join(texts) if texts else json.dumps(res_obj, ensure_ascii=False)
        return {
            "ok": not bool(res_obj.get("isError")),
            "server": row["name"],
            "tool": tname,
            "body": body_text[:16_000],
            "raw_result": res_obj,
        }
    except Exception as exc:
        return {"ok": False, "server": row["name"], "tool": tname, "error": f"MCP 工具调用失败: {exc}"}
