"""MCP (Model Context Protocol) JSON-RPC 2.0 多传输客户端、预设目录与动态工具同步。

支持三种标准传输模式：
1. `http`：Streamable HTTP / JSON-RPC 2.0 POST（发送 initialize -> tools/list -> tools/call）；
2. `sse`：Server-Sent Events 会话传输（兼容 Burp Suite MCP 等标准 `/sse` 端点：建立 SSE 读取 `endpoint` 事件后 POST JSON-RPC）；
3. `stdio`：本地子进程标准输入输出换行分隔 JSON-RPC 2.0 交互（支持注入自定义 `env` 环境变量，带超时与进程回收）。
内置 10 项常用外接 MCP 预设模板，支持连通延迟统计与远端工具描述 SHA-256 指纹突变检测。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import json
import os
import sqlite3
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

from app.db.session import DB_PATH

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_PRESETS: list[dict[str, Any]] = [
    {
        "id": "playwright",
        "name": "playwright",
        "title": "Playwright 浏览器自动化",
        "description": "真实无头浏览器渲染、DOM 交互、表单填充与网络捕获。",
        "transport": "stdio",
        "endpoint": "npx",
        "args": ["-y", "@playwright/mcp@latest", "--headless"],
        "env_keys": [],
        "requires": "需安装 Node.js >= 18",
    },
    {
        "id": "chrome_devtools",
        "name": "chrome-devtools",
        "title": "Chrome DevTools 协议桥",
        "description": "通过 CDP 检查页面网络栈、JS 控制台、Storage 与前端运行时状态。",
        "transport": "stdio",
        "endpoint": "npx",
        "args": ["-y", "chrome-devtools-mcp@latest", "--headless"],
        "env_keys": [],
        "requires": "需本机安装 Chrome 或 Chromium",
    },
    {
        "id": "burp_suite",
        "name": "burp-mcp",
        "title": "Burp Suite MCP 扩展",
        "description": "连接本地 Burp Suite 官方 MCP 插件，读取代理历史、Repeater 重放与扫描器结果。",
        "transport": "sse",
        "endpoint": "http://127.0.0.1:9876/sse",
        "args": [],
        "env_keys": [],
        "requires": "需在 Burp 开启 MCP Server 扩展（默认监听 127.0.0.1:9876）",
    },
    {
        "id": "fetch_markdown",
        "name": "fetch",
        "title": "Fetch 网页文档抓取",
        "description": "抓取外部 API 文档或技术手册并转换为整洁 Markdown 供智能体研读。",
        "transport": "stdio",
        "endpoint": "uvx",
        "args": ["mcp-server-fetch"],
        "env_keys": [],
        "requires": "需安装 uv (`pip install uv`)",
    },
    {
        "id": "filesystem_sandbox",
        "name": "filesystem",
        "title": "受控目录文件访问",
        "description": "向智能体挂载指定本地测试样本或源码目录的标准化读写检索能力。",
        "transport": "stdio",
        "endpoint": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "./data"],
        "env_keys": [],
        "requires": "需 Node.js >= 18；末尾参数可改为目标样本目录",
    },
    {
        "id": "sequential_thinking",
        "name": "sequential-thinking",
        "title": "Sequential Thinking 分步推演",
        "description": "提供可回溯、可分支的多步复杂攻击链推理草稿板。",
        "transport": "stdio",
        "endpoint": "npx",
        "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
        "env_keys": [],
        "requires": "需 Node.js >= 18",
    },
    {
        "id": "git_audit",
        "name": "git-repo",
        "title": "Git 仓库提交历史审计",
        "description": "检索本地源码仓库的 commit log、历史 diff 与敏感配置变更记录。",
        "transport": "stdio",
        "endpoint": "uvx",
        "args": ["mcp-server-git"],
        "env_keys": [],
        "requires": "需安装 uv 与 git",
    },
    {
        "id": "sqlite_inspector",
        "name": "sqlite-inspector",
        "title": "SQLite 结构与取证查询",
        "description": "对解包提取出的客户端或固件本地 SQLite 数据库文件执行表结构分析与查询。",
        "transport": "stdio",
        "endpoint": "uvx",
        "args": ["mcp-server-sqlite", "--db-path", "./data/sample.db"],
        "env_keys": [],
        "requires": "需安装 uv",
    },
    {
        "id": "context7_docs",
        "name": "context7",
        "title": "Context7 组件文档检索",
        "description": "实时查询主流开源框架各版本官方 API 与配置规范，辅助白盒与 PoC 编写。",
        "transport": "stdio",
        "endpoint": "npx",
        "args": ["-y", "@upstash/context7-mcp"],
        "env_keys": [],
        "requires": "需 Node.js >= 18",
    },
    {
        "id": "remote_http_bridge",
        "name": "sec-tool-bridge",
        "title": "远程安全工具桥 (Streamable HTTP)",
        "description": "连接团队内部部署的集中化扫描/逆向工具网关（如 Ghidra / Nuclei / Nmap MCP 服务）。",
        "transport": "http",
        "endpoint": "http://127.0.0.1:9000/mcp",
        "args": [],
        "env_keys": ["BRIDGE_API_KEY"],
        "requires": "需远程或本地 HTTP MCP 服务端在线",
    },
    {
        "id": "quake",
        "name": "quake-mcp",
        "title": "Quake 空间测绘 MCP",
        "description": "通过 Quake MCP 服务检索资产指纹、端口服务与证书数据。",
        "transport": "http",
        "endpoint": "http://127.0.0.1:9002/mcp",
        "args": [],
        "env_keys": ["QUAKE_API_KEY"],
        "requires": "需配置 Quake MCP 服务地址与 QUAKE_API_KEY",
    },
    {
        "id": "censys",
        "name": "censys-mcp",
        "title": "Censys 资产测绘 MCP",
        "description": "通过 Censys MCP 服务检索互联网主机、证书与开放服务。",
        "transport": "http",
        "endpoint": "http://127.0.0.1:9003/mcp",
        "args": [],
        "env_keys": ["CENSYS_API_ID", "CENSYS_API_SECRET"],
        "requires": "需配置 Censys MCP 服务地址与 API 凭据",
    },
    {
        "id": "zoomeye",
        "name": "zoomeye-mcp",
        "title": "ZoomEye 空间测绘 MCP",
        "description": "通过 ZoomEye MCP 服务检索全球网络空间资产与组件指纹。",
        "transport": "http",
        "endpoint": "http://127.0.0.1:9004/mcp",
        "args": [],
        "env_keys": ["ZOOMEYE_API_KEY"],
        "requires": "需配置 ZoomEye MCP 服务地址与 ZOOMEYE_API_KEY",
    },
]


def list_mcp_presets() -> list[dict[str, Any]]:
    return list(MCP_PRESETS)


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
            env_json TEXT NOT NULL DEFAULT '{}',
            insecure_tls INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            cached_tools_json TEXT NOT NULL DEFAULT '[]',
            tools_hash TEXT NOT NULL DEFAULT '',
            tools_changed INTEGER NOT NULL DEFAULT 0,
            last_latency_ms INTEGER NOT NULL DEFAULT 0,
            last_status TEXT NOT NULL DEFAULT 'untested',
            last_error TEXT NOT NULL DEFAULT '',
            last_checked_at TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_servers)").fetchall()}
    migrations = [
        ("env_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("insecure_tls", "INTEGER NOT NULL DEFAULT 1"),
        ("tools_hash", "TEXT NOT NULL DEFAULT ''"),
        ("tools_changed", "INTEGER NOT NULL DEFAULT 0"),
        ("last_latency_ms", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE mcp_servers ADD COLUMN {col_name} {col_def}")


def _compute_tools_hash(tools: list[dict[str, Any]]) -> str:
    canonical = sorted(
        f"{t.get('name', '')}:{t.get('description', '')}"
        for t in tools
        if isinstance(t, dict)
    )
    return hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()[:24]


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
    try:
        env_d = json.loads(r.get("env_json") or "{}")
        env_keys = sorted(env_d.keys()) if isinstance(env_d, dict) else []
    except Exception:
        env_keys = []

    return {
        "id": r["id"],
        "name": r["name"],
        "transport": r["transport"],
        "endpoint": r["endpoint"],
        "args": args,
        "header_keys": header_keys,
        "env_keys": env_keys,
        "insecure_tls": bool(r.get("insecure_tls", 1)),
        "enabled": bool(r.get("enabled", 1)),
        "tools_count": len(tools),
        "tools": tools,
        "tools_hash": r.get("tools_hash") or "",
        "tools_changed": bool(r.get("tools_changed", 0)),
        "last_latency_ms": int(r.get("last_latency_ms") or 0),
        "last_status": r.get("last_status") or "untested",
        "last_error": r.get("last_error") or "",
        "last_checked_at": r.get("last_checked_at") or "",
        "created_at": r.get("created_at") or "",
    }


def list_mcp_servers(*, enabled_only: bool = False, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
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
    server_id: str | None = None,
    name: str,
    transport: str,
    endpoint: str,
    args: list[str] | None = None,
    headers: dict[str, str] | None = None,
    env: dict[str, str] | None = None,
    insecure_tls: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    nm = (name or "").strip()[:80]
    tp = (transport or "http").strip().lower()
    ep = (endpoint or "").strip()[:500]
    if not nm or not ep:
        return {"ok": False, "error": "MCP 服务名称与端点/命令不能为空"}
    if tp not in ("http", "sse", "stdio"):
        return {"ok": False, "error": "transport 必须是 http、sse 或 stdio"}

    sid = (server_id or "").strip() or f"mcp_{uuid.uuid4().hex[:10]}"
    now_str = datetime.now(timezone.utc).isoformat()
    clean_args = [str(x) for x in (args or []) if str(x).strip()][:30]
    clean_hdrs = {str(k).strip(): str(v).strip() for k, v in (headers or {}).items() if str(k).strip()}
    clean_env = {str(k).strip(): str(v).strip() for k, v in (env or {}).items() if str(k).strip()}

    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        existing = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (sid,)).fetchone()
        if existing is not None:
            merged_hdrs = json.dumps(clean_hdrs, ensure_ascii=False) if clean_hdrs else (existing["headers_json"] or "{}")
            merged_env = json.dumps(clean_env, ensure_ascii=False) if clean_env else (existing["env_json"] or "{}")
            conn.execute(
                """
                UPDATE mcp_servers
                SET name = ?, transport = ?, endpoint = ?, args_json = ?, headers_json = ?, env_json = ?, insecure_tls = ?
                WHERE id = ?
                """,
                (
                    nm,
                    tp,
                    ep,
                    json.dumps(clean_args, ensure_ascii=False),
                    merged_hdrs,
                    merged_env,
                    1 if insecure_tls else 0,
                    sid,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO mcp_servers (
                    id, name, transport, endpoint, args_json, headers_json, env_json, insecure_tls, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    sid,
                    nm,
                    tp,
                    ep,
                    json.dumps(clean_args, ensure_ascii=False),
                    json.dumps(clean_hdrs, ensure_ascii=False),
                    json.dumps(clean_env, ensure_ascii=False),
                    1 if insecure_tls else 0,
                    now_str,
                ),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (sid,)).fetchone()
        return {"ok": True, "server": _public_server_dto(row)}
    finally:
        conn.close()


def toggle_mcp_server(server_id: str, *, enabled: bool | None = None, db_path: str | Path | None = None) -> dict[str, Any]:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "MCP 服务不存在"}
        next_en = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute("UPDATE mcp_servers SET enabled = ? WHERE id = ?", (next_en, server_id))
        conn.commit()
        updated = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
        return {"ok": True, "server": _public_server_dto(updated)}
    finally:
        conn.close()


def delete_mcp_server(server_id: str, *, db_path: str | Path | None = None) -> bool:
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    try:
        _ensure_mcp_table(conn)
        cur = conn.execute("DELETE FROM mcp_servers WHERE id = ?", (server_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def _rpc_http_call(
    endpoint: str,
    headers: dict[str, str],
    method: str,
    params: dict[str, Any] | None = None,
    *,
    verify_tls: bool = False,
    timeout: float = 12.0,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex[:8],
        "method": method,
        "params": params or {},
    }
    req_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {})}
    with httpx.Client(verify=verify_tls, timeout=timeout, follow_redirects=True) as client:
        r = client.post(endpoint, json=payload, headers=req_headers)
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")
        text = r.text.strip()
        if text.startswith("event:") or "data:" in text[:40]:
            for ln in text.splitlines():
                if ln.startswith("data:"):
                    cand = ln[5:].strip()
                    if cand:
                        return json.loads(cand)
        return r.json()


def _rpc_sse_session(
    sse_url: str,
    headers: dict[str, str],
    requests_seq: list[dict[str, Any]],
    *,
    verify_tls: bool = False,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """标准 MCP over SSE 握手：订阅 GET /sse 获取消息 POST 地址，按序发送请求并收集对应 JSON-RPC 响应。"""
    responses: list[dict[str, Any]] = []
    want_ids = {req["id"] for req in requests_seq if "id" in req}
    with httpx.Client(verify=verify_tls, timeout=timeout, follow_redirects=True) as client:
        with client.stream("GET", sse_url, headers={"Accept": "text/event-stream", **(headers or {})}) as stream:
            if stream.status_code >= 400:
                raise RuntimeError(f"SSE HTTP {stream.status_code}")
            post_endpoint = ""
            cur_event = ""
            sent = False
            for raw_line in stream.iter_lines():
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("event:"):
                    cur_event = line[6:].strip()
                elif line.startswith("data:"):
                    data_str = line[5:].strip()
                    if cur_event == "endpoint" and not post_endpoint:
                        post_endpoint = urljoin(sse_url, data_str)
                        if not sent:
                            for req in requests_seq:
                                pr = client.post(
                                    post_endpoint,
                                    json=req,
                                    headers={"Content-Type": "application/json", **(headers or {})},
                                )
                                if pr.status_code >= 400:
                                    raise RuntimeError(f"SSE POST {pr.status_code}: {pr.text[:160]}")
                                if pr.text.strip().startswith("{"):
                                    try:
                                        obj = pr.json()
                                        if obj.get("id") in want_ids:
                                            responses.append(obj)
                                    except Exception:
                                        pass
                            sent = True
                            if len(responses) >= len(want_ids):
                                break
                    elif data_str.startswith("{"):
                        try:
                            obj = json.loads(data_str)
                            if obj.get("id") in want_ids:
                                responses.append(obj)
                                if len(responses) >= len(want_ids):
                                    break
                        except Exception:
                            pass
    return responses


def _rpc_stdio_session(
    command: str,
    args: list[str],
    env_extra: dict[str, str],
    requests_seq: list[dict[str, Any]],
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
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
    """向 MCP Server 发起标准 initialize + tools/list 握手，刷新工具列表、响应耗时与工具指纹哈希。"""
    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_mcp_table(conn)
        row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"ok": False, "error": "MCP 服务不存在"}

    r_dict = dict(row)
    tp = r_dict["transport"]
    ep = r_dict["endpoint"]
    args = json.loads(r_dict.get("args_json") or "[]")
    hdrs = json.loads(r_dict.get("headers_json") or "{}")
    env_map = json.loads(r_dict.get("env_json") or "{}")
    verify_tls = not bool(r_dict.get("insecure_tls", 1))
    old_hash = str(r_dict.get("tools_hash") or "")
    now_str = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    try:
        init_params = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "riddle-mcp-client", "version": "1.2.0"},
        }
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        if tp == "http":
            _rpc_http_call(ep, hdrs, "initialize", init_params, verify_tls=verify_tls)
            tools_resp = _rpc_http_call(ep, hdrs, "tools/list", {}, verify_tls=verify_tls)
        elif tp == "sse":
            resps = _rpc_sse_session(ep, hdrs, reqs, verify_tls=verify_tls)
            tools_resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})
        else:
            merged_env = {**hdrs, **env_map}
            resps = _rpc_stdio_session(ep, args, merged_env, reqs)
            tools_resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})

        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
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
        ][:100]

        new_hash = _compute_tools_hash(norm_tools)
        changed = 1 if (old_hash and old_hash != new_hash) else 0

        conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                """
                UPDATE mcp_servers
                   SET cached_tools_json = ?,
                       tools_hash = ?,
                       tools_changed = ?,
                       last_latency_ms = ?,
                       last_status = 'online',
                       last_error = '',
                       last_checked_at = ?
                 WHERE id = ?
                """,
                (json.dumps(norm_tools, ensure_ascii=False), new_hash, changed, latency_ms, now_str, server_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
            return {"ok": True, "latency_ms": latency_ms, "server": _public_server_dto(updated)}
        finally:
            conn.close()
    except Exception as exc:
        err_msg = str(exc)[:260]
        conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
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
    if mcp_in_cooldown(key):
        return {"ok": False, "error": f"MCP 服务 `{key}` 处于健康冷却期（{MCP_HEALTH_COOLDOWN_SECONDS} 秒），暂不重拨"}

    conn = _gateway_connect(str(db_path or DB_PATH), timeout=5.0)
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

    r_dict = dict(row)
    tp = r_dict["transport"]
    ep = r_dict["endpoint"]
    args = json.loads(r_dict.get("args_json") or "[]")
    hdrs = json.loads(r_dict.get("headers_json") or "{}")
    env_map = json.loads(r_dict.get("env_json") or "{}")
    verify_tls = not bool(r_dict.get("insecure_tls", 1))

    try:
        call_params = {"name": tname, "arguments": arguments or {}}
        init_params = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "riddle-mcp-client", "version": "1.2.0"},
        }
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call_params},
        ]
        if tp == "http":
            resp = _rpc_http_call(ep, hdrs, "tools/call", call_params, verify_tls=verify_tls, timeout=30.0)
        elif tp == "sse":
            resps = _rpc_sse_session(ep, hdrs, reqs, verify_tls=verify_tls, timeout=30.0)
            resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})
        else:
            resps = _rpc_stdio_session(ep, args, {**hdrs, **env_map}, reqs, timeout=30.0)
            resp = next((x for x in resps if x.get("id") == 2), resps[-1] if resps else {})

        if "error" in resp:
            return {"ok": False, "server": r_dict["name"], "tool": tname, "error": str(resp["error"])[:300]}
        res_obj = resp.get("result") or {}
        content_blocks = res_obj.get("content") or []
        texts = [str(b.get("text") or "") for b in content_blocks if isinstance(b, dict) and b.get("text")]
        body_text = "\n".join(texts) if texts else json.dumps(res_obj, ensure_ascii=False)
        return {
            "ok": not bool(res_obj.get("isError")),
            "server": r_dict["name"],
            "tool": tname,
            "body": body_text[:16_000],
            "raw_result": res_obj,
        }
    except Exception as exc:
        return {"ok": False, "server": r_dict["name"], "tool": tname, "error": f"MCP 工具调用失败: {exc}"}


MCP_HEALTH_COOLDOWN_SECONDS = 600
_MCP_COOLDOWN: dict[str, float] = {}


def mcp_in_cooldown(server_id: str) -> bool:
    return time.time() < _MCP_COOLDOWN.get(str(server_id or "").strip(), 0.0)


def clear_mcp_cooldown(server_id: str = "") -> None:
    if server_id:
        _MCP_COOLDOWN.pop(str(server_id), None)
    else:
        _MCP_COOLDOWN.clear()


def mcp_health_check_allowed() -> bool:
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return os.environ.get("RIDDLE_MCP_HEALTH_CHECK", "1").strip().lower() not in ("0", "false", "off", "no")


def check_all_mcp_healths(*, db_path: str | Path | None = None) -> dict[str, Any]:
    """启动时巡检全部启用的 MCP 服务；失败进入 10 分钟冷却，避免运行中反复重拨。"""
    servers = list_mcp_servers(enabled_only=True, db_path=db_path)
    results: list[dict[str, Any]] = []
    for srv in servers:
        sid = str(srv.get("id") or "")
        if not sid:
            continue
        if mcp_in_cooldown(sid):
            results.append({"id": sid, "skipped": "cooldown"})
            continue
        try:
            r = probe_and_sync_mcp_server(sid, db_path=db_path)
        except Exception as exc:  # noqa: BLE001
            r = {"ok": False, "error": str(exc)[:200]}
        ok = bool(r.get("ok"))
        if ok:
            _MCP_COOLDOWN.pop(sid, None)
        else:
            _MCP_COOLDOWN[sid] = time.time() + MCP_HEALTH_COOLDOWN_SECONDS
        results.append({"id": sid, "ok": ok, "error": str(r.get("error") or "")[:200]})
    return {"ok": True, "checked": len(results), "results": results}
