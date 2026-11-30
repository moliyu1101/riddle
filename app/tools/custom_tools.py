"""Web 端零代码自定义工具动态注册表与安全沙盒执行器（Custom Tools Workbench）。

核心特性：
1. 支持运维/研究人员在控制台免改代码注册两类自定义工具：
   - `http_template`：参数化只读/合规 HTTP 探测模板（受 `assert_safe_outbound_url` 与任务 `Program Profile` 双重约束）；
   - `command_template`：参数化本地命令行辅助工具（所有插值参数强制通过安全字符白名单防命令注入，并受 `check_shell_command` 护栏约束）；
2. 所有启用的自定义工具统一挂载命名空间前缀 `custom_<name>` 导出为 OpenAI Function Calling Schema，绝不覆盖内置核心工具；
3. 工具输出无缝接入 `ToolOutputLedger` 防幻觉台账与 `<UNTRUSTED_TOOL_OUTPUT>` 提示注入隔离。
"""
from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import threading
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.db.session import DB_PATH
from app.tools.guard import CommandBlocked, NeedsConfirm, check_command, check_rm_cwd
from app.tools.netguard import assert_safe_outbound_url
from app.tools.passive_scanner import scan_passive_sensitive
from app.tools.program_profile import enforce_http_profile

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
_SAFE_CMD_ARG_RE = re.compile(r"^[a-zA-Z0-9_./:@=-]{1,240}$")
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,40})\s*\}\}")

_DB_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def ensure_custom_tools_schema(db_path: str | Path | None = None) -> str:
    target = _resolve_db_path(db_path)
    if target in _INITIALIZED_DBS:
        return target
    with _DB_LOCK:
        if target in _INITIALIZED_DBS:
            return target
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(target, timeout=8.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS custom_tools (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    exec_kind TEXT NOT NULL DEFAULT 'http_template',
                    parameters_schema TEXT NOT NULL DEFAULT '{}',
                    template_spec TEXT NOT NULL DEFAULT '{}',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_custom_tools_enabled
                    ON custom_tools(enabled, name);
                """
            )
            conn.commit()
            _INITIALIZED_DBS.add(target)
        finally:
            conn.close()
    return target


def _normalize_parameters_schema(raw: dict[str, Any] | None, template_spec: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, dict) and raw.get("type") == "object" and isinstance(raw.get("properties"), dict):
        return raw
    # 若用户未手写 JSON Schema，自动扫描模板中的 {{param}} 占位符推导参数定义
    blob = json.dumps(template_spec, ensure_ascii=False)
    placeholders = list(dict.fromkeys(_PLACEHOLDER_RE.findall(blob)))
    props = {
        p: {"type": "string", "description": f"模板参数 {p}"}
        for p in placeholders[:15]
    }
    return {
        "type": "object",
        "properties": props,
        "required": placeholders[:15],
    }


def upsert_custom_tool(
    data: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    raw_name = str(data.get("name") or "").strip().lower()
    if raw_name.startswith("custom_"):
        raw_name = raw_name[len("custom_") :]
    if not _TOOL_NAME_RE.match(raw_name):
        raise ValueError("工具名称须匹配 ^[a-z][a-z0-9_]{2,40}$（小写字母开头，仅含字母数字下划线）")

    exec_kind = str(data.get("exec_kind") or "http_template").strip().lower()
    if exec_kind not in ("http_template", "command_template"):
        raise ValueError(f"不支持的执行类型：{exec_kind}（允许 http_template / command_template）")

    desc = str(data.get("description") or "").strip()[:300]
    if not desc:
        raise ValueError("工具功能描述不能为空")

    tpl = data.get("template_spec")
    if not isinstance(tpl, dict) or not tpl:
        raise ValueError("template_spec 必须为非空对象")

    if exec_kind == "http_template":
        url_tpl = str(tpl.get("url") or "").strip()
        if not url_tpl:
            raise ValueError("http_template 必须包含 url 字段（如 {{base_url}}/actuator/info）")
        method = str(tpl.get("method") or "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS", "POST"):
            raise ValueError(f"http_template 仅允许安全方法 GET/HEAD/OPTIONS/POST，收到 {method}")
    else:
        cmd_tpl = str(tpl.get("command") or "").strip()
        if not cmd_tpl:
            raise ValueError("command_template 必须包含 command 字段")

    params_schema = _normalize_parameters_schema(data.get("parameters_schema"), tpl)
    enabled = 1 if data.get("enabled", True) else 0
    target_db = ensure_custom_tools_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    tool_id = str(data.get("id") or "").strip() or uuid.uuid4().hex[:16]

    conn = sqlite3.connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            INSERT INTO custom_tools (
                id, name, description, exec_kind, parameters_schema, template_spec, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                description = excluded.description,
                exec_kind = excluded.exec_kind,
                parameters_schema = excluded.parameters_schema,
                template_spec = excluded.template_spec,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at
            """,
            (
                tool_id,
                raw_name,
                desc,
                exec_kind,
                json.dumps(params_schema, ensure_ascii=False),
                json.dumps(tpl, ensure_ascii=False),
                enabled,
                now_iso,
                now_iso,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM custom_tools WHERE name = ?", (raw_name,)).fetchone()
        return _row_to_dto(row)
    finally:
        conn.close()


def _row_to_dto(row: sqlite3.Row) -> dict[str, Any]:
    try:
        ps = json.loads(row["parameters_schema"] or "{}")
    except Exception:
        ps = {"type": "object", "properties": {}}
    try:
        ts = json.loads(row["template_spec"] or "{}")
    except Exception:
        ts = {}
    name = str(row["name"])
    return {
        "id": str(row["id"]),
        "name": name,
        "llm_tool_name": f"custom_{name}",
        "description": str(row["description"]),
        "exec_kind": str(row["exec_kind"]),
        "parameters_schema": ps,
        "template_spec": ts,
        "enabled": bool(row["enabled"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


def list_custom_tools(*, enabled_only: bool = False, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    target_db = ensure_custom_tools_schema(db_path)
    conn = sqlite3.connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM custom_tools WHERE enabled = 1 ORDER BY name ASC" if enabled_only else "SELECT * FROM custom_tools ORDER BY created_at DESC"
        rows = conn.execute(sql).fetchall()
        return [_row_to_dto(r) for r in rows]
    finally:
        conn.close()


def delete_or_toggle_custom_tool(
    tool_id_or_name: str,
    *,
    action: str = "delete",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    key = (tool_id_or_name or "").strip()
    if key.startswith("custom_"):
        key = key[len("custom_") :]
    target_db = ensure_custom_tools_schema(db_path)
    conn = sqlite3.connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM custom_tools WHERE id = ? OR name = ?", (key, key)).fetchone()
        if row is None:
            return {"ok": False, "error": f"自定义工具不存在：{key}"}
        if action == "delete":
            conn.execute("DELETE FROM custom_tools WHERE id = ?", (row["id"],))
            conn.commit()
            return {"ok": True, "deleted": str(row["id"])}
        new_en = 0 if row["enabled"] else 1
        conn.execute(
            "UPDATE custom_tools SET enabled = ?, updated_at = ? WHERE id = ?",
            (new_en, datetime.now(timezone.utc).isoformat(), row["id"]),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM custom_tools WHERE id = ?", (row["id"],)).fetchone()
        return {"ok": True, "tool": _row_to_dto(updated)}
    finally:
        conn.close()


def build_custom_tool_schemas(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """生成可供 Worker 动态注入的 OpenAI Function Calling 工具 Schema 列表。"""
    tools = list_custom_tools(enabled_only=True, db_path=db_path)
    schemas: list[dict[str, Any]] = []
    for t in tools[:25]:
        schemas.append({
            "type": "function",
            "function": {
                "name": t["llm_tool_name"],
                "description": f"[自定义工具] {t['description']}"[:140],
                "parameters": t["parameters_schema"],
            },
        })
    return schemas


def _render_http_template(template: str, args: dict[str, Any], *, url_encode: bool = False) -> str:
    def _repl(m: re.Match[str]) -> str:
        k = m.group(1)
        val = str(args.get(k, "") or "")
        if url_encode and not val.startswith(("http://", "https://")):
            return urllib.parse.quote(val, safe="/:@._-")
        return val

    return _PLACEHOLDER_RE.sub(_repl, template)


def execute_custom_tool_sync(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    task_id: str = "",
    program_profile: dict[str, Any] | None = None,
    cwd: str | Path | None = None,
    allow_loopback: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """在安全护栏内执行单条自定义工具调用。"""
    clean_name = (tool_name or "").strip().lower()
    if clean_name.startswith("custom_"):
        clean_name = clean_name[len("custom_") :]
    args = dict(arguments or {})

    target_db = ensure_custom_tools_schema(db_path)
    conn = sqlite3.connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM custom_tools WHERE name = ? OR id = ? LIMIT 1", (clean_name, clean_name)).fetchone()
        if row is None:
            return {"ok": False, "error": f"未注册的自定义工具：{tool_name}"}
        tool = _row_to_dto(row)
    finally:
        conn.close()

    if not tool["enabled"]:
        return {"ok": False, "error": f"自定义工具 `{tool['llm_tool_name']}` 当前处于禁用状态"}

    tpl = tool["template_spec"]
    if tool["exec_kind"] == "http_template":
        url = _render_http_template(str(tpl.get("url") or ""), args, url_encode=True).strip()
        method = str(tpl.get("method") or "GET").upper()
        try:
            if not allow_loopback:
                url = assert_safe_outbound_url(url)
        except Exception as exc:
            return {"ok": False, "blocked": True, "error": f"SSRF 守卫拦截：{exc}", "url": url}

        allowed, reason, extra_hdrs = enforce_http_profile(
            program_profile,
            task_id=task_id,
            method=method,
            url=url,
        )
        if not allowed:
            return {"ok": False, "blocked": True, "error": reason, "url": url}

        headers: dict[str, str] = {}
        raw_hdrs = tpl.get("headers")
        if isinstance(raw_hdrs, dict):
            for hk, hv in raw_hdrs.items():
                headers[str(hk)] = _render_http_template(str(hv), args, url_encode=False)
        headers.update(extra_hdrs)
        body_tpl = str(tpl.get("body") or "")
        body = _render_http_template(body_tpl, args, url_encode=False) if body_tpl else ""

        try:
            with httpx.Client(timeout=15.0, follow_redirects=False, verify=False) as client:
                resp = client.request(
                    method,
                    url,
                    headers=headers,
                    content=body.encode("utf-8") if (body and method == "POST") else None,
                )
            text = (resp.text or "")[:12_000]
            alerts = scan_passive_sensitive(text, dict(resp.headers), url=url)
            return {
                "ok": True,
                "tool": tool["llm_tool_name"],
                "url": url,
                "method": method,
                "status_code": resp.status_code,
                "response_headers": dict(resp.headers),
                "body": text,
                "passive_alerts": alerts,
            }
        except Exception as exc:
            return {"ok": False, "tool": tool["llm_tool_name"], "url": url, "error": f"请求异常：{exc}"}

    # command_template：严格校验所有参数不含 shell 元字符后插值执行
    cmd_tpl = str(tpl.get("command") or "")
    needed_keys = _PLACEHOLDER_RE.findall(cmd_tpl)
    safe_map: dict[str, str] = {}
    for k in needed_keys:
        val = str(args.get(k, "") or "").strip()
        if not val or not _SAFE_CMD_ARG_RE.match(val):
            return {
                "ok": False,
                "blocked": True,
                "error": f"命令模板参数 `{k}` 为空或包含不安全元字符（仅允许字母、数字及 `_./:@=-`）",
            }
        safe_map[k] = val

    rendered_cmd = _PLACEHOLDER_RE.sub(lambda m: safe_map[m.group(1)], cmd_tpl)
    try:
        check_command(rendered_cmd)
        if cwd:
            check_rm_cwd(rendered_cmd, str(cwd))
    except (CommandBlocked, NeedsConfirm) as exc:
        return {"ok": False, "blocked": True, "error": f"安全命令守卫拦截：{exc}"}

    timeout_s = max(2, min(int(tpl.get("timeout") or 20), 30))
    try:
        completed = subprocess.run(
            rendered_cmd,
            shell=True,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            encoding="utf-8",
            errors="replace",
        )
        out_txt = ((completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")).strip()[:12_000]
        return {
            "ok": completed.returncode == 0,
            "tool": tool["llm_tool_name"],
            "command": rendered_cmd,
            "return_code": completed.returncode,
            "output": out_txt,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": tool["llm_tool_name"], "timed_out": True, "error": f"命令执行超时 ({timeout_s}s)"}
    except Exception as exc:
        return {"ok": False, "tool": tool["llm_tool_name"], "error": f"执行异常：{exc}"}
