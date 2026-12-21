"""全量工具目录（内置工具覆盖 + 自定义 HTTP/命令行/Python 工具）与在线试跑调试器。

核心能力：
1. 自定义工具支持三类执行引擎：
   - `http_template`：参数化 HTTP 请求模板（受 SSRF 守卫与任务 Program Profile 约束）；
   - `command_template`：参数化本地命令模板（参数白名单防注入 + 三层命令护栏检查）；
   - `python_script`：隔离 Python 脚本工具（通过环境变量 `RIDDLE_TOOL_ARGS` 传入 JSON 参数，适合自定义签名计算、加解密、协议编码与辅助核验）。
2. 全量工具统一目录（`list_unified_tool_catalog`）：
   将平台全部内置工具与自定义工具统一归档展示，支持开关内置工具、覆盖工具描述与参数默认值（`builtin_tool_overrides`）。
3. 在线传参试跑调试器（`test_run_custom_tool`）：
   在控制台保存前或保存后一键输入样例参数实测运行，即时返回状态、耗时与真实输出。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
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
VALID_EXEC_KINDS = ("http_template", "command_template", "python_script")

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
        conn = _gateway_connect(target, timeout=8.0)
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

                CREATE TABLE IF NOT EXISTS builtin_tool_overrides (
                    tool_name TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    custom_description TEXT NOT NULL DEFAULT '',
                    param_defaults_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
            _INITIALIZED_DBS.add(target)
        finally:
            conn.close()
    return target


def _normalize_parameters_schema(raw: dict[str, Any] | None, template_spec: dict[str, Any], exec_kind: str = "http_template") -> dict[str, Any]:
    if isinstance(raw, dict) and raw.get("type") == "object" and isinstance(raw.get("properties"), dict):
        return raw
    blob = json.dumps(template_spec, ensure_ascii=False)
    placeholders = list(dict.fromkeys(_PLACEHOLDER_RE.findall(blob)))
    if exec_kind == "python_script" and not placeholders:
        script_txt = str(template_spec.get("script") or "")
        env_keys = list(dict.fromkeys(re.findall(r"""args\.get\(\s*['"]([a-zA-Z_][a-zA-Z0-9_]*)['"]""", script_txt)))
        placeholders = env_keys or ["input"]
    props = {
        p: {"type": "string", "description": f"参数 {p}"}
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
    if exec_kind not in VALID_EXEC_KINDS:
        raise ValueError(f"不支持的执行类型：{exec_kind}（允许 http_template / command_template / python_script）")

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
            raise ValueError(f"http_template 仅允许 GET/HEAD/OPTIONS/POST，收到 {method}")
    elif exec_kind == "command_template":
        cmd_tpl = str(tpl.get("command") or "").strip()
        if not cmd_tpl:
            raise ValueError("command_template 必须包含 command 字段")
    else:
        script_code = str(tpl.get("script") or "").strip()
        if not script_code:
            raise ValueError("python_script 必须包含 script 代码字段")

    params_schema = _normalize_parameters_schema(data.get("parameters_schema"), tpl, exec_kind=exec_kind)
    enabled = 1 if data.get("enabled", True) else 0
    target_db = ensure_custom_tools_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    tool_id = str(data.get("id") or "").strip() or uuid.uuid4().hex[:16]

    conn = _gateway_connect(target_db, timeout=6.0)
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
    conn = _gateway_connect(target_db, timeout=6.0)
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
    conn = _gateway_connect(target_db, timeout=6.0)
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


# ── 内置工具目录与描述/默认参数覆盖 ─────────────────────────────

def _categorize_builtin_tool(name: str) -> str:
    if name in ("http_request", "http_batch", "session_set", "session_login", "diff_http_responses", "diff_response"):
        return "HTTP 与多角色会话"
    if name in ("audit_apk_package", "audit_miniprogram", "audit_firmware_image", "audit_whitebox_source", "audit_api_contracts", "analyze_javascript", "propose_cyberspace_candidates"):
        return "逆向、契约与源码审计"
    if name in ("upsert_assets", "record_fact", "expand_graph_digest", "query_sibling_traces", "update_cognition", "update_notes", "read_skill"):
        return "双图记忆与技能加载"
    if name in ("oob_generate_token", "oob_check", "job_start", "job_status", "job_output", "job_stop", "mcp_list_tools", "mcp_call_tool"):
        return "带外、异步作业与 MCP"
    if name in ("submit_finding", "capture_evidence", "inspect_visual_evidence", "finish"):
        return "取证与结果提交"
    return "主动探测与辅助核验"


def list_builtin_tool_Editable_names() -> list[str]:
    from app.tools.schemas import JS_ANALYZER_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS, TOOL_SCHEMAS

    seen: set[str] = set()
    out: list[str] = []
    for raw in [*TOOL_SCHEMAS, *SESSION_TOOL_SCHEMAS, *JS_ANALYZER_TOOL_SCHEMAS]:
        fn = raw.get("function") if isinstance(raw.get("function"), dict) else raw
        nm = str(fn.get("name") or "")
        if nm and nm not in seen and not nm.startswith("blackboard_"):
            seen.add(nm)
            out.append(nm)
    return out


def get_builtin_tool_overrides_map(*, db_path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    target_db = ensure_custom_tools_schema(db_path)
    conn = _gateway_connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM builtin_tool_overrides").fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                pdefs = json.loads(r["param_defaults_json"] or "{}")
            except Exception:
                pdefs = {}
            out[str(r["tool_name"])] = {
                "tool_name": str(r["tool_name"]),
                "enabled": bool(r["enabled"]),
                "custom_description": str(r["custom_description"] or ""),
                "param_defaults": pdefs if isinstance(pdefs, dict) else {},
                "updated_at": str(r["updated_at"] or ""),
            }
        return out
    finally:
        conn.close()


def save_builtin_tool_override(
    tool_name: str,
    *,
    enabled: bool | None = None,
    custom_description: str | None = None,
    param_defaults: dict[str, Any] | None = None,
    reset: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    clean_name = (tool_name or "").strip()
    if clean_name in ("submit_finding", "finish") and enabled is False:
        raise ValueError(f"核心收敛工具 `{clean_name}` 不可全局停用")
    target_db = ensure_custom_tools_schema(db_path)
    conn = _gateway_connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        if reset:
            conn.execute("DELETE FROM builtin_tool_overrides WHERE tool_name = ?", (clean_name,))
            conn.commit()
            return {"ok": True, "tool_name": clean_name, "reset": True}

        cur = conn.execute("SELECT * FROM builtin_tool_overrides WHERE tool_name = ?", (clean_name,)).fetchone()
        cur_en = bool(cur["enabled"]) if cur is not None else True
        cur_desc = str(cur["custom_description"] or "") if cur is not None else ""
        try:
            cur_defs = json.loads(cur["param_defaults_json"] or "{}") if cur is not None else {}
        except Exception:
            cur_defs = {}

        next_en = int(cur_en if enabled is None else bool(enabled))
        next_desc = cur_desc if custom_description is None else str(custom_description).strip()[:300]
        next_defs = cur_defs if param_defaults is None else {str(k): v for k, v in param_defaults.items() if v is not None and v != ""}
        now_iso = datetime.now(timezone.utc).isoformat()

        conn.execute(
            """
            INSERT INTO builtin_tool_overrides (tool_name, enabled, custom_description, param_defaults_json, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(tool_name) DO UPDATE SET
                enabled = excluded.enabled,
                custom_description = excluded.custom_description,
                param_defaults_json = excluded.param_defaults_json,
                updated_at = excluded.updated_at
            """,
            (clean_name, next_en, next_desc, json.dumps(next_defs, ensure_ascii=False), now_iso),
        )
        conn.commit()
        return {
            "ok": True,
            "tool_name": clean_name,
            "enabled": bool(next_en),
            "custom_description": next_desc,
            "param_defaults": next_defs,
        }
    finally:
        conn.close()


def list_unified_tool_catalog(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """返回「内置工具 + 自定义工具」统一目录，供工具管理台与 Agent 装配勾选面板共用。"""
    from app.tools.schemas import JS_ANALYZER_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS, TOOL_SCHEMAS

    overrides = get_builtin_tool_overrides_map(db_path=db_path)
    seen: set[str] = set()
    catalog: list[dict[str, Any]] = []

    for raw in [*TOOL_SCHEMAS, *SESSION_TOOL_SCHEMAS, *JS_ANALYZER_TOOL_SCHEMAS]:
        fn = raw.get("function") if isinstance(raw.get("function"), dict) else raw
        nm = str(fn.get("name") or "")
        if not nm or nm in seen or nm.startswith("blackboard_"):
            continue
        seen.add(nm)
        ov = overrides.get(nm) or {}
        default_desc = str(fn.get("description") or "")
        params_obj = fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {"type": "object", "properties": {}}
        props = params_obj.get("properties") if isinstance(params_obj.get("properties"), dict) else {}
        req_set = set(params_obj.get("required") or [])
        ov_defs = ov.get("param_defaults") or {}

        param_rows = []
        for pk, pv in props.items():
            if not isinstance(pv, dict):
                continue
            param_rows.append({
                "name": pk,
                "type": str(pv.get("type") or "string"),
                "required": pk in req_set,
                "description": str(pv.get("description") or ""),
                "default_value": ov_defs.get(pk, pv.get("default", "")),
            })

        catalog.append({
            "name": nm,
            "source": "builtin",
            "category": _categorize_builtin_tool(nm),
            "description": ov.get("custom_description") or default_desc,
            "default_description": default_desc,
            "has_override": bool(ov),
            "enabled": ov.get("enabled", True),
            "locked_core": nm in ("submit_finding", "finish"),
            "parameters": param_rows,
        })

    for ct in list_custom_tools(enabled_only=False, db_path=db_path):
        props = (ct["parameters_schema"] or {}).get("properties") or {}
        req_set = set((ct["parameters_schema"] or {}).get("required") or [])
        param_rows = [
            {
                "name": pk,
                "type": str((pv or {}).get("type") or "string"),
                "required": pk in req_set,
                "description": str((pv or {}).get("description") or ""),
                "default_value": (pv or {}).get("default", ""),
            }
            for pk, pv in props.items()
            if isinstance(pv, dict)
        ]
        catalog.append({
            "id": ct["id"],
            "name": ct["llm_tool_name"],
            "raw_name": ct["name"],
            "source": "custom",
            "exec_kind": ct["exec_kind"],
            "category": "自定义扩展工具",
            "description": ct["description"],
            "default_description": ct["description"],
            "has_override": False,
            "enabled": ct["enabled"],
            "locked_core": False,
            "template_spec": ct["template_spec"],
            "parameters": param_rows,
        })

    return catalog


def build_custom_tool_schemas(
    *,
    only_names: list[str] | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """生成可供 Worker 动态注入的 OpenAI Function Calling 工具 Schema 列表。"""
    tools = list_custom_tools(enabled_only=True, db_path=db_path)
    allowed_set: set[str] | None = None
    if isinstance(only_names, list) and "*" not in only_names:
        allowed_set = {
            (n[len("custom_") :] if str(n).startswith("custom_") else str(n)).strip().lower()
            for n in only_names
            if str(n).strip()
        }
    schemas: list[dict[str, Any]] = []
    for t in tools[:30]:
        if allowed_set is not None and t["name"] not in allowed_set:
            continue
        schemas.append({
            "type": "function",
            "function": {
                "name": t["llm_tool_name"],
                "description": f"[自定义工具] {t['description']}"[:180],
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


def _execute_tool_dict_spec(
    tool_label: str,
    exec_kind: str,
    tpl: dict[str, Any],
    args: dict[str, Any],
    *,
    task_id: str = "",
    program_profile: dict[str, Any] | None = None,
    cwd: str | Path | None = None,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    if exec_kind == "http_template":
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
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            text = (resp.text or "")[:12_000]
            alerts = scan_passive_sensitive(text, dict(resp.headers), url=url)
            return {
                "ok": True,
                "tool": tool_label,
                "elapsed_ms": elapsed_ms,
                "url": url,
                "method": method,
                "status_code": resp.status_code,
                "response_headers": dict(resp.headers),
                "body": text,
                "passive_alerts": alerts,
            }
        except Exception as exc:
            return {"ok": False, "tool": tool_label, "url": url, "error": f"请求异常：{exc}"}

    if exec_kind == "python_script":
        script_body = str(tpl.get("script") or "").strip()
        timeout_s = max(2, min(int(tpl.get("timeout") or 15), 30))
        wrapper = (
            "import json, os\n"
            "args = json.loads(os.environ.get('RIDDLE_TOOL_ARGS', '{}'))\n"
            f"{script_body}\n"
        )
        tmp_py = Path(tempfile.gettempdir()) / f"riddle_ct_{uuid.uuid4().hex[:10]}.py"
        try:
            tmp_py.write_text(wrapper, encoding="utf-8")
            env_sub = {**os.environ, "RIDDLE_TOOL_ARGS": json.dumps(args, ensure_ascii=False), "PYTHONIOENCODING": "utf-8"}
            completed = subprocess.run(
                [sys.executable, "-I", str(tmp_py)],
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                encoding="utf-8",
                errors="replace",
                env=env_sub,
            )
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            out_txt = ((completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")).strip()[:12_000]
            return {
                "ok": completed.returncode == 0,
                "tool": tool_label,
                "elapsed_ms": elapsed_ms,
                "return_code": completed.returncode,
                "output": out_txt,
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "tool": tool_label, "timed_out": True, "error": f"Python 脚本执行超时 ({timeout_s}s)"}
        except Exception as exc:
            return {"ok": False, "tool": tool_label, "error": f"脚本执行异常：{exc}"}
        finally:
            try:
                tmp_py.unlink(missing_ok=True)
            except Exception:
                pass

    # command_template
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
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        out_txt = ((completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")).strip()[:12_000]
        return {
            "ok": completed.returncode == 0,
            "tool": tool_label,
            "elapsed_ms": elapsed_ms,
            "command": rendered_cmd,
            "return_code": completed.returncode,
            "output": out_txt,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": tool_label, "timed_out": True, "error": f"命令执行超时 ({timeout_s}s)"}
    except Exception as exc:
        return {"ok": False, "tool": tool_label, "error": f"执行异常：{exc}"}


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
    """在安全护栏内执行已落库的单条自定义工具调用。"""
    clean_name = (tool_name or "").strip().lower()
    if clean_name.startswith("custom_"):
        clean_name = clean_name[len("custom_") :]
    args = dict(arguments or {})

    target_db = ensure_custom_tools_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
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

    return _execute_tool_dict_spec(
        tool["llm_tool_name"],
        tool["exec_kind"],
        tool["template_spec"],
        args,
        task_id=task_id,
        program_profile=program_profile,
        cwd=cwd,
        allow_loopback=allow_loopback,
    )


def test_run_custom_tool(
    *,
    tool_id_or_name: str = "",
    exec_kind: str = "",
    template_spec: dict[str, Any] | None = None,
    arguments: dict[str, Any] | None = None,
    allow_loopback: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """在线调试试跑：既可按已保存的 tool_id_or_name 试跑，也可在保存前直接传草稿 exec_kind + template_spec 试跑。"""
    if tool_id_or_name.strip():
        return execute_custom_tool_sync(
            tool_id_or_name.strip(),
            arguments or {},
            allow_loopback=allow_loopback,
            db_path=db_path,
        )
    if exec_kind in VALID_EXEC_KINDS and isinstance(template_spec, dict) and template_spec:
        return _execute_tool_dict_spec(
            "draft_test_tool",
            exec_kind,
            template_spec,
            dict(arguments or {}),
            allow_loopback=allow_loopback,
        )
    return {"ok": False, "error": "请提供已保存的工具标识，或传入有效的草稿 exec_kind 与 template_spec"}
