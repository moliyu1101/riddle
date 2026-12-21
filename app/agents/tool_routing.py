"""工具路由学习：从历史 worker 工具事件统计「工具 × 调用次数 × 错误率」，生成提示块。

独立实现（纯 Python）：不是禁用某工具，而是把低错误率与高错误率工具
分块提示给 worker，明确写「只是提示换参数/换入口」。统计来源为 TaskEvent：
- 成功/调用：各类 ``tool_*`` 事件；
- 错误：``tool_exception`` / ``tool_arg_error`` / ``tool_repeat_blocked``（payload 含 tool 名）。
少于 ``min_calls`` 次的工具不展示，避免小样本噪音。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import sqlite3
from pathlib import Path
from typing import Any

_ERROR_KINDS = ("tool_exception", "tool_arg_error", "tool_repeat_blocked")
_KIND_TO_TOOL = {
    "tool_http": "http_request",
    "tool_shell": "run_shell",
    "tool_js_analyze": "analyze_javascript",
    "tool_decode": "decode_payload",
    "tool_fingerprint": "fingerprint",
    "tool_waf_advice": "suggest_waf_bypass",
    "tool_fofa_lookup": "fofa_lookup",
    "tool_asset_discovery": "asset_discovery",
    "tool_credential_brute": "credential_brute",
    "tool_login_session": "session_login",
}
_IGNORED_KINDS = ("tool_compat_switch", "tool_shell_blocked")


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


def collect_tool_stats(
    db_path: str | Path | None = None, *, limit_events: int = 3000
) -> dict[str, dict[str, int]]:
    """返回 {tool: {calls, errors}}；DB 不可用或无数据返回空 dict。"""
    target = _resolve_db_path(db_path)
    if not target or not Path(target).exists():
        return {}
    stats: dict[str, dict[str, int]] = {}
    try:
        conn = _gateway_connect(target, timeout=5.0)
        try:
            rows = conn.execute(
                "SELECT kind, payload FROM task_events WHERE agent = 'worker' ORDER BY id DESC LIMIT ?",
                (max(100, int(limit_events or 3000)),),
            ).fetchall()
        finally:
            conn.close()
    except Exception:
        return {}
    for kind, raw_payload in rows:
        k = str(kind or "")
        if k in _IGNORED_KINDS or not k.startswith("tool_"):
            continue
        payload: dict[str, Any] = {}
        if isinstance(raw_payload, str) and raw_payload.strip():
            try:
                parsed = json.loads(raw_payload)
                if isinstance(parsed, dict):
                    payload = parsed
            except Exception:
                payload = {}
        elif isinstance(raw_payload, dict):
            payload = raw_payload
        is_err = k in _ERROR_KINDS
        tool = str(payload.get("tool") or "").strip() if is_err else ""
        if not tool:
            tool = _KIND_TO_TOOL.get(k, "")
        if not tool:
            continue
        row = stats.setdefault(tool[:48], {"calls": 0, "errors": 0})
        row["calls"] += 1
        if is_err:
            row["errors"] += 1
    return stats


def build_tool_routing_block(
    db_path: str | Path | None = None, *, min_calls: int = 3, top_n: int = 8
) -> str:
    """生成工具路由学习提示块；样本不足返回空串。"""
    stats = collect_tool_stats(db_path=db_path)
    rows = [
        (tool, s["calls"], s["errors"], (s["errors"] / s["calls"]) if s["calls"] else 0.0)
        for tool, s in stats.items()
        if s["calls"] >= max(2, int(min_calls or 3))
    ]
    if not rows:
        return ""
    rows.sort(key=lambda x: (x[3], -x[1]), reverse=True)
    low = [r for r in rows if r[3] < 0.2]
    high = [r for r in rows if r[3] >= 0.3]
    lines = ["# 工具路由学习（跨任务历史统计；不是禁用，只是提示换参数/换入口）"]
    if low:
        lines.append("低错误率工具（可优先尝试）：")
        for tool, calls, errors, rate in low[:top_n]:
            lines.append(f"- {tool}：调用 {calls} 次，错误率 {rate * 100:.0f}%")
    if high:
        lines.append("高错误率工具（失败率高：优先检查参数/入口/权限是否合适）：")
        for tool, calls, errors, rate in high[:top_n]:
            lines.append(f"- {tool}：调用 {calls} 次，错误率 {rate * 100:.0f}%（错误 {errors} 次）")
    if len(lines) == 1:
        return ""
    return "\n".join(lines)
