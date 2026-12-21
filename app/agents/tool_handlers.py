"""Modular v3 Tool Registry bindings for Worker & Specialist agents.

New v3 primitives (``sandbox_python``, Phase 5 capability auditors) register
here declaratively and execute through ``ToolRegistry`` middleware before
falling back to legacy Worker handlers.
"""
from __future__ import annotations

from typing import Any

from app.tools.registry import ToolContext, ToolRegistry, ToolSpec, default_registry


def _handle_sandbox_python(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    ex = ctx.executor
    if ex is None or not hasattr(ex, "run_sandbox_python"):
        from app.tools.runtime.shell_runtime import run_sandbox_python

        return run_sandbox_python(
            str(args.get("code") or ""),
            inputs=args.get("inputs") if isinstance(args.get("inputs"), dict) else None,
            timeout=int(args.get("timeout") or 20),
            task_id=ctx.task_id,
        )
    return ex.run_sandbox_python(
        code=str(args.get("code") or ""),
        inputs=args.get("inputs") if isinstance(args.get("inputs"), dict) else None,
        timeout=int(args.get("timeout") or 20),
    )


def register_v3_core_tools(registry: ToolRegistry | None = None) -> ToolRegistry:
    reg = registry or default_registry
    if not reg.has("sandbox_python"):
        reg.register(
            ToolSpec(
                name="sandbox_python",
                description="在隔离沙盒中执行短 Python 脚本（支持自定义解析、签名复算、响应分析与验证断言）。",
                category="code_exec",
                core=True,
                required_args=("code",),
                parameters={
                    "type": "object",
                    "properties": {
                        "code": {"type": "string", "description": "Python 脚本正文（可通过 args dict 读取 inputs）"},
                        "inputs": {"type": "object", "description": "可选 JSON 参数对象，脚本内以 args 变量访问"},
                        "timeout": {"type": "integer", "description": "超时秒数（1-90，默认 20）"},
                    },
                    "required": ["code"],
                },
                handler=_handle_sandbox_python,
            )
        )
    if not reg.has("authz_matrix_check"):
        from app.capabilities import (
            analyze_static_to_dynamic,
            audit_graphql_endpoint,
            audit_spa_runtime,
            audit_websocket_origin,
            run_authz_matrix,
            run_concurrency_check,
            synthesize_risk_chains,
        )

        reg.register(
            ToolSpec(
                name="authz_matrix_check",
                description="多角色权限矩阵与语义 JSON 差分审计。",
                category="capability",
                required_args=("endpoints", "role_headers"),
                parameters={
                    "type": "object",
                    "properties": {
                        "endpoints": {"type": "array", "items": {"type": "object"}},
                        "role_headers": {"type": "object"},
                        "owner_role": {"type": "string"},
                    },
                    "required": ["endpoints", "role_headers"],
                },
                handler=lambda ctx, a: run_authz_matrix(
                    list(a.get("endpoints") or []),
                    dict(a.get("role_headers") or {}),
                    owner_role=str(a.get("owner_role") or "owner"),
                ),
            )
        )
        reg.register(
            ToolSpec(
                name="concurrency_race_check",
                description="屏障同步并发请求检测 TOCTOU/竞态边界（并发上限 25）。",
                category="capability",
                required_args=("url",),
                parameters={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "method": {"type": "string"},
                        "headers": {"type": "object"},
                        "json_body": {"type": "object"},
                        "concurrency": {"type": "integer"},
                    },
                    "required": ["url"],
                },
                handler=lambda ctx, a: run_concurrency_check(
                    str(a.get("url") or ""),
                    method=str(a.get("method") or "POST"),
                    headers=a.get("headers") if isinstance(a.get("headers"), dict) else None,
                    json_body=a.get("json_body"),
                    concurrency=int(a.get("concurrency") or 8),
                ),
            )
        )
        reg.register(
            ToolSpec(
                name="static_to_dynamic_bridge",
                description="灰白盒代码/JS 路由与危险汇点提取，产出动态验证假设。",
                category="capability",
                required_args=("source_text",),
                parameters={
                    "type": "object",
                    "properties": {
                        "source_text": {"type": "string"},
                        "base_url": {"type": "string"},
                        "filename": {"type": "string"},
                    },
                    "required": ["source_text"],
                },
                handler=lambda ctx, a: analyze_static_to_dynamic(
                    str(a.get("source_text") or ""),
                    base_url=str(a.get("base_url") or ""),
                    filename=str(a.get("filename") or ""),
                ),
            )
        )
        reg.register(
            ToolSpec(
                name="browser_runtime_audit",
                description="Playwright/CDP SPA 运行时接口、WebStorage 与 postMessage 审计。",
                category="capability",
                required_args=("url",),
                parameters={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
                handler=lambda ctx, a: audit_spa_runtime(str(a.get("url") or "")),
            )
        )
        reg.register(
            ToolSpec(
                name="risk_chain_synthesize",
                description="图驱动多跳攻击链合成，关联低中危事实升级为高危验证计划。",
                category="capability",
                required_args=("facts",),
                parameters={
                    "type": "object",
                    "properties": {"facts": {"type": "array", "items": {"type": "object"}}},
                    "required": ["facts"],
                },
                handler=lambda ctx, a: synthesize_risk_chains(list(a.get("facts") or [])),
            )
        )
        reg.register(
            ToolSpec(
                name="graphql_audit",
                description="GraphQL 匿名内省、批量查询与敏感字段权限审计。",
                category="capability",
                required_args=("url",),
                parameters={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "headers": {"type": "object"},
                        "sample_query": {"type": "string"},
                    },
                    "required": ["url"],
                },
                handler=lambda ctx, a: audit_graphql_endpoint(
                    str(a.get("url") or ""),
                    headers=a.get("headers") if isinstance(a.get("headers"), dict) else None,
                    sample_query=str(a.get("sample_query") or ""),
                ),
            )
        )
        reg.register(
            ToolSpec(
                name="websocket_origin_audit",
                description="WebSocket 跨站 Origin 握手（CSWSH）边界检查。",
                category="capability",
                required_args=("ws_url",),
                parameters={
                    "type": "object",
                    "properties": {"ws_url": {"type": "string"}, "evil_origin": {"type": "string"}},
                    "required": ["ws_url"],
                },
                handler=lambda ctx, a: audit_websocket_origin(
                    str(a.get("ws_url") or ""),
                    evil_origin=str(a.get("evil_origin") or "https://evil-attacker.example"),
                ),
            )
        )
    return reg


def dispatch_via_registry(
    worker: Any,
    name: str,
    args: dict[str, Any],
    rnd: int,
    *,
    registry: ToolRegistry | None = None,
) -> dict[str, Any] | None:
    """Try dispatching ``name`` via ``ToolRegistry``; return ``None`` if unhandled."""
    reg = registry or register_v3_core_tools()
    if not reg.has(name):
        return None
    ctx = ToolContext(
        tool_name=name,
        task_id=str(getattr(worker, "task_id", "") or ""),
        worker_id=str(getattr(worker, "worker_id", "") or ""),
        round_num=rnd,
        executor=getattr(worker, "executor", None),
        output_ledger=getattr(worker, "_output_ledger", None),
        emit=getattr(worker, "_emit", None),
    )
    return reg.dispatch(name, ctx, args)
