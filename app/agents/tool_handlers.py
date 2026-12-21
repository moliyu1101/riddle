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
