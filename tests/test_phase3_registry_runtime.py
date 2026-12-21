"""Phase 3 tests: ToolRegistry middleware pipeline, deterministic schemas, runtime decomposition, and sandbox_python."""
from __future__ import annotations

from app.agents.tool_handlers import dispatch_via_registry, register_v3_core_tools
from app.tools.executor import ToolExecutor
from app.tools.registry import (
    ToolContext,
    ToolRegistry,
    ToolSpec,
    truncation_middleware,
)
from app.tools.runtime import (
    CognitionState,
    SessionState,
    extract_json_auth_token,
    looks_like_login_rejection,
    normalize_headers,
)


def test_tool_registry_middleware_order_and_required_args():
    trace: list[str] = []

    def _mw1(ctx, args, call_next):
        trace.append("mw1_before")
        res = call_next(ctx, args)
        trace.append("mw1_after")
        return res

    def _mw2(ctx, args, call_next):
        trace.append("mw2_before")
        res = call_next(ctx, args)
        trace.append("mw2_after")
        return res

    reg = ToolRegistry(middlewares=[_mw1, _mw2, truncation_middleware(max_chars=100)])
    reg.register(
        ToolSpec(
            name="zeta_tool",
            description="last alphabetically",
            parameters={"type": "object", "properties": {"q": {"type": "string"}}},
            required_args=("q",),
            handler=lambda ctx, args: (trace.append("handler") or {"ok": True, "output": "x" * 250}),
        )
    )
    reg.register(
        ToolSpec(
            name="alpha_tool",
            description="first alphabetically",
            parameters={"type": "object", "properties": {}},
            handler=lambda ctx, args: {"ok": True},
        )
    )

    # Deterministic sorted schema export (Prompt Cache stability)
    names = [s["function"]["name"] for s in reg.export_schemas()]
    assert names == ["alpha_tool", "zeta_tool"]

    # Missing required arg short-circuits cleanly
    bad = reg.dispatch("zeta_tool", ToolContext(tool_name="zeta_tool"), {})
    assert bad["ok"] is False and bad["kind"] == "arg_error"
    assert trace == []

    # Valid call executes full middleware chain & truncates huge output
    ok = reg.dispatch("zeta_tool", ToolContext(tool_name="zeta_tool"), {"q": "hello"})
    assert ok["ok"] is True
    assert ok.get("truncated") is True
    assert len(ok["output"]) < 200
    assert trace == ["mw1_before", "mw2_before", "handler", "mw2_after", "mw1_after"]


def test_runtime_helpers_extracted_from_executor():
    assert normalize_headers(["X-Test: 1", "Accept: */*"]) == {"X-Test": "1", "Accept": "*/*"}
    assert extract_json_auth_token('{"data":{"access_token":"tok_123456789"}}') == "tok_123456789"
    assert looks_like_login_rejection(401, "") is True
    assert looks_like_login_rejection(200, '{"code": 40001, "msg": "token expired"}') is True

    ss = SessionState()
    ss.set_explicit_cookie("sid", "abc")
    snap = ss.snapshot()
    ss.cookies.clear()
    ss.restore(snap)
    assert ss.cookies["sid"] == "abc"

    cog = CognitionState()
    assert cog.update_slot("confirmed", "found endpoint")["ok"] is True
    assert "found endpoint" in cog.render_summary()


def test_sandbox_python_via_executor_and_registry(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_SANDBOX_MODE", "local")
    ex = ToolExecutor("https://example.com", work_dir=str(tmp_path))
    res = ex.run_sandbox_python(
        "print(args['a'] + args['b'])",
        inputs={"a": 19, "b": 23},
        timeout=10,
    )
    assert res["ok"] is True
    assert "42" in res["output"]
    assert res["sandbox_backend"] == "local"

    # Registry dispatch with minimal fake worker (Worker.__new__ compatibility)
    class _FakeWorker:
        task_id = "t1"
        worker_id = "w1"
        executor = ex

    reg = register_v3_core_tools(ToolRegistry())
    r2 = dispatch_via_registry(
        _FakeWorker(),
        "sandbox_python",
        {"code": "print('REG_' + str(args.get('v')))", "inputs": {"v": "OK"}},
        1,
        registry=reg,
    )
    assert r2 is not None and r2["ok"] is True and "REG_OK" in r2["output"]
