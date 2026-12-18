"""C52 Playbook 路由与装配硬绑定回归：技能包/优先工具映射、排序、提示块与 Worker 接线。"""
from __future__ import annotations

from app.agents import playbook_router as pr
from app.agents.worker import Worker
from app.fusion import skill_packages
from app.tools.schemas import JS_ANALYZER_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS, TOOL_SCHEMAS


def _tool_names() -> set[str]:
    names: set[str] = set()
    for s in TOOL_SCHEMAS + JS_ANALYZER_TOOL_SCHEMAS + SESSION_TOOL_SCHEMAS:
        fn = s.get("function") if isinstance(s.get("function"), dict) else s
        n = str(fn.get("name") or "")
        if n:
            names.add(n)
    return names


def test_route_bindings_cover_all_routes_and_reference_valid_assets() -> None:
    skill_names = {x["name"] for x in skill_packages.list_skill_packages()["items"]}
    tool_names = _tool_names()
    route_ids = [r.route_id for r in pr._ROUTES]
    assert len(route_ids) == 16
    for rid in route_ids:
        b = pr.binding_for_route(rid)
        assert b["skills"] and b["preferred_tools"], rid
        for s in b["skills"]:
            assert s in skill_names, f"{rid} 绑定了不存在的技能包 {s}"
        for t in b["preferred_tools"]:
            assert t in tool_names, f"{rid} 绑定了不存在的工具 {t}"
    assert pr.binding_for_route("unknown_route")["skills"] == ["threat-modeling"]
    assert pr.binding_for_route("")["preferred_tools"] == ["http_request", "http_batch"]


def test_route_plan_exposes_binding_and_render_block() -> None:
    plan = pr.route_target(
        url="https://x.example.com/api/swagger-ui.html", title="API 文档", body="", src_type="edusrc",
    )
    data = plan.as_dict()
    assert data["route_id"] == "api_authorization"
    assert "web-api-hunting" in data["binding"]["skills"]
    assert "audit_api_contracts" in data["binding"]["preferred_tools"]

    block = pr.render_route_binding_block(plan)
    assert "打法路由装配绑定" in block
    assert "web-api-hunting" in block and "http_request" in block
    assert data["finish_hint"] in block
    # 从 target_meta 持久化的 dict 形式同样可渲染
    block2 = pr.render_route_binding_block(data)
    assert "api_authorization" in block2 and "web-api-hunting" in block2
    assert pr.render_route_binding_block(None) == ""
    assert pr.render_route_binding_block({}) == ""


def test_prioritize_tools_by_binding_stable_and_no_drop() -> None:
    def mk(name: str) -> dict:
        return {"type": "function", "function": {"name": name}}

    tools = [mk(n) for n in ("finish", "read_skill", "http_request", "http_batch", "browser_action")]
    out = pr.prioritize_tools_by_binding(tools, ["http_batch", "http_request"])
    assert [t["function"]["name"] for t in out] == [
        "http_batch", "http_request", "finish", "read_skill", "browser_action",
    ]
    assert len(out) == len(tools)
    assert pr.prioritize_tools_by_binding(tools, []) == tools
    assert pr.prioritize_tools_by_binding([], ["http_request"]) == []


def test_worker_route_binding_and_js_tool_enable(monkeypatch) -> None:
    monkeypatch.setattr("app.agents.worker.worker_config.js_tool_always_on", False)
    plan = pr.route_target(
        url="https://x.example.com/app.js", title="SPA", body="webpack vue react", src_type="edusrc",
    )
    assert plan.route_id == "spa_js_api"
    w = Worker.__new__(Worker)
    w.target = "https://x.example.com"
    w.target_meta = {"playbook_route": plan.as_dict(), "title": "SPA", "priority_reason": ""}
    w.deepen_context = {}
    assert w._route_binding()["skills"] == plan.as_dict()["binding"]["skills"]
    assert w._initial_js_tool_enabled() is True

    w.target_meta = {}
    assert w._route_binding() == {}
