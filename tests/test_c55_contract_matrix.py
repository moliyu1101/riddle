"""C55 契约驱动自动测试矩阵回归：OpenAPI 解析→用例生成→安全执行判定。"""
from __future__ import annotations

from app.tools import api_test_matrix, contract_auditor
from app.tools.schemas import JS_ANALYZER_TOOL_SCHEMAS, SESSION_TOOL_SCHEMAS, TOOL_SCHEMAS

_SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "Demo API"},
    "servers": [{"url": "https://api.example.edu.cn"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/api/users/{id}": {
            "get": {
                "summary": "查询用户详情",
                "parameters": [{"name": "id", "in": "path", "required": True}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/api/search": {
            "get": {
                "summary": "搜索接口",
                "parameters": [{"name": "q", "in": "query"}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/api/public/config": {
            "get": {"summary": "公开配置", "security": [], "responses": {"200": {"description": "ok"}}}
        },
        "/api/orders": {
            "post": {"summary": "创建订单", "responses": {"200": {"description": "ok"}}}
        },
    },
}


class _FakeExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.audit = contract_auditor.parse_openapi_spec(_SPEC, base_url="https://api.example.edu.cn")
        self.block_all = False

    def audit_api_contracts(self, url: str = "", spec_text: str = ""):
        return self.audit

    def http_request(self, url: str, method: str = "GET", **kwargs):
        self.calls.append((method, url))
        if self.block_all:
            return {"ok": False, "blocked": True, "error": "Program Profile 硬拦截"}
        if "/api/users/2" in url:
            return {"ok": True, "status_code": 200, "body": '{"email":"a@example.edu.cn","phone":"13800000000","token":"x"}'}
        if "/api/users/" in url:
            return {"ok": True, "status_code": 401, "body": "unauthorized"}
        if "/api/search" in url and "__riddle_probe__" in url:
            return {"ok": True, "status_code": 200, "body": "results for __riddle_probe__"}
        if "/api/public/config" in url:
            return {"ok": True, "status_code": 200, "body": '{"site":"demo"}'}
        if method == "POST":
            return {"ok": True, "status_code": 201, "body": '{"id":1}'}
        return {"ok": True, "status_code": 403, "body": "forbidden"}


def test_build_matrix_generates_safe_cases_and_skips_write_by_default() -> None:
    ep = contract_auditor.parse_openapi_spec(_SPEC, base_url="https://api.example.edu.cn")
    m = api_test_matrix.build_test_matrix(ep["endpoints"], base_url="https://api.example.edu.cn")
    kinds = {c["kind"] for c in m["cases"]}
    assert {"auth_bypass", "idor_boundary", "param_probe"} <= kinds
    assert "write_method" not in kinds
    assert m["summary"]["write_skipped"] == 1
    assert m["summary"]["auth_bypass"] >= 2
    # 匿名探测 URL 已把 {id} 替换为安全值，不再包含占位符
    unauth_urls = [c["url"] for c in m["cases"] if c["kind"] == "auth_bypass"]
    assert all("{" not in u for u in unauth_urls)

    m_write = api_test_matrix.build_test_matrix(
        ep["endpoints"], base_url="https://api.example.edu.cn", include_write=True,
    )
    assert any(c["kind"] == "write_method" and c["method"] == "POST" for c in m_write["cases"])


def test_run_matrix_judges_candidates_and_respects_write_gate() -> None:
    ep = contract_auditor.parse_openapi_spec(_SPEC, base_url="https://api.example.edu.cn")
    m = api_test_matrix.build_test_matrix(ep["endpoints"], base_url="https://api.example.edu.cn")
    ex = _FakeExecutor()
    res = api_test_matrix.run_test_matrix(ex, m["cases"], max_cases=20, allow_write=False)
    assert res["tested"] > 0 and res["blocked"] == 0
    assert res["candidate_count"] >= 1
    cand_ids = {c["id"] for c in res["candidates"]}
    assert any("idor:" in x for x in cand_ids)
    # 写方法未授权时不会被发送
    assert not any(method == "POST" for method, _ in ex.calls)

    ex2 = _FakeExecutor()
    m2 = api_test_matrix.build_test_matrix(
        ep["endpoints"], base_url="https://api.example.edu.cn", include_write=True,
    )
    res2 = api_test_matrix.run_test_matrix(ex2, m2["cases"], max_cases=30, allow_write=True)
    assert any(r.get("kind") == "write_method" for r in res2["results"])
    assert any(method == "POST" for method, _ in ex2.calls)

    ex3 = _FakeExecutor()
    ex3.block_all = True
    res3 = api_test_matrix.run_test_matrix(ex3, m["cases"][:3], max_cases=3)
    assert res3["blocked"] == 3 and res3["candidate_count"] == 0


def test_auto_contract_matrix_end_to_end_and_tool_registered() -> None:
    ex = _FakeExecutor()
    res = api_test_matrix.auto_contract_matrix(ex, url="https://api.example.edu.cn")
    assert res["ok"] is True and res["endpoint_count"] >= 4
    assert res["matrix_summary"]["write_skipped"] == 1
    assert res["run"]["tested"] >= 1 and res["run"]["candidate_count"] >= 1
    assert "双账号" in res["evidence_hint"]

    names = {}
    for s in TOOL_SCHEMAS + JS_ANALYZER_TOOL_SCHEMAS + SESSION_TOOL_SCHEMAS:
        fn = s.get("function") if isinstance(s.get("function"), dict) else s
        names[str(fn.get("name") or "")] = fn
    assert "contract_test_matrix" in names
    assert "include_write" in (names["contract_test_matrix"]["parameters"]["properties"])
