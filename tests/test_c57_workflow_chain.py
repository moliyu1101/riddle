"""C57 业务流程自动探索与自主利用链规划回归。"""
from __future__ import annotations

from app.tools import business_workflow as bw
from app.tools import exploit_chain_planner as ecp
from app.tools.schemas import TOOL_SCHEMAS

_HTML = """
<html><head><title>订单支付与退款中心</title></head><body>
<a href="/order/list">我的订单</a>
<a href="/pay/checkout">去支付</a>
<a href="https://evil.example.org/x">外部</a>
<form action="/order/create" method="get">
  <input name="productId" type="text"><input name="couponId" type="text">
</form>
<form action="/order/refund" method="post">
  <input name="orderId" type="text"><input name="amount" type="text">
</form>
</body></html>
"""


class _FakeExec:
    target = "https://shop.example.edu.cn/order"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def http_request(self, url, method="GET", **kwargs):
        self.calls.append((method, url))
        if "/refund" in url:
            return {"ok": True, "status_code": 500, "body": "error"}
        if "/order/list" in url:
            return {"ok": True, "status_code": 302, "body": "", "final_url": "https://shop.example.edu.cn/login"}
        if "/pay/checkout" in url:
            return {"ok": True, "status_code": 200, "body": "checkout page"}
        return {"ok": True, "status_code": 200, "body": _HTML, "final_url": "https://shop.example.edu.cn/order"}


def test_parse_and_plan_workflow_tests_with_write_gate() -> None:
    page = bw.parse_page_snapshot(html=_HTML, snapshot={"url": "https://shop.example.edu.cn/order"})
    assert page["title"] == "订单支付与退款中心"
    assert len(page["forms"]) == 2
    assert any(f["method"] == "GET" and any(x["name"] == "productId" for x in f["fields"]) for f in page["forms"])

    plan = bw.plan_workflow_tests(page, business_id="pay", target_host="shop.example.edu.cn")
    flow_ids = {f["flow_id"] for f in plan["flows"]}
    assert "payment_order" in flow_ids
    kinds = {c["kind"] for c in plan["cases"]}
    assert "form_get_probe" in kinds and "flow_entry_probe" in kinds
    assert "form_write" not in kinds
    assert plan["summary"]["write_skipped"] == 1
    # 外部链接 hosts 不应进入探针
    assert all("evil.example.org" not in c["url"] for c in plan["cases"])

    plan_w = bw.plan_workflow_tests(
        page, business_id="pay", target_host="shop.example.edu.cn", include_write=True,
    )
    assert any(c["kind"] == "form_write" and c["method"] == "POST" for c in plan_w["cases"])
    assert plan_w["summary"]["write_skipped"] == 0


def test_run_workflow_probes_and_auto_explore() -> None:
    page = bw.parse_page_snapshot(html=_HTML, snapshot={"url": "https://shop.example.edu.cn/order"})
    plan = bw.plan_workflow_tests(page, business_id="pay", target_host="shop.example.edu.cn")
    ex = _FakeExec()
    res = bw.run_workflow_probes(ex, plan["cases"], max_cases=10)
    assert res["tested"] >= 2
    assert all(method == "GET" for method, _ in ex.calls)  # 写方法不执行
    # 写用例若混入也仅 skipped
    res2 = bw.run_workflow_probes(ex, [{"id": "w", "method": "POST", "url": "https://shop.example.edu.cn/order/refund"}])
    assert res2["results"][0]["verdict"] == "skipped"

    ex2 = _FakeExec()
    auto = bw.auto_workflow_explore(ex2, url="https://shop.example.edu.cn/order", business_id="pay")
    assert auto["ok"] is True and auto["summary"]["form_count"] == 2
    assert any(f["flow_id"] == "payment_order" for f in auto["flows"])
    assert all(method == "GET" for method, _ in ex2.calls)
    assert "写操作" in auto["guidance"]


def test_exploit_chain_plan_and_tool_registration() -> None:
    findings = [
        {"id": "f1", "title": "SSRF 头像抓取", "vuln_type": "ssrf", "url": "https://a.edu.cn/avatar?url=1"},
        {"id": "f2", "title": "上传头像可访问", "vuln_type": "upload", "url": "https://a.edu.cn/upload"},
        {"id": "f3", "title": "学生信息 IDOR", "vuln_type": "idor", "url": "https://a.edu.cn/api/stu?id=2"},
        {"id": "f4", "title": "登录页标题", "vuln_type": "other", "url": "https://a.edu.cn/"},
    ]
    res = ecp.plan_exploit_chains(findings, target_host="a.edu.cn")
    assert res["ok"] is True and res["count"] == 3
    by_chain = {p["chain_id"]: p for p in res["plans"]}
    assert "ssrf" in by_chain and "upload" in by_chain and "unauthorized" in by_chain
    ssrf_stages = [s["stage"] for s in by_chain["ssrf"]["stages"]]
    assert ssrf_stages[:2] == ["oob_callback", "cloud_metadata"]
    assert "oob_check" in by_chain["ssrf"]["stages"][0]["tools"]
    assert "最小只读" in res["discipline"]
    text = ecp.exploit_chain_plan_text(res)
    assert "自主利用链规划" in text and "oob_callback" in text

    names = set()
    for s in TOOL_SCHEMAS:
        fn = s.get("function") if isinstance(s.get("function"), dict) else s
        names.add(str(fn.get("name") or ""))
    assert {"workflow_explore", "exploit_chain_plan"} <= names
