"""C21 Honeyguard 蜜罐风险识别回归。"""
from __future__ import annotations

from app.tools.honeyguard import evaluate_honeypot_risk
from app.tools.executor import ToolExecutor


def test_honeypot_risk_levels_and_indicators():
    normal = evaluate_honeypot_risk({
        "avg_response_sec": 0.4, "timeout_ratio": 0.0, "probe_count": 5, "unique_bodies": 4,
        "status_codes": [200, 404, 403, 200], "invalid_cred_successes": 0, "open_port_count": 6,
    })
    assert normal["verdict"] == "normal" and normal["score"] == 0

    suspicious = evaluate_honeypot_risk({
        "avg_response_sec": 9.0, "probe_count": 6, "unique_bodies": 1,
    })
    assert suspicious["verdict"] in ("suspicious", "honeypot_likely")
    assert any(i["code"] == "tarpit" for i in suspicious["indicators"])

    likely = evaluate_honeypot_risk({
        "avg_response_sec": 12.0, "timeout_ratio": 0.8, "probe_count": 8, "unique_bodies": 1,
        "status_codes": [200] * 8, "invalid_cred_successes": 3, "open_port_count": 120,
        "same_banner_multi_service": True, "headers_mismatch": True,
    })
    assert likely["verdict"] == "honeypot_likely" and likely["score"] >= 60
    codes = {i["code"] for i in likely["indicators"]}
    assert {"tarpit", "uniform_responses", "all_200", "credential_bait", "port_flood", "banner_reuse"} <= codes
    assert "停止" in likely["advice"] or "切换目标" in likely["advice"]


def test_honeypot_tool_on_executor():
    ex = ToolExecutor("example.com")
    r = ex.honeypot_risk_check({"invalid_cred_successes": 2})
    assert r["ok"] is True and r["verdict"] == "suspicious"
