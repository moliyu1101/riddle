"""Phase 5 tests: all 6 high-value security verification capabilities + upgraded v3 live benchmark."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.agents.strategist import Strategist
from app.capabilities import (
    analyze_static_to_dynamic,
    audit_spa_runtime,
    synthesize_risk_chains,
)
from app.capabilities.modern_protocols import audit_websocket_origin
from app.eval.benchmark_harness import run_v3_capabilities_benchmark


def test_v3_capabilities_benchmark_full_recall_zero_fp():
    report = run_v3_capabilities_benchmark()
    assert report["ok"] is True
    assert report["scenarios_total"] == 5
    assert report["recall"] == 1.0
    assert report["precision"] == 1.0
    assert report["false_positives"] == 0
    assert report["f1_score"] == 1.0


def test_static_to_dynamic_bridge_and_strategist_integration(tmp_path):
    sample = """
@app.post("/api/export")
def export_report(payload):
    return os.system("tar " + payload["name"])
"""
    report = analyze_static_to_dynamic(sample, base_url="https://app.example.com", filename="views.py")
    assert "/api/export" in report["routes"]
    assert report["auth_guard_detected"] is False
    assert any(s["kind"] == "command_exec" for s in report["sinks"])
    assert len(report["hypotheses"]) >= 2

    st = Strategist("T-S2D", db_path=tmp_path / "s2d.db")
    created = st.ingest_static_source(sample, base_url="https://app.example.com", filename="views.py")
    assert len(created) >= 2
    chain_res = st.synthesize_chains([
        {"kind": "ssrf", "title": "Webhook SSRF verified"},
        {"kind": "internal_service", "title": "Internal Redis reachable"},
    ])
    assert chain_res["chains_found"] >= 1
    assert any("[攻击链]" in n.title for n in st.tree.list_nodes())


def test_risk_chain_synthesizer_multiple_rules():
    res = synthesize_risk_chains([
        {"kind": "path_traversal", "title": "任意文件读取漏洞"},
        {"kind": "jwt_auth", "title": "JWT 登录态鉴权"},
        {"kind": "open_registration", "title": "公开注册接口"},
        {"kind": "idor", "title": "订单详情 IDOR"},
    ])
    ids = {c["chain_id"] for c in res["chains"]}
    assert "file_read_to_session_forgery" in ids
    assert "low_priv_signup_to_idor" in ids


def test_websocket_origin_audit_against_local_mock():
    class _WSHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            # Simulate permissive server accepting arbitrary Origin
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _WSHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = audit_websocket_origin(f"ws://127.0.0.1:{port}/ws")
        assert res["ok"] is True
        assert res["cswsh_risk"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_browser_runtime_audit_graceful_response():
    # Ensure it returns a structured dict whether Playwright Chromium is installed or not
    res = audit_spa_runtime("https://example.com/?redirect_uri=https://a.com&state=123", timeout_ms=2000)
    assert isinstance(res, dict)
    assert "observations" in res
