"""Phase D tests: SPA signer hooks, AST whitebox-to-dynamic Swarm tickets, barrier race & OAuth checks."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities.browser_runtime import detect_client_signing_hooks
from app.capabilities.concurrency_check import run_concurrent_burst
from app.capabilities.modern_protocols import audit_graphql_endpoint, audit_oauth_oidc_flow
from app.capabilities.static_to_dynamic import analyze_source_tree, emit_swarm_tickets_from_audit
from app.swarm.frontier import SwarmFrontier


def test_ast_whitebox_taint_and_swarm_ticket_emission(tmp_path):
    src_dir = tmp_path / "app_src"
    src_dir.mkdir()
    py_file = src_dir / "api.py"
    py_file.write_text(
        """
import os
from fastapi import FastAPI
app = FastAPI()

@app.get('/api/ping')
def ping(host: str):
    cmd = 'ping -c 1 ' + host
    return os.system(cmd)
""",
        encoding="utf-8",
    )
    res = analyze_source_tree(str(src_dir), base_url="https://target.example.com", use_semgrep=False)
    assert res["ok"] is True
    assert res["engine"] == "ast"
    assert len(res["routes"]) == 1
    assert res["routes"][0]["auth_guard"] is False
    assert any(f["kind"] == "command_exec" and "host" in f["tainted_vars"] for f in res["findings"])

    db_file = tmp_path / "d_swarm.db"
    emitted = emit_swarm_tickets_from_audit("td", res, db_path=db_file)
    assert len(emitted) >= 1
    tickets = SwarmFrontier(db_path=db_file).list_tickets("td")
    assert tickets[0].kind == "whitebox_dynamic"


def test_detect_client_signing_hooks():
    js = {
        "app.js": "function sign(p){ const s = CryptoJS.HmacSHA256(p, key); req.headers['X-Signature'] = s; }"
    }
    out = detect_client_signing_hooks(js)
    assert out["ok"] is True
    assert out["hooks_detected"] >= 2
    assert "def sign_request" in out["signer_template"]


def test_concurrent_burst_and_graphql_oauth_checks():
    lock = threading.Lock()
    counter = {"redeemed": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            if self.path == "/redeem":
                with lock:
                    counter["redeemed"] += 1
                    n = counter["redeemed"]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "n": n}).encode())
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode() or "{}")
            if isinstance(body, list):
                payload = [{"data": {"__typename": "Query"}} for _ in body]
            else:
                payload = {"data": {"__schema": {"types": [{"name": "User"}]}}}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        race = run_concurrent_burst(f"http://127.0.0.1:{port}/redeem", count=5)
        assert race["ok"] is True and race["success_2xx"] == 5 and race["race_suspected"] is True

        gql = audit_graphql_endpoint(f"http://127.0.0.1:{port}/graphql")
        assert gql["ok"] is True and gql["introspection_enabled"] is True and gql["batching_enabled"] is True
    finally:
        srv.shutdown()

    oauth = audit_oauth_oidc_flow("https://auth.example.com/oauth/authorize?client_id=abc&response_type=code&redirect_uri=https://app.example.com/cb")
    assert oauth["has_state"] is False
    assert oauth["has_pkce"] is False
    assert "evil-attacker.example" in oauth["tampered_redirect_probe_url"]
