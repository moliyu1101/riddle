"""C46 原生 HTTP 客户端 TLS 校验策略回归：off/strict、Profile 覆盖与自定义 CA bundle。"""
from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app.fusion import tlsmgr
from app.tools import opsec
from app.tools.executor import ToolExecutor
from app.tools.program_profile import normalize_program_profile, render_program_profile_block


def test_http_tls_verify_policy_precedence(monkeypatch) -> None:
    monkeypatch.delenv("RIDDLE_HTTP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("RIDDLE_HTTP_CA_BUNDLE", raising=False)
    assert opsec.http_tls_verify_policy({})["mode"] == "off"
    assert opsec.http_tls_verify_context({}) is False

    monkeypatch.setenv("RIDDLE_HTTP_TLS_VERIFY", "strict")
    assert opsec.http_tls_verify_policy({})["mode"] == "strict"
    assert isinstance(opsec.http_tls_verify_context({}), ssl.SSLContext)
    assert opsec.http_tls_verify_policy({"tls_verify": False})["mode"] == "off"
    assert opsec.http_tls_verify_context({"tls_verify": False}) is False

    monkeypatch.setenv("RIDDLE_HTTP_TLS_VERIFY", "off")
    p = opsec.http_tls_verify_policy({"tls_verify": True, "ca_bundle": "/tmp/ca.pem"})
    assert p["mode"] == "strict" and p["ca_bundle"] == "/tmp/ca.pem"
    pol = opsec.opsec_policy({"tls_verify": True})
    assert pol["http_tls_verify"] == "strict"
    assert pol["http_ca_bundle_configured"] is False
    pol2 = opsec.opsec_policy({"tls_verify": "strict", "ca_bundle": "C:/ca.pem"})
    assert pol2["http_tls_verify"] == "strict" and pol2["http_ca_bundle_configured"] is True

    norm = normalize_program_profile({"tls_verify": True, "ca_bundle": " C:/certs/ca.pem "})
    assert norm["tls_verify"] is True and norm["ca_bundle"] == "C:/certs/ca.pem"
    assert "TLS 校验" in render_program_profile_block(norm)
    bad = normalize_program_profile({"tls_verify": "definitely-not-a-mode"})
    assert "tls_verify" not in bad


def test_executor_http_request_tls_verify_modes(tmp_path: Path, monkeypatch) -> None:
    tlsmgr._LEAF_CACHE.clear()
    tlsmgr._CTX_CACHE.clear()
    tls_dir = tmp_path / "tls"
    ca = tlsmgr.ensure_ca(base=tls_dir)
    ca_file = ca["cert_path"]

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            payload = b'{"ok": true, "tls": "verified"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    srv.socket = tlsmgr.tls_context_for_host("127.0.0.1", base=tls_dir).wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.delenv("RIDDLE_HTTP_TLS_VERIFY", raising=False)
        monkeypatch.delenv("RIDDLE_HTTP_CA_BUNDLE", raising=False)
        ex_off = ToolExecutor(f"https://127.0.0.1:{port}", work_dir=str(tmp_path / "w1"))
        try:
            r_off = ex_off.http_request(f"https://127.0.0.1:{port}/ping")
            assert r_off.get("ok") is True, r_off
            assert ex_off._http_tls_verify() is False
        finally:
            ex_off.close_http_client()

        monkeypatch.setenv("RIDDLE_HTTP_TLS_VERIFY", "strict")
        ex_strict = ToolExecutor(f"https://127.0.0.1:{port}", work_dir=str(tmp_path / "w2"))
        try:
            r_bad = ex_strict.http_request(f"https://127.0.0.1:{port}/ping")
            assert r_bad.get("ok") is False, r_bad
            err_text = str(r_bad.get("error") or "").lower()
            assert "certificate" in err_text or "ssl" in err_text, r_bad
        finally:
            ex_strict.close_http_client()

        ex_good = ToolExecutor(
            f"https://127.0.0.1:{port}",
            work_dir=str(tmp_path / "w3"),
            program_profile={"tls_verify": True, "ca_bundle": ca_file},
        )
        try:
            r_good = ex_good.http_request(f"https://127.0.0.1:{port}/ping")
            assert r_good.get("ok") is True, r_good
            assert isinstance(ex_good._http_tls_verify(), ssl.SSLContext)
        finally:
            ex_good.close_http_client()
    finally:
        srv.shutdown()
        srv.server_close()
