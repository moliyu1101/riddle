"""C40 TLS/CA 管理与子进程代理 HTTPS MITM 解密捕获回归。"""
from __future__ import annotations

import json
import sqlite3
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import p2_infra
from app.fusion import tlsmgr
from app.fusion.local_http_proxy import SubprocessRecordingProxy


def test_tls_api_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("RIDDLE_TLS_DIR", str(tmp_path / "api_tls"))
    tlsmgr._LEAF_CACHE.clear()
    tlsmgr._CTX_CACHE.clear()
    app = FastAPI()
    app.include_router(p2_infra.router)
    client = TestClient(app, raise_server_exceptions=False)

    r = client.get("/api/p2/tls/ca")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["exists"] is True
    assert "BEGIN CERTIFICATE" in body["pem"]
    fp1 = body["fingerprint_sha256"]
    assert client.get("/api/p2/tls/ca", params={"include_pem": False}).json()["fingerprint_sha256"] == fp1

    dl = client.get("/api/p2/tls/ca.pem")
    assert dl.status_code == 200
    assert "BEGIN CERTIFICATE" in dl.text
    assert "attachment" in (dl.headers.get("content-disposition") or "")

    bad = client.post("/api/p2/tls/ca/rotate", json={"confirm": False})
    assert bad.status_code == 400
    rot = client.post("/api/p2/tls/ca/rotate", json={"confirm": True})
    assert rot.status_code == 200 and rot.json()["created"] is True
    assert rot.json()["fingerprint_sha256"] != fp1

    ss = client.post("/api/p2/tls/self-signed", json={"hostname": "riddle.local", "days": 30})
    assert ss.status_code == 200
    data = ss.json()
    assert data["ok"] is True and Path(data["cert_path"]).is_file()
    assert Path(data["key_path"]).is_file()


def test_tlsmgr_ca_leaf_rotation_and_self_signed(tmp_path: Path) -> None:
    tlsmgr._LEAF_CACHE.clear()
    tlsmgr._CTX_CACHE.clear()
    base = tmp_path / "tls"

    ca1 = tlsmgr.ensure_ca(base=base)
    assert ca1["ok"] is True and ca1["created"] is True and ca1["is_ca"] is True
    assert Path(ca1["cert_path"]).is_file() and Path(ca1["key_path"]).is_file()
    ca2 = tlsmgr.ensure_ca(base=base)
    assert ca2["created"] is False and ca2["fingerprint_sha256"] == ca1["fingerprint_sha256"]

    st = tlsmgr.ca_status(base=base)
    assert st["exists"] is True and st["has_key"] is True
    pem = tlsmgr.ca_cert_pem(base=base)
    assert "BEGIN CERTIFICATE" in pem
    ca_cert = x509.load_pem_x509_certificate(pem.encode())

    leaf = tlsmgr.issue_leaf("example.edu.cn", base=base)
    cert = x509.load_pem_x509_certificate(leaf["cert_pem"].encode())
    assert cert.issuer == ca_cert.subject
    ca_cert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "example.edu.cn" in list(san.get_values_for_type(x509.DNSName))
    leaf2 = tlsmgr.issue_leaf("example.edu.cn", base=base)
    assert leaf2["cached"] is True and leaf2["serial"] == leaf["serial"]

    ip_leaf = tlsmgr.issue_leaf("127.0.0.1", base=base)
    ip_cert = x509.load_pem_x509_certificate(ip_leaf["cert_pem"].encode())
    san_ip = ip_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(x) for x in san_ip.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]

    env = tlsmgr.ca_env_overrides(base=base)
    expected = str(base / "ca.crt.pem")
    for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"):
        assert env[key] == expected
    ctx = tlsmgr.tls_context_for_host("example.edu.cn", base=base)
    assert isinstance(ctx, ssl.SSLContext)

    rot = tlsmgr.rotate_ca(base=base)
    assert rot["created"] is True and rot["fingerprint_sha256"] != ca1["fingerprint_sha256"]
    fresh = tlsmgr.issue_leaf("example.edu.cn", base=base)
    assert fresh["cached"] is False and fresh["ca_fingerprint_sha256"] == rot["fingerprint_sha256"]

    ss = tlsmgr.self_signed_cert("localhost", base=base)
    assert ss["ok"] is True and ss["is_ca"] is False
    assert Path(ss["cert_path"]).is_file() and Path(ss["key_path"]).is_file()
    assert "BEGIN CERTIFICATE" in ss["cert_pem"]


def test_subprocess_proxy_https_mitm_captures_plaintext_and_enforces_dry_run(tmp_path: Path) -> None:
    tlsmgr._LEAF_CACHE.clear()
    tlsmgr._CTX_CACHE.clear()
    tls_dir = tmp_path / "tls"
    db_file = tmp_path / "mitm.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(
            """
            CREATE TABLE fusion_traffic (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                finding_id TEXT DEFAULT '',
                role TEXT,
                method TEXT,
                url TEXT,
                status_code INTEGER,
                request_head TEXT,
                response_head TEXT,
                body_sha256 TEXT,
                notes TEXT,
                created_at TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            payload = json.dumps(
                {"ak": "LTAI5tSubprocLeakKey123456", "path": self.path, "scheme": "https"}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(n)
            payload = json.dumps({"echo": data.decode("utf-8", "replace")}).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    u_port = upstream.server_address[1]
    upstream.socket = tlsmgr.tls_context_for_host("127.0.0.1", base=tls_dir).wrap_socket(
        upstream.socket, server_side=True
    )
    u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    u_thread.start()

    tlsmgr.ensure_ca(base=tls_dir)
    ca_file = str(tls_dir / "ca.crt.pem")
    client_ssl = ssl.create_default_context(cafile=ca_file)
    proxy = SubprocessRecordingProxy(
        task_id="task_mitm_01",
        db_path=str(db_file),
        allow_loopback_for_test=True,
        mitm_https=True,
        tls_dir=str(tls_dir),
    )
    try:
        proxy_url = proxy.start()
        with httpx.Client(proxy=proxy_url, verify=client_ssl, trust_env=False, timeout=10.0) as client:
            r = client.get(f"https://127.0.0.1:{u_port}/api/secret?x=1")
            assert r.status_code == 200
            assert r.json()["path"] == "/api/secret?x=1"
            r2 = client.post(f"https://127.0.0.1:{u_port}/submit", content=b"hello=mitm")
            assert r2.status_code == 201 and r2.json()["echo"] == "hello=mitm"

        assert proxy.mitm_captured == 2
        assert proxy.captured_count == 2
        assert len(proxy.passive_alerts) >= 1

        conn = sqlite3.connect(str(db_file))
        try:
            rows = conn.execute(
                "SELECT method, url, status_code, request_head, response_head, notes"
                " FROM fusion_traffic WHERE task_id = 'task_mitm_01' ORDER BY url"
            ).fetchall()
        finally:
            conn.close()
        assert len(rows) == 2
        methods = {row[0] for row in rows}
        assert methods == {"GET", "POST"}
        for row in rows:
            assert str(row[1]).startswith(f"https://127.0.0.1:{u_port}/")
            assert str(row[4]).startswith("HTTP/1.")
        get_row = next(row for row in rows if row[0] == "GET")
        assert "被动敏感命中" in (get_row[5] or "")
        post_row = next(row for row in rows if row[0] == "POST")
        assert "hello=mitm" in post_row[3]
        assert post_row[2] == 201

        dry_proxy = SubprocessRecordingProxy(
            task_id="task_mitm_dry",
            program_profile={"dry_run": True},
            db_path=str(db_file),
            allow_loopback_for_test=True,
            mitm_https=True,
            tls_dir=str(tls_dir),
        )
        try:
            dry_url = dry_proxy.start()
            with httpx.Client(proxy=dry_url, verify=client_ssl, trust_env=False, timeout=10.0) as client:
                assert client.get(f"https://127.0.0.1:{u_port}/readonly").status_code == 200
                blocked = client.post(f"https://127.0.0.1:{u_port}/write", content=b"x=1")
                assert blocked.status_code == 403
            assert dry_proxy.mitm_captured == 1
        finally:
            dry_proxy.close()
    finally:
        proxy.close()
        upstream.shutdown()
        upstream.server_close()
